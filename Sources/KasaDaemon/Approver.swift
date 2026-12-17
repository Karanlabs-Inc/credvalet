import Foundation
import KasaCore

/// A decision the daemon needs a person to make.
public struct ApprovalRequest: Sendable, Identifiable {
    public enum Kind: String, Sendable {
        /// Use one or more secrets once.
        case use
        /// Change or delete something in the vault.
        case change
        /// Approve a set of records for a period of time.
        case session
    }

    public let id: UUID
    public var kind: Kind
    public var requester: Requester
    /// One line that says what will happen: the command, the request, or
    /// the change.
    public var action: String
    /// Further lines: the working directory, the fields that change.
    public var details: [String]
    public var records: [Ref]
    /// Whether "allow for a while" is an option.
    public var rememberable: Bool
    /// How long "a while" is, in seconds.
    public var duration: TimeInterval
    /// Whether saying yes hands a secret to a program the requester
    /// starts, which can then read it and pass it on. Otherwise the daemon
    /// keeps the secret and does the work itself.
    public var handsOver: Bool
    /// What "allow for a while" would cover, as words that complete "allow
    /// for 4 hours ...": "for any program it starts", "for SSH logins as
    /// 'deploy'". Show this next to that choice.
    public var rememberScope: String

    public init(
        id: UUID = UUID(), kind: Kind, requester: Requester, action: String, details: [String] = [],
        records: [Ref], rememberable: Bool, duration: TimeInterval, handsOver: Bool = false,
        rememberScope: String? = nil
    ) {
        self.id = id
        self.kind = kind
        self.requester = requester
        self.action = action
        self.details = details
        self.records = records
        self.rememberable = rememberable
        self.duration = duration
        self.handsOver = handsOver
        self.rememberScope = rememberScope
            ?? (handsOver ? "for any program it starts" : "for requests made through \(Brand.name)")
    }
}

public enum ApprovalDecision: Sendable, Equatable {
    /// Go ahead. With `remember`, later uses by the same requester are
    /// allowed for a while without asking.
    case approved(remember: Bool)
    case denied(reason: String)
}

/// A request for a person to type a secret, so that it reaches the vault
/// without passing through the client that asked for it to be stored.
public struct SecretPrompt: Sendable {
    public var requester: Requester
    public var ref: Ref
    public var field: String
    /// What the person should know before typing: where the value may be
    /// sent, whether it replaces one.
    public var details: [String]

    public init(requester: Requester, ref: Ref, field: String, details: [String] = []) {
        self.requester = requester
        self.ref = ref
        self.field = field
        self.details = details
    }
}

/// How the daemon reaches a person.
///
/// The app implements this with a window and Touch ID. `kasad` uses one of
/// the implementations below.
public protocol Approver: Sendable {
    /// `app`, `terminal`, `all` or `none`, shown by `kasa status`.
    var name: String { get }
    func decide(_ request: ApprovalRequest) async -> ApprovalDecision
    /// Returns what the person typed, or nil if they declined.
    func promptForSecret(_ prompt: SecretPrompt) async -> Data?
}

/// Always gives the same answer. `all` is for tests and for machines where
/// every client is trusted; `none` turns the daemon read-only for anything
/// that would need a person.
public struct FixedApprover: Approver {
    public enum Answer: String, Sendable {
        case all
        case none
    }

    public let answer: Answer

    public init(_ answer: Answer) {
        self.answer = answer
    }

    public var name: String { answer.rawValue }

    public func decide(_ request: ApprovalRequest) async -> ApprovalDecision {
        switch answer {
        case .all: return .approved(remember: request.rememberable)
        case .none: return .denied(reason: "this daemon does not approve requests (started with --approve none)")
        }
    }

    public func promptForSecret(_ prompt: SecretPrompt) async -> Data? { nil }
}

/// Asks on the terminal the daemon was started from.
///
/// The prompt goes to `/dev/tty`, the daemon's own controlling terminal, so
/// a client cannot answer it through the socket. This is only as good as
/// the separation between that terminal and the agent: it suits a daemon a
/// person started by hand in their own window.
public final class TerminalApprover: Approver, @unchecked Sendable {
    public let name = "terminal"
    /// One prompt at a time, and off the cooperative thread pool: reading
    /// from a terminal blocks for as long as a person takes to answer.
    private let queue = DispatchQueue(label: "kasa.terminal-approver")

    public init() {}

    /// True if there is a terminal to ask on.
    public static var isAvailable: Bool {
        let descriptor = open("/dev/tty", O_RDWR | O_CLOEXEC)
        guard descriptor >= 0 else { return false }
        close(descriptor)
        return true
    }

    public func decide(_ request: ApprovalRequest) async -> ApprovalDecision {
        await withCheckedContinuation { continuation in
            queue.async { continuation.resume(returning: self.decideBlocking(request)) }
        }
    }

    public func promptForSecret(_ prompt: SecretPrompt) async -> Data? {
        await withCheckedContinuation { continuation in
            queue.async { continuation.resume(returning: self.promptBlocking(prompt)) }
        }
    }

    private func decideBlocking(_ request: ApprovalRequest) -> ApprovalDecision {
        guard let terminal = FileHandle(forUpdatingAtPath: "/dev/tty") else {
            return .denied(reason: "no terminal to ask for approval on")
        }
        defer { try? terminal.close() }

        var text = "\n\(Brand.name): \(request.requester.summary) wants to \(request.action)\n"
        for line in request.details { text += "    \(line)\n" }
        if !request.records.isEmpty {
            text += "  using: \(request.records.map(\.path).joined(separator: ", "))\n"
        }
        if request.rememberable {
            text += "Allow? [y]es once, [a]lways for \(Self.describe(request.duration)) \(request.rememberScope), [n]o: "
        } else {
            text += "Allow? [y]es, [n]o: "
        }
        // What was typed before the question appeared is not an answer to
        // it: a second Enter meant for the last prompt must not approve
        // this one.
        tcflush(terminal.fileDescriptor, TCIFLUSH)
        terminal.write(Data(text.utf8))

        let answer = Self.readLine(from: terminal).lowercased()
        if answer == "y" || answer == "yes" { return .approved(remember: false) }
        if request.rememberable, answer == "a" || answer == "always" { return .approved(remember: true) }
        return .denied(reason: "declined")
    }

    private func promptBlocking(_ prompt: SecretPrompt) -> Data? {
        guard let terminal = FileHandle(forUpdatingAtPath: "/dev/tty") else { return nil }
        defer { try? terminal.close() }
        let descriptor = terminal.fileDescriptor

        var text = "\n\(Brand.name): \(prompt.requester.summary) asks you to enter '\(prompt.field)' for \(prompt.ref)\n"
        for line in prompt.details { text += "    \(line)\n" }
        text += "Value (hidden, empty to cancel): "
        tcflush(descriptor, TCIFLUSH)
        terminal.write(Data(text.utf8))

        var original = termios()
        let hasTerminal = tcgetattr(descriptor, &original) == 0
        if hasTerminal {
            var silent = original
            silent.c_lflag &= ~tcflag_t(ECHO)
            tcsetattr(descriptor, TCSAFLUSH, &silent)
        }
        let value = Self.readLine(from: terminal)
        if hasTerminal { tcsetattr(descriptor, TCSAFLUSH, &original) }
        terminal.write(Data("\n".utf8))
        return value.isEmpty ? nil : Data(value.utf8)
    }

    private static func readLine(from handle: FileHandle) -> String {
        var bytes = [UInt8]()
        var byte: UInt8 = 0
        while bytes.count < 65536 {
            let count = read(handle.fileDescriptor, &byte, 1)
            if count < 0, errno == EINTR { continue }
            if count <= 0 || byte == 0x0a { break }
            if byte != 0x0d { bytes.append(byte) }
        }
        return String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: .whitespaces)
    }

    static func describe(_ seconds: TimeInterval) -> String {
        let minutes = Int(seconds / 60)
        if minutes < 60 { return "\(minutes) min" }
        let hours = Double(minutes) / 60
        return hours == hours.rounded() ? "\(Int(hours)) h" : String(format: "%.1f h", hours)
    }
}
