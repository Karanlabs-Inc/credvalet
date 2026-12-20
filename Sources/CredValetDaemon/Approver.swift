import Foundation
import CredValetCore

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
    /// The environment variables a value is handed over in, for a command
    /// that is about to be started. The daemon fills this in itself: what
    /// is shown as a warning must not be something a client can word.
    public var handedNames: [String]
    /// What "allow for a while" would cover, as words that complete "allow
    /// for 4 hours ...": "for any program it starts", "for SSH logins as
    /// 'deploy'". Show this next to that choice.
    public var rememberScope: String
    /// Set when the daemon already knows that this cannot go ahead, for a
    /// reason the person may know and the requester may not: the name is
    /// taken by a record that is closed to agents. The request is shown
    /// with these words and can only be dismissed. The requester is told
    /// what it is told when a person says no.
    ///
    /// The words are the daemon's own. Every approver shows them from
    /// here, and offers no way to say yes.
    public var notice: String?

    public init(
        id: UUID = UUID(), kind: Kind, requester: Requester, action: String, details: [String] = [],
        records: [Ref], rememberable: Bool, duration: TimeInterval, handsOver: Bool = false,
        handedNames: [String] = [], rememberScope: String? = nil, notice: String? = nil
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
        self.handedNames = handedNames
        self.rememberScope = rememberScope
            ?? (handsOver ? "for any program it starts" : "for requests made through \(Brand.name)")
        self.notice = notice
    }

    /// What a person has to know before saying yes to a hand-over, or nil
    /// if this request hands nothing over.
    ///
    /// Every approver shows this from here and nowhere else. The details
    /// of a request quote a working directory and a program path, which a
    /// client picks, so a warning looked for among them could be put
    /// there by the one it warns about.
    public var handOverWarning: String? {
        guard handsOver else { return nil }
        guard !handedNames.isEmpty else {
            return "A program it starts receives the value itself, and can read it and pass it on."
        }
        // A name is that of an environment variable. One long enough to
        // push the end of this sentence out of a window is shortened: the
        // sentence is what has to be read.
        func short(_ name: String) -> String {
            name.unicodeScalars.count <= 48 ? name : String(String.UnicodeScalarView(name.unicodeScalars.prefix(47))) + "…"
        }
        var names = handedNames.prefix(6).map(short).joined(separator: ", ")
        if handedNames.count > 6 { names += " and \(handedNames.count - 6) more" }
        return "The program receives the value itself, as \(names), and can read it and pass it on."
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
    /// Set when no value will be stored whatever is typed, for a reason
    /// the person may know and the requester may not. The prompt is shown
    /// with these words in place of the field, and can only be dismissed.
    /// See `ApprovalRequest.notice`.
    public var notice: String?

    public init(requester: Requester, ref: Ref, field: String, details: [String] = [], notice: String? = nil) {
        self.requester = requester
        self.ref = ref
        self.field = field
        self.details = details
        self.notice = notice
    }
}

/// How the daemon reaches a person.
///
/// The app implements this with a window and Touch ID. `credvaletd` uses one of
/// the implementations below.
public protocol Approver: Sendable {
    /// `app`, `terminal`, `all` or `none`, shown by `credvalet status`.
    var name: String { get }
    /// True if a yes from this approver is one that no program could have
    /// given: the person confirmed it with the presence check. An approver
    /// that never says yes qualifies as well.
    ///
    /// A daemon whose key is guarded runs with no other kind: see
    /// `Daemon.checkGuards`.
    var confirmsPresence: Bool { get }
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
    public var confirmsPresence: Bool { answer == .none }

    public func decide(_ request: ApprovalRequest) async -> ApprovalDecision {
        switch answer {
        case .all: return .approved(remember: request.rememberable)
        case .none: return .denied(reason: "this daemon does not approve requests (started with --approve none)")
        }
    }

    public func promptForSecret(_ prompt: SecretPrompt) async -> Data? { nil }
}

/// Follows another approver's yes with the presence check.
///
/// For an approver whose yes a program could produce. One that reads from
/// a terminal is of that kind: whoever starts the daemon owns its
/// terminal, and an agent can start the daemon. With this around it, the
/// answer on the terminal says what is wanted and the fingerprint says
/// who wants it.
public struct PresenceBackedApprover: Approver {
    public let base: any Approver
    public let presence: any PresenceChecker

    public init(_ base: any Approver, presence: any PresenceChecker) {
        self.base = base
        self.presence = presence
    }

    public var name: String { base.name }
    public var confirmsPresence: Bool { presence.asksPerson || base.confirmsPresence }

    public func decide(_ request: ApprovalRequest) async -> ApprovalDecision {
        let decision = await base.decide(request)
        guard case .approved = decision else { return decision }
        // There is nothing to confirm: what carries a notice cannot be
        // approved, and nobody is asked for a fingerprint over it.
        guard request.notice == nil else { return .denied(reason: Daemon.declined) }
        do {
            try await presence.confirm(reason: Self.reason(for: request))
        } catch {
            return .denied(reason: "the person was not confirmed to be there (\(CredValetError.wrap(error).message))")
        }
        return decision
    }

    /// A typed value is consent to a change, and can replace a secret that
    /// was there. It is confirmed like any other yes.
    public func promptForSecret(_ prompt: SecretPrompt) async -> Data? {
        guard let value = await base.promptForSecret(prompt), prompt.notice == nil else { return nil }
        do {
            try await presence.confirm(reason: "store the value entered for \(prompt.ref.path)")
        } catch {
            return nil
        }
        return value
    }

    /// What the system's dialog says is being confirmed. Built from the
    /// names of the records and nothing a client wrote: the dialog is the
    /// one place a person looks at before touching the sensor.
    static func reason(for request: ApprovalRequest) -> String {
        let records: String
        switch request.records.count {
        case 0: records = ""
        case 1, 2: records = request.records.map(\.path).joined(separator: ", ")
        default: records = "\(request.records[0].path) and \(request.records.count - 1) more"
        }
        switch request.kind {
        case .use:
            // Handing a value to a program is the weaker kind of use, and
            // the dialog is the one text here no program can write over.
            if request.handsOver {
                return records.isEmpty ? "approve handing a value to a program" : "approve handing \(records) to a program"
            }
            return records.isEmpty ? "approve a request" : "approve the use of \(records)"
        case .change:
            return records.isEmpty ? "approve a change to the vault" : "approve a change to \(records)"
        case .session:
            return records.isEmpty ? "approve a session" : "approve a session with \(records)"
        }
    }
}

/// Asks on the terminal the daemon was started from.
///
/// The prompt goes to `/dev/tty`, the daemon's own controlling terminal, so
/// a client cannot answer it through the socket. This is only as good as
/// the separation between that terminal and the agent, and there is none
/// if the agent started the daemon. On its own it suits development and a
/// vault whose key is in a file. For a key in the keychain, `credvaletd` puts a
/// `PresenceBackedApprover` around it.
public final class TerminalApprover: Approver, @unchecked Sendable {
    public let name = "terminal"
    public let confirmsPresence = false
    /// One prompt at a time, and off the cooperative thread pool: reading
    /// from a terminal blocks for as long as a person takes to answer.
    private let queue = DispatchQueue(label: "credvalet.terminal-approver")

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
        if let warning = request.handOverWarning { text += "  WARNING: \(warning)\n" }
        if !request.records.isEmpty {
            text += "  using: \(request.records.map(\.path).joined(separator: ", "))\n"
        }
        if let notice = request.notice {
            // Nothing to say yes to. Whatever is typed, the answer is no.
            text += "  NOTE: \(notice)\nPress Enter to dismiss: "
            tcflush(terminal.fileDescriptor, TCIFLUSH)
            terminal.write(Data(text.utf8))
            _ = Self.readLine(from: terminal)
            return .denied(reason: Daemon.declined)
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
        return .denied(reason: Daemon.declined)
    }

    private func promptBlocking(_ prompt: SecretPrompt) -> Data? {
        guard let terminal = FileHandle(forUpdatingAtPath: "/dev/tty") else { return nil }
        defer { try? terminal.close() }
        let descriptor = terminal.fileDescriptor

        var text = "\n\(Brand.name): \(prompt.requester.summary) asks you to enter '\(prompt.field)' for \(prompt.ref)\n"
        for line in prompt.details { text += "    \(line)\n" }
        if let notice = prompt.notice {
            // No value is asked for, so none is read as one.
            text += "  NOTE: \(notice)\nPress Enter to dismiss: "
            tcflush(descriptor, TCIFLUSH)
            terminal.write(Data(text.utf8))
            _ = Self.readLine(from: terminal)
            return nil
        }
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
