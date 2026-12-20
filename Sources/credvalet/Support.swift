import ArgumentParser
import Foundation
import CredValetCore

/// Writes to standard error.
func warn(_ message: String) {
    FileHandle.standardError.write(Data((message + "\n").utf8))
}

/// Connects to the daemon.
func connect() throws -> CredValetClient {
    try CredValetClient(paths: CredValetPaths.resolve())
}

/// Runs a command body, turning a `CredValetError` into a message and an exit
/// status instead of a stack of Swift type names.
func attempt(_ body: () throws -> Void) throws {
    do {
        try body()
    } catch let error as CredValetError {
        warn("\(Brand.cli): \(error.message)")
        throw ExitCode(error.exitStatus)
    }
}

extension CredValetError {
    /// Distinct statuses, so a script or an agent can tell "refused" from
    /// "not found" from "the daemon is not running".
    var exitStatus: Int32 {
        switch code {
        case .invalid: return 64
        case .notFound: return 66
        case .exists: return 65
        case .denied: return 77
        case .unavailable: return 69
        case .storage: return 74
        case .failed, .internal: return 70
        }
    }
}

extension Ref: ExpressibleByArgument {
    public init?(argument: String) {
        guard let ref = try? Ref(argument) else { return nil }
        self = ref
    }
}

/// Enum values are written the way command lines write things: `api-key`,
/// `off-limits`. The camel-case form used in JSON is accepted too.
protocol NamedOption: CaseIterable, RawRepresentable, ExpressibleByArgument where RawValue == String {}

extension NamedOption {
    /// `apiKey` becomes `api-key`.
    var label: String {
        var text = ""
        for scalar in rawValue.unicodeScalars {
            if scalar.properties.isUppercase {
                text += "-" + String(scalar).lowercased()
            } else {
                text.unicodeScalars.append(scalar)
            }
        }
        return text
    }

    public init?(argument: String) {
        let wanted = argument.lowercased().filter { $0 != "-" && $0 != "_" }
        guard let match = Self.allCases.first(where: { $0.rawValue.lowercased() == wanted }) else { return nil }
        self = match
    }

    public static var allValueStrings: [String] { allCases.map(\.label) }
    static var choices: String { allCases.map(\.label).joined(separator: ", ") }
}

extension RecordKind: NamedOption {}
extension SecurityLevel: NamedOption {}

/// Options shared by commands that print records.
struct OutputOptions: ParsableArguments {
    @Flag(name: .long, help: "Print JSON.")
    var json = false
}

enum Output {
    /// Prints rows as aligned columns.
    static func table(_ rows: [[String]], header: [String]? = nil) {
        // Titles, notes and logged commands were written by whoever stored
        // them. None of it may drive the terminal it is printed on.
        var all = rows.map { $0.map { Printable.clean($0) } }
        if let header { all.insert(header, at: 0) }
        guard let columns = all.map(\.count).max(), columns > 0 else { return }
        var widths = [Int](repeating: 0, count: columns)
        for row in all {
            for (index, cell) in row.enumerated() { widths[index] = max(widths[index], cell.count) }
        }
        for row in all {
            var line = ""
            for (index, cell) in row.enumerated() {
                line += index == row.count - 1 ? cell : cell.padding(toLength: widths[index] + 2, withPad: " ", startingAt: 0)
            }
            print(line.trimmingCharacters(in: .whitespaces))
        }
    }

    static func json<T: Encodable>(_ value: T) throws {
        print(try CredValetJSON.pretty(value))
    }

    /// One record, in full.
    static func describe(_ record: RecordInfo) {
        var rows: [[String]] = [
            ["ref", record.ref.url],
            ["kind", record.kind.label],
        ]
        if let title = record.title { rows.append(["title", title]) }
        if let service = record.service { rows.append(["service", service]) }
        if let environment = record.environment { rows.append(["environment", environment]) }
        if !record.tags.isEmpty { rows.append(["tags", record.tags.joined(separator: ", ")]) }
        rows.append(["level", record.level.label])
        if !record.hosts.isEmpty { rows.append(["hosts", record.hosts.joined(separator: ", ")]) }
        if let auth = record.auth { rows.append(["auth", auth.summary]) }
        if let envName = record.envName { rows.append(["env name", envName]) }
        for field in record.fields {
            rows.append(["field \(field.name)", field.secret ? "(secret)" : (field.value ?? "")])
        }
        for rule in record.rules { rows.append(["rule", rule.summary]) }
        if record.writeOnce { rows.append(["write once", "yes"]) }
        // The row after this one says how the record can be used instead.
        if !record.allowEnvironment { rows.append(["programs", "never handed to a program"]) }
        rows.append(["use with", record.uses.isEmpty ? "(nothing yet)" : record.uses.joined(separator: ", ")])
        if let expires = record.expiresAt {
            let passed = expires <= Date()
            rows.append(["expires", "\(Timestamp.day(expires)) (\(passed ? "expired " : "")\(Lifecycle.relative(expires)))"])
        }
        if record.fields.contains(where: \.secret) {
            rows.append(["last used", record.lastUsedAt.map { "\(Timestamp.day($0)) (\(Lifecycle.ago($0)))" } ?? "never"])
        }
        if let notes = record.notes { rows.append(["notes", notes]) }
        table(rows)
    }

    static func relative(_ date: Date, to now: Date = Date()) -> String {
        let seconds = Int(date.timeIntervalSince(now))
        let magnitude = abs(seconds)
        let text: String
        if magnitude < 60 {
            text = "\(magnitude)s"
        } else if magnitude < 3600 {
            text = "\(magnitude / 60)m"
        } else if magnitude < 86400 {
            text = "\(magnitude / 3600)h \((magnitude % 3600) / 60)m"
        } else {
            text = "\(magnitude / 86400)d"
        }
        return seconds >= 0 ? "in \(text)" : "\(text) ago"
    }
}

/// When a secret stops being taken by its service, as a person writes it.
struct ExpiryOption {
    /// Nil when the person wrote that there is no such date.
    var date: Date?

    /// Reads what was written after `--expires`. What is no date is
    /// refused with a word on how to write one.
    init(parsing argument: String) throws {
        let text = argument.trimmingCharacters(in: .whitespaces).lowercased()
        if text.isEmpty || text == "never" || text == "none" {
            date = nil
            return
        }
        do {
            date = try Lifecycle.parseExpiry(argument)
        } catch let error as CredValetError {
            throw ValidationError(error.message)
        }
    }

    static let help = "When the service stops taking the secret: a day such as 2027-01-31, or a time from now such as 90d, 6m or 1y."
}

/// Parses durations such as `90s`, `30m`, `2h`, `1d`.
func parseDuration(_ text: String) throws -> TimeInterval {
    let trimmed = text.trimmingCharacters(in: .whitespaces).lowercased()
    guard let unit = trimmed.last, let value = Double(trimmed.dropLast()), value > 0 else {
        if let seconds = Double(trimmed), seconds > 0 { return seconds }
        throw CredValetError.invalid("'\(text)' is not a duration (use for example 30m, 2h)")
    }
    switch unit {
    case "s": return value
    case "m": return value * 60
    case "h": return value * 3600
    case "d": return value * 86400
    default: throw CredValetError.invalid("'\(text)' is not a duration (use for example 30m, 2h)")
    }
}

/// Terminal helpers.
enum Terminal {
    static func isTerminal(_ descriptor: Int32) -> Bool { isatty(descriptor) == 1 }

    static func size(of descriptor: Int32) -> TerminalSize? {
        var window = winsize()
        // TIOCGWINSZ
        guard ioctl(descriptor, 0x4008_7468, &window) == 0, window.ws_col > 0, window.ws_row > 0 else { return nil }
        return TerminalSize(columns: window.ws_col, rows: window.ws_row)
    }

    /// Asks for a secret on the terminal without showing it. Returns nil
    /// if there is no terminal.
    static func readHidden(prompt: String) throws -> [UInt8]? {
        guard let terminal = FileHandle(forUpdatingAtPath: "/dev/tty") else { return nil }
        defer { try? terminal.close() }
        return try HiddenPrompt.read(prompt: prompt, terminal: terminal.fileDescriptor)
    }

    /// This process's umask. There is no way to read it without setting it.
    static func fileModeMask() -> UInt16 {
        let mask = umask(0)
        umask(mask)
        return UInt16(mask)
    }

    /// Reads all of standard input.
    static func readStandardInput() -> Data {
        FileHandle.standardInput.readDataToEndOfFile()
    }
}

/// A prompt for a secret that is typed or pasted and never shown.
///
/// The terminal is taken out of its line-by-line mode, because that mode
/// gets a secret wrong in three ways. It ends the value at the first line
/// break, so of a pasted key with four lines one is stored and three are
/// left for the shell to run as commands. It takes no line of 1024 bytes
/// or more. And it leaves echo off if the prompt is interrupted.
///
/// Here every byte is read as it comes. The terminal is asked to mark
/// where a paste begins and ends ("bracketed paste"), so a paste is one
/// value, line breaks and all, and Enter pressed by the person ends the
/// input. A terminal that does not mark pastes cannot be told from a
/// person who types very fast, except by this: line breaks with more
/// behind them at once. Such input is refused, not cut at the first line.
enum HiddenPrompt {
    /// The longest value that is taken.
    static let maximumLength = 1 << 20

    private static let pasteOn = Array("\u{1B}[?2004h".utf8)
    private static let pasteOff = Array("\u{1B}[?2004l".utf8)
    private static let pasteStart = Array("200~".utf8)
    private static let pasteEnd = Array("\u{1B}[201~".utf8)

    /// How long a line break is watched for more input behind it, in
    /// milliseconds. Nobody types that fast, and a paste arrives at once.
    private static let pasteWindow: Int32 = 60
    /// How long the rest of an escape sequence is waited for.
    private static let sequenceWindow: Int32 = 50

    /// A terminal that knows no escape sequences would print the request
    /// to mark pastes instead of acting on it.
    static var terminalKnowsEscapeSequences: Bool {
        ProcessInfo.processInfo.environment["TERM"] != "dumb"
    }

    /// Reads a value from a terminal. The terminal is as it was when this
    /// returns or throws, and also if the process is told to stop while
    /// it waits.
    ///
    /// - Parameter marksPastes: whether the terminal is asked to mark
    ///   where a paste begins and ends.
    static func read(
        prompt: String, terminal descriptor: Int32, marksPastes: Bool = HiddenPrompt.terminalKnowsEscapeSequences
    ) throws -> [UInt8] {
        var original = termios()
        guard tcgetattr(descriptor, &original) == 0 else {
            throw CredValetError.failed("cannot read the terminal's settings: \(String(cString: strerror(errno)))")
        }
        var quiet = original
        // No echo, and bytes as they come instead of whole lines. Ctrl-C
        // still interrupts: that is how a person gets out.
        quiet.c_lflag &= ~tcflag_t(ECHO | ECHONL | ICANON | IEXTEN)
        // A return stays a return, so that a pasted one can be told from
        // a line feed, and Ctrl-S does not stop the input.
        quiet.c_iflag &= ~tcflag_t(ICRNL | INLCR | IGNCR | IXON | ISTRIP)
        withUnsafeMutableBytes(of: &quiet.c_cc) { characters in
            characters[Int(VMIN)] = 1
            characters[Int(VTIME)] = 0
            // Suspending would leave the shell with a terminal in this
            // state. The keys for it are plain bytes here, and ignored.
            characters[Int(VSUSP)] = 0xFF
            characters[Int(VDSUSP)] = 0xFF
        }
        let guardian = Guardian(terminal: descriptor, settings: original, farewell: (marksPastes ? pasteOff : []) + [0x0A])
        defer { guardian.restore() }
        // Flushing: what was typed before the question is not the answer.
        guard tcsetattr(descriptor, TCSAFLUSH, &quiet) == 0 else {
            throw CredValetError.failed("cannot change the terminal's settings: \(String(cString: strerror(errno)))")
        }
        // The question comes after the change, so that whoever sees it
        // can answer and be read the right way.
        write(Array(prompt.utf8) + (marksPastes ? pasteOn : []), to: descriptor)

        var input = TerminalInput(descriptor: descriptor)
        var value = try readValue(from: &input)
        // A line break at the end is how the value was sent, not part of it.
        while let last = value.last, last == 0x0A || last == 0x0D { value.removeLast() }
        return value
    }

    private static func write(_ bytes: [UInt8], to descriptor: Int32) {
        var sent = 0
        while sent < bytes.count {
            let count = bytes[sent...].withUnsafeBytes { Darwin.write(descriptor, $0.baseAddress, $0.count) }
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { return }
            sent += count
        }
    }

    private static func readValue(from input: inout TerminalInput) throws -> [UInt8] {
        var value: [UInt8] = []
        /// Inside a paste the terminal marked.
        var pasting = false
        /// How much of the mark that ends a paste has been seen.
        var ending = 0
        /// The last byte of a paste was a return, so a line feed that
        /// follows belongs to the same line break.
        var afterReturn = false

        func tooLong() -> CredValetError {
            .invalid(
                "the value is longer than \(maximumLength / 1024) KiB, and nothing was stored. "
                + "Put it in a file and use --from-file.")
        }

        while true {
            guard value.count <= maximumLength else {
                input.discard()
                throw tooLong()
            }
            guard case .byte(let byte) = input.next() else { return value }

            if pasting {
                if byte == pasteEnd[ending] {
                    ending += 1
                    if ending == pasteEnd.count {
                        pasting = false
                        ending = 0
                    }
                    continue
                }
                if ending > 0 {
                    // It looked like the end of the paste and was not.
                    value += pasteEnd[..<ending]
                    ending = byte == pasteEnd[0] ? 1 : 0
                    if ending == 1 { continue }
                }
                switch byte {
                case 0x0D:
                    value.append(0x0A)
                    afterReturn = true
                    continue
                case 0x0A:
                    if !afterReturn { value.append(0x0A) }
                default:
                    value.append(byte)
                }
                afterReturn = false
                continue
            }

            switch byte {
            case 0x0D, 0x0A:
                // Enter. If more comes right behind it, it was not a
                // person who sent it: this is a paste of several lines
                // that the terminal did not mark.
                var behind: [UInt8] = []
                while behind.count < 2, case .byte(let next) = input.next(within: pasteWindow) { behind.append(next) }
                if behind.isEmpty || (byte == 0x0D && behind == [0x0A]) { return value }
                input.discard()
                throw CredValetError.invalid(
                    "what came in has more than one line, and this terminal does not mark where a paste begins and ends. "
                    + "\(Brand.cli) cannot tell how much of it is the value, so nothing was stored. "
                    + "Put the value in a file and use --from-file, or pipe it in with --stdin.")
            case 0x04:
                // Ctrl-D: that is all.
                return value
            case 0x7F, 0x08:
                // Backspace takes a whole character, however many bytes it has.
                while let last = value.popLast(), last & 0xC0 == 0x80 {}
            case 0x15:
                // Ctrl-U: start again.
                value.removeAll(keepingCapacity: true)
            case 0x1B:
                if try sequence(from: &input) { pasting = true }
            case 0x09:
                // A tab is a character like any other.
                value.append(byte)
            case 0x00..<0x20:
                // Other control keys have no meaning here.
                break
            default:
                value.append(byte)
            }
        }
    }

    /// Reads the rest of an escape sequence. True if it is the mark that
    /// begins a paste. Arrow keys and the like are read and dropped.
    private static func sequence(from input: inout TerminalInput) throws -> Bool {
        guard case .byte(let kind) = input.next(within: sequenceWindow) else { return false }
        if kind == 0x4F {
            // A function key: one more byte.
            _ = input.next(within: sequenceWindow)
            return false
        }
        guard kind == 0x5B else { return false }
        var body: [UInt8] = []
        while body.count < 32, case .byte(let byte) = input.next(within: sequenceWindow) {
            body.append(byte)
            // Numbers and separators go on, anything from `@` up ends it.
            if byte >= 0x40 { break }
        }
        return body == pasteStart
    }
}

/// What a terminal sends, a byte at a time.
private struct TerminalInput {
    enum Next {
        case byte(UInt8)
        /// Nothing came within the time allowed.
        case quiet
        /// The terminal is gone.
        case closed
    }

    let descriptor: Int32
    private var chunk = [UInt8](repeating: 0, count: 16 * 1024)
    private var filled = 0
    private var position = 0

    init(descriptor: Int32) {
        self.descriptor = descriptor
    }

    /// The next byte. Waits as long as it takes, or with a limit in
    /// milliseconds no longer than that.
    mutating func next(within limit: Int32? = nil) -> Next {
        if position < filled {
            position += 1
            return .byte(chunk[position - 1])
        }
        while true {
            if let limit {
                let ready = Self.wait(descriptor, milliseconds: limit)
                if ready < 0, errno == EINTR { continue }
                if ready == 0 { return .quiet }
                if ready < 0 { return .closed }
            }
            let count = Darwin.read(descriptor, &chunk, chunk.count)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { return .closed }
            filled = count
            position = 1
            return .byte(chunk[0])
        }
    }

    /// Throws away what is still on its way, so that the rest of a paste
    /// does not end up in the shell as commands.
    mutating func discard() {
        var total = 0
        position = filled
        while total < 64 << 20, case .byte = next(within: 250) {
            total += filled
            position = filled
        }
        tcflush(descriptor, TCIFLUSH)
    }

    /// Waits for input with `select`. On macOS `poll` does not work on
    /// every terminal device.
    private static func wait(_ descriptor: Int32, milliseconds: Int32) -> Int32 {
        // Past what a set can hold there is no waiting, only reading.
        guard descriptor >= 0, descriptor < FD_SETSIZE else { return 1 }
        var set = fd_set()
        withUnsafeMutableBytes(of: &set) { bits in
            bits[Int(descriptor) / 8] |= UInt8(1) << UInt8(descriptor % 8)
        }
        var limit = timeval(tv_sec: Int(milliseconds / 1000), tv_usec: Int32(milliseconds % 1000) * 1000)
        return select(descriptor + 1, &set, nil, nil, &limit)
    }
}

// What the signal handler below needs. A handler is a plain C function:
// nothing can be handed to it, so this is kept where it can reach it.
// All of it is set before the handler is put in place.
private var guardedTerminal: Int32 = -1
private let guardedSettings = UnsafeMutablePointer<termios>.allocate(capacity: 1)
private let guardedFarewell = UnsafeMutablePointer<UInt8>.allocate(capacity: 16)
private var guardedFarewellCount = 0

/// Puts the terminal back and ends the process with the status a shell
/// expects for the signal. Only calls that are safe inside a handler.
private func restoreTerminalAndLeave(_ number: Int32) {
    if guardedTerminal >= 0 {
        _ = tcsetattr(guardedTerminal, TCSANOW, guardedSettings)
        _ = write(guardedTerminal, guardedFarewell, guardedFarewellCount)
    }
    _exit(128 + number)
}

/// Sees to it that a terminal whose settings were changed gets them
/// back: when the prompt is done, and when the process is interrupted,
/// ended or loses its terminal before that.
private final class Guardian {
    private static let signals = [SIGINT, SIGTERM, SIGHUP, SIGQUIT]
    private var previous: [(number: Int32, handler: sig_t?)] = []
    private var restored = false
    private var settings: termios
    private let terminal: Int32
    private let farewell: [UInt8]

    /// - Parameter farewell: what to write to the terminal on the way
    ///   out: the end of paste marking, and the line break Enter did not
    ///   show.
    init(terminal: Int32, settings: termios, farewell: [UInt8]) {
        self.terminal = terminal
        self.settings = settings
        self.farewell = Array(farewell.prefix(16))
        guardedSettings.pointee = settings
        for (index, byte) in self.farewell.enumerated() { guardedFarewell[index] = byte }
        guardedFarewellCount = self.farewell.count
        guardedTerminal = terminal
        for number in Self.signals {
            let handler = signal(number, restoreTerminalAndLeave)
            // A signal the process was started to ignore stays ignored.
            if unsafeBitCast(handler, to: Int.self) == unsafeBitCast(SIG_IGN, to: Int.self) {
                signal(number, SIG_IGN)
            }
            previous.append((number, handler))
        }
    }

    func restore() {
        guard !restored else { return }
        restored = true
        // Flushing: whatever is left unread does not go on to the shell.
        tcsetattr(terminal, TCSAFLUSH, &settings)
        _ = farewell.withUnsafeBytes { write(terminal, $0.baseAddress, $0.count) }
        for (number, handler) in previous { signal(number, handler) }
        guardedTerminal = -1
    }
}
