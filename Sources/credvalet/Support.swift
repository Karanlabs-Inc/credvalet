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

    /// Reads a line without echoing it. Returns nil if there is no terminal.
    static func readHidden(prompt: String) -> String? {
        guard let terminal = FileHandle(forUpdatingAtPath: "/dev/tty") else { return nil }
        defer { try? terminal.close() }
        let descriptor = terminal.fileDescriptor
        terminal.write(Data(prompt.utf8))

        var original = termios()
        guard tcgetattr(descriptor, &original) == 0 else { return nil }
        var silent = original
        silent.c_lflag &= ~tcflag_t(ECHO)
        tcsetattr(descriptor, TCSAFLUSH, &silent)
        defer {
            tcsetattr(descriptor, TCSAFLUSH, &original)
            terminal.write(Data("\n".utf8))
        }

        var bytes = [UInt8]()
        var byte: UInt8 = 0
        while bytes.count < 1 << 20 {
            let count = read(descriptor, &byte, 1)
            if count < 0, errno == EINTR { continue }
            if count <= 0 || byte == 0x0a { break }
            if byte != 0x0d { bytes.append(byte) }
        }
        return String(decoding: bytes, as: UTF8.self)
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
