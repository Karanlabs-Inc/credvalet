import Foundation
import CredValetCore

/// One tool the server offers: what the agent is told about it, and the
/// code behind it.
struct MCPTool {
    var name: String
    /// A short name for people, shown by clients that list tools.
    var title: String
    /// Written for an agent that has never heard of credvalet.
    var description: String
    /// A JSON Schema for the arguments.
    var inputSchema: JSON
    /// Does it only look, or can it change things?
    var readOnly: Bool
    /// Does it reach beyond this machine?
    var openWorld: Bool = false
    var run: (ToolArguments, CallContext) throws -> ToolOutput

    /// The entry for `tools/list`.
    var definition: JSON {
        [
            "name": .string(name),
            "title": .string(title),
            "description": .string(description),
            "inputSchema": inputSchema,
            "annotations": [
                "title": .string(title),
                "readOnlyHint": .bool(readOnly),
                "destructiveHint": .bool(!readOnly),
                "openWorldHint": .bool(openWorld),
            ],
        ]
    }
}

/// What a tool hands back. `payload` becomes the text the agent reads: a
/// string as it is, anything else as indented JSON.
struct ToolOutput {
    var payload: JSON
    /// Set when the tool has something to show but did not do its job,
    /// such as a command that had to be stopped.
    var isError = false
}

/// A tool call that did not work, said in a way the agent can act on.
///
/// These go back as ordinary results marked `isError`, not as protocol
/// errors, so that the agent reads the message and corrects itself.
struct ToolFailure: Error, Equatable {
    var message: String

    init(_ message: String) {
        self.message = message
    }

    /// The daemon's own words, and what to do about them.
    init(_ error: CredValetError) {
        switch error.code {
        case .denied:
            // The one case where trying something else is the wrong move.
            message = error.message
                + "\nStop here and tell the person what you were trying to do. Do not look for another way to get this secret."
        case .unavailable:
            message = error.message + "\nNothing that needs a secret will work until it runs. Ask the person to start it."
        case .notFound:
            message = error.message + "\nUse \(Brand.cli)_find to see what exists."
        default:
            message = error.message
        }
    }
}

/// The arguments of a call, read with messages that name the tool's own
/// parameters.
struct ToolArguments {
    let tool: String
    let json: JSON

    private func wrong(_ name: String, _ expected: String) -> ToolFailure {
        ToolFailure("\"\(name)\" must be \(expected), not \(json[name]?.typeName ?? "missing").")
    }

    /// Present and not null.
    func has(_ name: String) -> Bool {
        guard let value = json[name] else { return false }
        return !value.isNull
    }

    func string(_ name: String) throws -> String? {
        guard has(name) else { return nil }
        guard let value = json[name]?.string else { throw wrong(name, "a string") }
        return value
    }

    func required(_ name: String) throws -> String {
        guard let value = try string(name), !value.isEmpty else {
            throw ToolFailure("\(tool) needs \"\(name)\".")
        }
        return value
    }

    func int(_ name: String) throws -> Int? {
        guard has(name) else { return nil }
        guard let value = json[name]?.int else { throw wrong(name, "a whole number") }
        return value
    }

    func number(_ name: String) throws -> Double? {
        guard has(name) else { return nil }
        guard let value = json[name]?.double else { throw wrong(name, "a number") }
        return value
    }

    func strings(_ name: String) throws -> [String]? {
        guard has(name) else { return nil }
        guard let values = json[name]?.array else { throw wrong(name, "a list of strings") }
        return try values.map { value in
            guard let text = value.string else { throw wrong(name, "a list of strings") }
            return text
        }
    }

    /// An object of strings, in the order it was written.
    func pairs(_ name: String) throws -> [(name: String, value: String)]? {
        guard has(name) else { return nil }
        guard let members = json[name]?.members else { throw wrong(name, "an object of strings") }
        return try members.map { member in
            guard let text = member.value.string else {
                throw ToolFailure("\"\(name)\" must be an object of strings: \"\(member.key)\" is \(member.value.typeName).")
            }
            return (member.key, text)
        }
    }

    func ref(_ name: String) throws -> Ref? {
        guard let text = try string(name) else { return nil }
        return try Self.ref(text)
    }

    static func ref(_ text: String) throws -> Ref {
        try refuseSecret(text)
        do {
            return try Ref(text)
        } catch let error as CredValetError {
            throw ToolFailure(error.message)
        }
    }

    /// Refuses a secret given where a name belongs.
    ///
    /// Many tokens are made of letters, digits and dashes, which is also
    /// what a reference is made of. Without this check one would be looked
    /// up as a name, sent to the daemon and repeated in its answer.
    static func refuseSecret(_ text: String) throws {
        guard !SecretDetector.scan(text, limit: 1).isEmpty else { return }
        throw ToolFailure(
            "That is not a reference: it looks like a secret itself. A reference is a name such as "
            + "\(Brand.referenceScheme)://myapp/stripe, and \(Brand.cli)_find lists the ones that exist. If it is a real secret, "
            + "it has now been through the model and its provider: tell the person, so that it can be replaced.")
    }

    /// One of a fixed set of words.
    func choice<Value>(_ name: String, _ choices: [(String, Value)]) throws -> Value? {
        guard let text = try string(name) else { return nil }
        let wanted = text.lowercased().filter { $0 != "-" && $0 != "_" }
        if let match = choices.first(where: { $0.0.lowercased().filter { $0 != "-" && $0 != "_" } == wanted }) { return match.1 }
        throw ToolFailure("\"\(name)\" must be one of: \(choices.map(\.0).joined(separator: ", ")).")
    }

    /// Refuses arguments the tool does not have, so that a misspelled name
    /// is not silently ignored.
    func allow(_ names: [String]) throws {
        let unknown = (json.members ?? []).map(\.key).filter { !names.contains($0) }
        guard let first = unknown.first else { return }
        throw ToolFailure("\(tool) has no argument \"\(first)\". It takes: \(names.joined(separator: ", ")).")
    }
}

/// File descriptors are small numbers, and a number is handed out again the
/// moment it is closed. Hanging up on the daemon while another thread is
/// still reading that connection is the one place here where a descriptor
/// is closed under a reader. If a pipe or a socket made in the same instant
/// got the number, the reader would read somebody else's bytes.
///
/// So everything that makes a descriptor in this module takes this lock,
/// and a hang-up holds it until the reader has let go.
enum Descriptors {
    static let lock = NSLock()

    static func connect(_ paths: CredValetPaths) throws -> CredValetClient {
        lock.lock()
        defer { lock.unlock() }
        return try CredValetClient(paths: paths)
    }

    /// A pipe whose ends do not leak into anything this process starts.
    static func pipe() throws -> (read: Int32, write: Int32) {
        lock.lock()
        defer { lock.unlock() }
        var ends: [Int32] = [0, 0]
        guard Darwin.pipe(&ends) == 0 else {
            throw ToolFailure("could not create a pipe: \(String(cString: strerror(errno)))")
        }
        for end in ends { _ = fcntl(end, F_SETFD, FD_CLOEXEC) }
        return (ends[0], ends[1])
    }
}

extension JSON {
    /// Any value credvalet sends over its own wire, as ordered JSON. Members
    /// come out sorted by name, which is how credvalet encodes.
    init(encoding value: some Encodable) throws {
        self = try JSON.parse(try CredValetJSON.encode(value))
    }
}
