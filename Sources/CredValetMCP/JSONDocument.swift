import Foundation

/// A JSON file that belongs to somebody else, changed in one place and
/// left byte for byte alone everywhere else.
///
/// Settings files are written by people and by other programs, each with
/// its own indentation and its own order of keys. Reading such a file and
/// writing it back would reformat all of it for the sake of one new line.
/// So a change here is a cut or an insertion in the text itself, placed
/// with the positions the parser kept, and written the way the lines
/// around it are written.
struct JSONDocument {
    /// One step on the way to a value: into a member or into an item.
    enum Step: Equatable {
        case key(String)
        case index(Int)
    }

    struct EditError: Error, Equatable, CustomStringConvertible {
        var description: String
    }

    private(set) var bytes: [UInt8]
    private(set) var root: JSONNode

    /// Parses the text. Strict JSON only: a file with comments or a
    /// trailing comma is refused, not guessed at.
    init(_ text: String) throws {
        bytes = Array(text.utf8)
        root = try JSONParser.parse(bytes)
    }

    var text: String { String(decoding: bytes, as: UTF8.self) }

    // MARK: Reading

    func node(at path: [Step]) -> JSONNode? {
        var node = root
        for step in path {
            switch step {
            case .key(let key):
                guard let entry = node.entry(key) else { return nil }
                node = entry.value
            case .index(let index):
                guard let elements = node.elements, elements.indices.contains(index) else { return nil }
                node = elements[index]
            }
        }
        return node
    }

    // MARK: Changing

    /// Puts `value` where another value is now.
    mutating func set(_ value: JSON, at path: [Step]) throws {
        guard let node = node(at: path) else { throw EditError(description: "there is nothing to replace") }
        try splice(node.range, render(value, indent: lineIndent(of: node.range.lowerBound)))
    }

    /// Adds a member at the end of an object.
    mutating func add(_ key: String, _ value: JSON, toObjectAt path: [Step]) throws {
        guard let object = node(at: path), let entries = object.entries else {
            throw EditError(description: "expected an object")
        }
        guard let last = entries.last else {
            let indent = lineIndent(of: object.range.lowerBound)
            return try splice(object.range, render(.object([JSON.Member(key, value)]), indent: indent))
        }
        let name = JSON.string(key).serialized()
        let end = last.value.range.upperBound
        if startsLine(last.keyRange.lowerBound) {
            let indent = lineIndent(of: last.keyRange.lowerBound)
            try splice(end..<end, "," + newline + indent + name + ": " + render(value, indent: indent))
        } else {
            // The members stand on one line, so the new one joins them.
            try splice(end..<end, ", " + name + ": " + value.serialized(.oneLine))
        }
    }

    /// Adds an item at the end of an array.
    mutating func append(_ value: JSON, toArrayAt path: [Step]) throws {
        guard let array = node(at: path), let elements = array.elements else {
            throw EditError(description: "expected an array")
        }
        guard let last = elements.last else {
            let indent = lineIndent(of: array.range.lowerBound)
            return try splice(array.range, render(.array([value]), indent: indent))
        }
        let end = last.range.upperBound
        if startsLine(last.range.lowerBound) {
            let indent = lineIndent(of: last.range.lowerBound)
            try splice(end..<end, "," + newline + indent + render(value, indent: indent))
        } else {
            try splice(end..<end, ", " + value.serialized(.oneLine))
        }
    }

    /// Takes out a member or an item, with the comma that goes with it.
    mutating func remove(at path: [Step]) throws {
        guard let step = path.last, let parent = node(at: Array(path.dropLast())) else {
            throw EditError(description: "there is nothing to remove")
        }
        // What the container holds, each from its first byte to its last.
        let items: [Range<Int>]
        let index: Int?
        let empty: String
        switch (step, parent.content) {
        case (.key(let key), .object(let entries)):
            items = entries.map { $0.keyRange.lowerBound..<$0.value.range.upperBound }
            index = entries.firstIndex(where: { $0.key == key })
            empty = "{}"
        case (.index(let position), .array(let elements)):
            items = elements.map(\.range)
            index = elements.indices.contains(position) ? position : nil
            empty = "[]"
        default:
            throw EditError(description: "there is nothing to remove")
        }
        guard let index else { throw EditError(description: "there is nothing to remove") }

        if items.count == 1 {
            try splice(parent.range, empty)
        } else if index < items.count - 1 {
            // The next one moves up into its place, white space and all.
            try splice(items[index].lowerBound..<items[index + 1].lowerBound, "")
        } else {
            // The last one goes together with the comma before it.
            try splice(items[index - 1].upperBound..<items[index].upperBound, "")
        }
    }

    // MARK: The way this file is written

    private var newline: String {
        var previous: UInt8 = 0
        for byte in bytes {
            if byte == 0x0A { return previous == 0x0D ? "\r\n" : "\n" }
            previous = byte
        }
        return "\n"
    }

    /// One level of indentation: what the first member of the file is
    /// indented by, or two spaces if the file does not say.
    private var unit: String {
        let first = root.entries?.first?.keyRange.lowerBound ?? root.elements?.first?.range.lowerBound
        if let first, startsLine(first) {
            let indent = lineIndent(of: first)
            if !indent.isEmpty { return indent }
        }
        return "  "
    }

    private func isBlank(_ byte: UInt8) -> Bool { byte == 0x20 || byte == 0x09 }

    /// The white space that begins the line `offset` is on.
    private func lineIndent(of offset: Int) -> String {
        var start = min(offset, bytes.count)
        while start > 0, bytes[start - 1] != 0x0A { start -= 1 }
        var end = start
        while end < bytes.count, isBlank(bytes[end]) { end += 1 }
        return String(decoding: bytes[start..<end], as: UTF8.self)
    }

    /// Whether nothing but white space stands before `offset` on its line.
    private func startsLine(_ offset: Int) -> Bool {
        var index = offset
        while index > 0, isBlank(bytes[index - 1]) { index -= 1 }
        return index > 0 && bytes[index - 1] == 0x0A
    }

    /// A value written out to stand on a line indented by `indent`.
    private func render(_ value: JSON, indent: String) -> String {
        // A line break inside a string is written as an escape, so every
        // one in this text is a break between members.
        value.serialized(.pretty(indent: indent, unit: unit)).replacingOccurrences(of: "\n", with: newline)
    }

    private mutating func splice(_ range: Range<Int>, _ text: String) throws {
        var changed = bytes
        changed.replaceSubrange(range, with: Array(text.utf8))
        // Whatever happens, a file that was JSON stays JSON.
        guard let parsed = try? JSONParser.parse(changed) else {
            throw EditError(description: "the change would not leave valid JSON")
        }
        bytes = changed
        root = parsed
    }
}

/// The part of an agent's settings that lists its hooks:
///
///     {"hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": "…"}]}]}}
///
/// An event has groups, and a group has handlers. Claude Code, Codex and
/// Gemini CLI all write it this way.
enum HookSettings {
    struct ShapeError: Error, Equatable, CustomStringConvertible {
        var description: String
    }

    /// The text with `handler` under `event`, or nil if it is there
    /// already. `isOurs` tells a handler credvalet put there, by its command,
    /// so that running setup twice corrects the one entry and does not
    /// add a second.
    static func install(_ handler: JSON, event: String, in text: String?, isOurs: (String) -> Bool) throws -> String? {
        let group: JSON = .object([JSON.Member("hooks", .array([handler]))])
        guard let text, text.contains(where: { !$0.isWhitespace }) else {
            let document: JSON = .object([JSON.Member("hooks", .object([JSON.Member(event, .array([group]))]))])
            return document.serialized(.pretty(indent: "", unit: "  ")) + "\n"
        }
        var document = try JSONDocument(text)
        guard document.root.entries != nil else { throw ShapeError(description: "it does not hold a JSON object") }
        try checkNames(in: document, event: event)
        let hooks: [JSONDocument.Step] = [.key("hooks")]
        let list = hooks + [.key(event)]

        guard let hooksNode = document.node(at: hooks) else {
            try document.add("hooks", .object([JSON.Member(event, .array([group]))]), toObjectAt: [])
            return document.text
        }
        guard hooksNode.entries != nil else { throw ShapeError(description: "its \"hooks\" is not an object") }
        guard let listNode = document.node(at: list) else {
            try document.add(event, .array([group]), toObjectAt: hooks)
            return document.text
        }
        guard listNode.elements != nil else { throw ShapeError(description: "its \"hooks.\(event)\" is not a list") }

        if let found = find(in: document, event: event, isOurs: isOurs) {
            let path = list + [.index(found.group), .key("hooks"), .index(found.handler)]
            if document.node(at: path)?.json == handler { return nil }
            try document.set(handler, at: path)
            return document.text
        }
        try document.append(group, toArrayAt: list)
        return document.text
    }

    /// Refuses a file in which a name on the way to the hooks stands
    /// twice in one object: two `hooks` members, for one.
    ///
    /// JSON allows that, and does not say which of the two counts. Most
    /// programs take the last, and the reader here takes the first. A
    /// change made to the one would be a change the agent never sees, and
    /// a hook looked for in the one could be running from the other. So
    /// the file is not one credvalet can read with certainty.
    private static func checkNames(in document: JSONDocument, event: String) throws {
        func once(_ name: String, in node: JSONNode, called title: String) throws {
            guard (node.entries ?? []).filter({ $0.key == name }).count <= 1 else {
                throw ShapeError(description: "\(title) is there more than once, and programs differ in which one they read")
            }
        }
        try once("hooks", in: document.root, called: "its \"hooks\"")
        guard let hooks = document.node(at: [.key("hooks")]) else { return }
        try once(event, in: hooks, called: "its \"hooks.\(event)\"")
        guard let groups = document.node(at: [.key("hooks"), .key(event)])?.elements else { return }
        for group in groups {
            try once("hooks", in: group, called: "the \"hooks\" of an entry in its \"hooks.\(event)\"")
            for handler in group.entry("hooks")?.value.elements ?? [] {
                try once("command", in: handler, called: "the \"command\" of a hook in its \"hooks.\(event)\"")
            }
        }
    }

    /// The text without credvalet's handler under `event`, or nil if there was
    /// none. What the handler stood in goes with it if nothing else is in
    /// there: its group, the event, and `hooks` itself.
    static func remove(event: String, from text: String, isOurs: (String) -> Bool) throws -> String? {
        var document = try JSONDocument(text)
        try checkNames(in: document, event: event)
        let hooks: [JSONDocument.Step] = [.key("hooks")]
        let list = hooks + [.key(event)]
        var changed = false
        while let found = find(in: document, event: event, isOurs: isOurs) {
            let group = list + [.index(found.group)]
            if found.handlers > 1 {
                try document.remove(at: group + [.key("hooks"), .index(found.handler)])
            } else if found.groups > 1 {
                try document.remove(at: group)
            } else if (document.node(at: hooks)?.entries?.count ?? 0) > 1 {
                try document.remove(at: list)
            } else {
                try document.remove(at: hooks)
            }
            changed = true
        }
        return changed ? document.text : nil
    }

    /// Whether a JSON text is an object with nothing in it.
    static func isEmptyObject(_ text: String) -> Bool {
        (try? JSON.parse(text))?.members?.isEmpty ?? false
    }

    private struct Found {
        var group: Int
        var handler: Int
        /// How many handlers the group has, and how many groups the event.
        var handlers: Int
        var groups: Int
    }

    private static func find(in document: JSONDocument, event: String, isOurs: (String) -> Bool) -> Found? {
        guard let groups = document.node(at: [.key("hooks"), .key(event)])?.elements else { return nil }
        for (groupIndex, group) in groups.enumerated() {
            guard let handlers = group.entry("hooks")?.value.elements else { continue }
            for (handlerIndex, handler) in handlers.enumerated() {
                guard let command = handler.entry("command")?.value.json.string, isOurs(command) else { continue }
                return Found(group: groupIndex, handler: handlerIndex, handlers: handlers.count, groups: groups.count)
            }
        }
        return nil
    }
}
