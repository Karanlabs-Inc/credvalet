import Foundation
import CredValetCore

/// How a secret is attached to a request, as a person picks it from a list.
///
/// A recipe can be anything: several headers, values built from other
/// fields. The forms here are the handful almost every service uses. A
/// recipe that is none of them, such as one from the service catalog, is
/// kept as it is under `preset`.
struct AuthSetting: Equatable {
    enum Form: String, CaseIterable, Identifiable {
        case none
        case bearer
        case header
        case query
        case basic
        case pathPrefix
        case preset

        var id: String { rawValue }

        var title: String {
            switch self {
            case .none: return "Not sent in requests"
            case .bearer: return "Authorization: Bearer"
            case .header: return "Another header"
            case .query: return "A query parameter"
            case .basic: return "Basic authentication"
            case .pathPrefix: return "Part of the path"
            case .preset: return "As set up"
            }
        }
    }

    var form: Form = .none
    var headerName = ""
    /// Text before the secret in the header's value, such as `Token `.
    var headerPrefix = ""
    var queryName = ""
    /// The user name for basic authentication. The secret is the password.
    var username = ""
    /// The path before the secret, such as `/bot`.
    var pathPrefix = ""
    /// A recipe taken as it is.
    var preset: AuthRecipe?

    init() {}

    /// Reads a recipe, recognizing the simple forms.
    init(_ recipe: AuthRecipe?) {
        guard let recipe, !recipe.isEmpty else { return }
        let secret = "{secret}"
        func isLiteral(_ text: String) -> Bool { !text.contains("{") && !text.contains("}") }

        if recipe == .bearer {
            form = .bearer
        } else if recipe.headers.count == 1, recipe.query.isEmpty, recipe.pathPrefix == nil, recipe.basic == nil,
                  let (name, template) = recipe.headers.first, template.hasSuffix(secret),
                  isLiteral(String(template.dropLast(secret.count))) {
            form = .header
            headerName = name
            headerPrefix = String(template.dropLast(secret.count))
        } else if recipe.query.count == 1, recipe.headers.isEmpty, recipe.pathPrefix == nil, recipe.basic == nil,
                  let (name, template) = recipe.query.first, template == secret {
            form = .query
            queryName = name
        } else if let basic = recipe.basic, recipe.headers.isEmpty, recipe.query.isEmpty, recipe.pathPrefix == nil,
                  basic.password == secret, isLiteral(basic.username) {
            form = .basic
            username = basic.username
        } else if let prefix = recipe.pathPrefix, recipe.headers.isEmpty, recipe.query.isEmpty, recipe.basic == nil,
                  prefix.hasSuffix(secret), isLiteral(String(prefix.dropLast(secret.count))) {
            form = .pathPrefix
            pathPrefix = String(prefix.dropLast(secret.count))
        } else {
            form = .preset
            preset = recipe
        }
    }

    /// The forms to offer. "As set up" only makes sense when there is
    /// something set up.
    var availableForms: [Form] {
        Form.allCases.filter { $0 != .preset || preset != nil }
    }

    /// The recipe this describes, or nil for "not sent in requests".
    func recipe() throws -> AuthRecipe? {
        let recipe: AuthRecipe?
        switch form {
        case .none:
            recipe = nil
        case .bearer:
            recipe = .bearer
        case .header:
            let name = headerName.trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty else { throw CredValetError.invalid("name the header the secret is sent in") }
            guard !headerPrefix.contains("{"), !headerPrefix.contains("}") else {
                throw CredValetError.invalid("the text before the secret cannot contain '{' or '}'")
            }
            recipe = .header(name, prefix: headerPrefix)
        case .query:
            let name = queryName.trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty else { throw CredValetError.invalid("name the query parameter the secret is sent in") }
            recipe = .query(name)
        case .basic:
            let name = username.trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty else { throw CredValetError.invalid("basic authentication needs a user name") }
            guard !name.contains("{"), !name.contains("}") else {
                throw CredValetError.invalid("the user name cannot contain '{' or '}'")
            }
            recipe = AuthRecipe(basic: .init(username: name, password: "{secret}"))
        case .pathPrefix:
            let prefix = pathPrefix.trimmingCharacters(in: .whitespaces)
            guard prefix.hasPrefix("/") else { throw CredValetError.invalid("the path before the secret must start with '/'") }
            guard !prefix.contains("{"), !prefix.contains("}") else {
                throw CredValetError.invalid("the path before the secret cannot contain '{' or '}'")
            }
            recipe = AuthRecipe(pathPrefix: prefix + "{secret}")
        case .preset:
            recipe = preset
        }
        try recipe?.validate()
        return recipe
    }

    /// The recipe in one line, or why it is not a valid one yet.
    var summary: String {
        do {
            guard let recipe = try recipe() else { return "The secret is not attached to requests." }
            return recipe.summary
        } catch {
            return CredValetError.wrap(error).message
        }
    }
}

/// A plain field as it is typed into a form.
struct PlainFieldDraft: Equatable, Identifiable {
    let id: UUID
    var name: String
    var value: String
    /// Needed by the service's recipe. It cannot be removed and must have
    /// a value.
    var required: Bool
    /// Proposed because records of this kind usually have it. Sent only
    /// if it has a value.
    var suggested: Bool

    init(id: UUID = UUID(), name: String, value: String = "", required: Bool = false, suggested: Bool = false) {
        self.id = id
        self.name = name
        self.value = value
        self.required = required
        self.suggested = suggested
    }
}

/// Reads the lists a person types into a form.
enum FormParsing {
    /// Splits on commas, spaces and line breaks.
    ///
    /// Line breaks are asked for with `isNewline`, here and below. A
    /// carriage return and a line feed together are one character, which
    /// is equal to neither "\n" nor "\r", and text pasted from a file
    /// that a Windows program wrote has them.
    static func words(_ text: String) -> [String] {
        text.split(whereSeparator: { $0 == "," || $0 == " " || $0 == "\t" || $0.isNewline })
            .map(String.init)
    }

    /// Host patterns, checked and written the way the vault stores them.
    static func hosts(_ text: String) throws -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        for word in words(text) {
            let pattern = try HostPattern(word).description
            if seen.insert(pattern).inserted { result.append(pattern) }
        }
        return result
    }

    /// Tags, separated by commas or line breaks. A tag may contain spaces.
    static func tags(_ text: String) -> [String] {
        var seen = Set<String>()
        return text.split(whereSeparator: { $0 == "," || $0.isNewline })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && seen.insert($0).inserted }
    }

    /// The lines of a text that have something on them, without the
    /// space around it.
    static func lines(_ text: String) -> [String] {
        text.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    /// Access rules, one per line, in the short form `deny DELETE /v1/**`.
    static func rules(_ text: String) throws -> [AccessRule] {
        try lines(text).map { try AccessRule(parsing: $0) }
    }

    /// Plain fields as the daemon takes them. Fields left empty are
    /// dropped unless they are required.
    static func fields(_ drafts: [PlainFieldDraft], service: String?) throws -> [String: String] {
        var result: [String: String] = [:]
        for draft in drafts {
            let name = draft.name.trimmingCharacters(in: .whitespaces)
            let value = draft.value.trimmingCharacters(in: .whitespacesAndNewlines)
            if name.isEmpty, value.isEmpty { continue }
            guard !name.isEmpty else { throw CredValetError.invalid("a field with a value needs a name") }
            try Field.validateName(name)
            guard result[name] == nil else { throw CredValetError.invalid("there are two fields named '\(name)'") }
            if value.isEmpty {
                guard draft.required else { continue }
                throw CredValetError.invalid("\(service ?? "this service") needs a value for '\(name)'")
            }
            result[name] = value
        }
        return result
    }

    static func nonEmpty(_ text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}

/// A rule for all records, as typed: a host and the short form of a rule.
struct RuleForm: Equatable {
    /// A host pattern, or `*` for every host.
    var host = "*"
    /// `deny DELETE`, `ask POST /v1/charges`, `limit * /** 120/min`.
    var text = ""

    static let examples = ["deny DELETE", "ask POST /v1/charges", "limit * /** 120/min"]

    /// How a rule for all records is written.
    static let help =
        "Start with deny, ask or limit, then the methods and a path, each optional. "
        + "A limit rule ends with its rate and refuses requests beyond it. "
        + "Examples: \(examples.joined(separator: "   ·   "))"

    static let recordExamples = ["allow GET", "ask POST /v1/charges", "deny DELETE /v1/**", "limit * /** 120/min"]

    /// How the rules of one record are written.
    static let recordHelp =
        "One rule per line. The first that matches decides, except that a limit rule only counts "
        + "and refuses once its rate is used up. "
        + "Examples: \(recordExamples.joined(separator: ", "))"

    /// The rule to add. Throws what the daemon would say about it, before
    /// anything is sent.
    func rule() throws -> (host: String, rule: AccessRule) {
        let host = self.host.trimmingCharacters(in: .whitespaces)
        let rule = try AccessRule(parsing: text.trimmingCharacters(in: .whitespacesAndNewlines))
        let global = GlobalRule(host: host.isEmpty ? "*" : host, rule: rule)
        try global.validate()
        return (global.host, global.rule)
    }
}
