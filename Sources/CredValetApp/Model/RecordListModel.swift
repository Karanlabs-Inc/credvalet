import Foundation
import CredValetCore

/// How the list of records is arranged: by project when browsing, by how
/// well each record matches when searching.
enum RecordListModel {
    /// The records of one project.
    struct Group: Identifiable, Equatable {
        /// Nil for records whose name has a single part.
        var project: String?
        var records: [RecordInfo]

        var id: String { project ?? "" }
        var title: String { project ?? RecordListModel.noProject }
    }

    /// What the list shows.
    enum Listing: Equatable {
        /// No search: every record under its project, by name.
        case grouped([Group])
        /// A search: best match first, across projects.
        case ranked([RecordInfo])

        var records: [RecordInfo] {
            switch self {
            case .grouped(let groups): return groups.flatMap(\.records)
            case .ranked(let records): return records
            }
        }

        var isEmpty: Bool { records.isEmpty }
    }

    static let noProject = "No project"

    /// The project a record belongs to: the first part of its name.
    ///
    /// A name with a single part, such as `github`, has no project. Putting
    /// it in a group named after itself would only repeat the name.
    static func project(of ref: Ref) -> String? {
        let segments = ref.segments
        return segments.count > 1 ? segments[0] : nil
    }

    /// A record's name inside its group: the name without the project.
    static func name(inGroup ref: Ref) -> String {
        let segments = ref.segments
        return segments.count > 1 ? segments.dropFirst().joined(separator: "/") : ref.path
    }

    /// Records under their projects. Projects are in alphabetical order,
    /// records without one come last, and records within a group are by name.
    static func groups(_ records: [RecordInfo]) -> [Group] {
        var byProject: [String: [RecordInfo]] = [:]
        var loose: [RecordInfo] = []
        for record in records {
            if let project = project(of: record.ref) {
                byProject[project, default: []].append(record)
            } else {
                loose.append(record)
            }
        }
        var groups = byProject.keys.sorted().map { project in
            Group(project: project, records: (byProject[project] ?? []).sorted { $0.ref < $1.ref })
        }
        if !loose.isEmpty {
            groups.append(Group(project: nil, records: loose.sorted { $0.ref < $1.ref }))
        }
        return groups
    }

    /// The kinds that occur, in the order the app lists kinds.
    static func kinds(in records: [RecordInfo]) -> [RecordKind] {
        let present = Set(records.map(\.kind))
        return RecordKind.allCases.filter(present.contains)
    }

    /// Keeps records of the chosen kinds. No choice means every kind.
    static func filter(_ records: [RecordInfo], kinds: Set<RecordKind>) -> [RecordInfo] {
        kinds.isEmpty ? records : records.filter { kinds.contains($0.kind) }
    }

    /// What to show.
    ///
    /// - Parameters:
    ///   - all: every record.
    ///   - query: what the person typed in the search field.
    ///   - kinds: the kinds to keep. Empty means all.
    ///   - search: finds the records that match a query, best first. The
    ///     daemon does this, so the app and `credvalet find` agree on what
    ///     matches.
    static func listing(
        all: [RecordInfo], query: String, kinds: Set<RecordKind>, search: (String) -> [RecordInfo]
    ) -> Listing {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return .grouped(groups(filter(all, kinds: kinds)))
        }
        return .ranked(filter(search(trimmed), kinds: kinds))
    }

    /// The record to select after the list changed: the one that was
    /// selected if it is still listed, otherwise none.
    static func selection(keeping current: Ref?, in listing: Listing) -> Ref? {
        guard let current, listing.records.contains(where: { $0.ref == current }) else { return nil }
        return current
    }

    /// One line under a record's name: its service, if it has one, and
    /// what kind of thing it is.
    static func subtitle(of record: RecordInfo) -> String {
        var parts: [String] = []
        if let service = record.service, !service.isEmpty {
            parts.append(ServiceCatalog.definition(id: service)?.name ?? Shown.line(service, limit: 60))
        }
        parts.append(record.kind.displayName)
        return parts.joined(separator: " · ")
    }
}

/// What the app says about each security level.
enum LevelInfo {
    /// How the level is named in a list of choices.
    static func title(_ level: SecurityLevel) -> String {
        switch level {
        case .open: return "Open"
        case .standard: return "Standard"
        case .strict: return "Strict"
        case .offLimits: return "Off limits to agents"
        }
    }

    /// One line on what the level means for an agent.
    static func explanation(_ level: SecurityLevel) -> String {
        switch level {
        case .open:
            return "Agents may use it without asking. Every use is still logged."
        case .standard:
            return "You approve the first use. That agent may then use it for a while without asking again."
        case .strict:
            return "You approve every single use."
        case .offLimits:
            return "No agent can use it, and none is told that it exists. Only you, here."
        }
    }

    static func icon(_ level: SecurityLevel) -> Icon {
        switch level {
        case .open: return .lockSlash
        case .standard: return .shieldCheck
        case .strict: return .lock
        case .offLimits: return .prohibition
        }
    }

    /// Why a record of this kind has no hosts, for the place where the
    /// hosts would be.
    ///
    /// - Parameter hadDestination: the record has hosts or a recipe from
    ///   when it was of another kind, and saving takes them away.
    static func neverSent(_ kind: RecordKind, hadDestination: Bool) -> String {
        let text: String
        switch kind {
        case .sshKey, .privateKey:
            text = "A key like this is used by signing with it. It is never sent in a request, "
                + "so the record has no hosts to send it to."
        case .recoveryCodes:
            text = "Recovery codes are for you to type. They are never sent in a request, "
                + "so the record has no hosts to send them to."
        case .server:
            text = "A server record says where a machine is and how to log in to it. Its password is never sent "
                + "in a request, so the record has no hosts to send it to. The machine's own address goes into the field named host."
        case .apiKey, .token, .login, .database, .custom:
            text = "A record of this kind is never sent in a request."
        }
        return hadDestination ? text + " Saving removes the hosts and the way of sending that this record had." : text
    }

    static let handOverTitle = "May be handed to programs"
    static let handOverExplanation =
        "If on, an approved program can receive the value in its environment, read it and pass it on. "
        + "If off, the value never leaves \(Brand.displayName): it can only be used in requests \(Brand.displayName) sends itself."

    static let writeOnceTitle = "Write once"
    static let writeOnceExplanation =
        "The value can still be used, but it can never be shown or copied again, not even here."
    static let writeOnceConfirmation =
        "After this, the value of this record cannot be shown or copied again, here or anywhere. "
        + "It can still be used. Keep a copy elsewhere if you may need to read it."
}

/// Lines a person can copy to use a record.
enum UsageHints {
    struct Hint: Identifiable, Equatable {
        var title: String
        var command: String
        var id: String { command }
    }

    /// The reference to a record, as written in an environment file or
    /// said to an agent.
    static func reference(_ ref: Ref) -> String { ref.url }

    static func hints(for record: RecordInfo) -> [Hint] {
        var hints: [Hint] = []
        let uses = record.uses
        // Handed to the program, or put into its requests by the proxy:
        // either way it is one command.
        if uses.contains("run") || uses.contains("proxy") {
            let command = record.envName != nil
                ? "\(Brand.cli) run --with \(record.ref.path) -- <command>"
                : "\(Brand.cli) run -e NAME=\(record.ref.url) -- <command>"
            hints.append(Hint(title: "Run a program with it", command: command))
        }
        if uses.contains("http"), let host = record.hosts.first {
            hints.append(Hint(
                title: "Send a request with it",
                command: "\(Brand.cli) http \(record.ref.path) GET \(exampleURL(forHost: host))"))
        }
        if uses.contains("ssh"), record.kind == .server {
            hints.append(Hint(title: "Open an SSH connection", command: "\(Brand.cli) ssh \(record.ref.path)"))
        }
        hints.append(Hint(title: "Refer to it without the value", command: reference(record.ref)))
        return hints
    }

    /// A URL on one of the record's hosts, to show the shape of a request.
    static func exampleURL(forHost pattern: String) -> String {
        var host = pattern
        var scheme = "https"
        if let range = host.range(of: "://") {
            scheme = String(host[..<range.lowerBound])
            host = String(host[range.upperBound...])
        }
        // `*.example.com` stands for any name under example.com.
        if host.hasPrefix("*.") { host = "<name>." + host.dropFirst(2) }
        return "\(scheme)://\(host)/..."
    }
}
