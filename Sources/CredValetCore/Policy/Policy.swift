import Foundation

/// Who is asking.
///
/// The daemon derives this from the process that connected, by walking up
/// its ancestors until it finds a program it recognizes as an agent. It is
/// used to label prompts and log entries and to scope approvals. It is not
/// a security boundary: a process can arrange to look like something else,
/// which is why no operation is offered to a "person" that is withheld from
/// an agent.
public struct Requester: Codable, Sendable, Hashable {
    /// `claude-code`, `codex`, `terminal`, `unknown`, ...
    public var label: String
    public var isAgent: Bool
    /// The process that connected to the socket.
    public var processID: Int32
    /// The process approvals are tied to: the agent found among the
    /// caller's ancestors, or else the nearest shell above the caller, or
    /// else the caller itself.
    public var rootProcessID: Int32
    /// When the root process started, to tell it from a later process that
    /// reuses its id.
    public var rootStartTime: Double?
    /// Path of the connecting program.
    public var executable: String?

    public init(
        label: String, isAgent: Bool, processID: Int32, rootProcessID: Int32,
        rootStartTime: Double? = nil, executable: String? = nil
    ) {
        self.label = label
        self.isAgent = isAgent
        self.processID = processID
        self.rootProcessID = rootProcessID
        self.rootStartTime = rootStartTime
        self.executable = executable
    }

    /// Approvals are scoped to this: one running agent session.
    public var scope: String {
        "\(label):\(rootProcessID):\(Int(rootStartTime ?? 0))"
    }

    /// False when the process behind the request could not be looked at,
    /// for example because it was gone by then. Its scope is then no more
    /// than a process id, which a later process may be given again, so
    /// nothing is remembered for it.
    public var canHoldApprovals: Bool { rootStartTime != nil }

    /// Short text for prompts and logs: `claude-code (pid 4242)`.
    public var summary: String { "\(label) (pid \(rootProcessID))" }
}

/// The program an approval was given for, where a secret goes to whichever
/// program holds a port: a plain-http host on this machine.
///
/// A process id is a number that is given out again, so the program is
/// known by its id together with the time it started.
public struct ApprovedListener: Codable, Sendable, Equatable {
    public var processID: Int32
    public var startTime: Double
    /// Path of the program, for telling the person what it was.
    public var executable: String

    public init(processID: Int32, startTime: Double, executable: String) {
        self.processID = processID
        self.startTime = startTime
        self.executable = executable
    }

    /// `/usr/bin/python3 (pid 4242)`
    public var summary: String { "\(Self.shown(executable)) (pid \(processID))" }

    /// A path as a line of a prompt can carry it.
    ///
    /// A path is whatever its owner called it, brackets and commas and
    /// all, and the line it stands in goes on to say things about the
    /// program: its process id, who started it. A path that could be read
    /// as part of those is put in quotes, so it is seen to be one name.
    public static func shown(_ path: String) -> String {
        guard !path.isEmpty else { return "a program whose path cannot be read" }
        let plain = path.unicodeScalars.allSatisfy { scalar in
            switch scalar {
            case "a"..."z", "A"..."Z", "0"..."9", "/", ".", "_", "-", "+", "@", " ": return true
            default: return false
            }
        }
        guard !plain else { return path }
        return "\"" + path.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }
}

/// An approval a person gave: this requester may use this record until it
/// expires.
public struct Grant: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var recordID: UUID
    public var ref: Ref
    public var requesterScope: String
    public var requesterLabel: String
    public var createdAt: Date
    public var expiresAt: Date
    /// Grants made together by `credvalet session start` share this.
    public var session: String?
    public var uses: Int
    /// Whether the approval included handing the secret to a program. An
    /// approval given for a request the daemon makes itself says nothing
    /// about that, and does not cover it.
    public var handsOver: Bool
    /// What the approval is limited to, when a record can be used for
    /// more than one thing: an SSH key approved for signing commits is
    /// not thereby approved for logging in to servers. In words, as shown
    /// to the person: "SSH logins as 'deploy'". Nil covers every purpose.
    public var purpose: String?
    /// The programs the approval reaches on this machine, by the address
    /// they listen on (`127.0.0.1:3000`).
    ///
    /// A plain-http host on this machine is whoever holds the port, so an
    /// approval for one is an approval for the program that held it when
    /// the person said yes, and for no other. An address that is not in
    /// here has not been approved, whatever else the approval covers.
    public var listeners: [String: ApprovedListener]?

    public init(
        id: String = Grant.makeID(), recordID: UUID, ref: Ref, requesterScope: String,
        requesterLabel: String, createdAt: Date = Date(), expiresAt: Date,
        session: String? = nil, uses: Int = 0, handsOver: Bool = false, purpose: String? = nil,
        listeners: [String: ApprovedListener]? = nil
    ) {
        self.id = id
        self.recordID = recordID
        self.ref = ref
        self.requesterScope = requesterScope
        self.requesterLabel = requesterLabel
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.session = session
        self.uses = uses
        self.handsOver = handsOver
        self.purpose = purpose
        self.listeners = listeners
    }

    /// Whether this approval is enough for the given kind of use, for the
    /// given purpose.
    public func covers(_ use: SecretUse, purpose: String? = nil) -> Bool {
        guard handsOver || !use.handsOver else { return false }
        return self.purpose == nil || self.purpose == purpose
    }

    public static func makeID() -> String {
        String(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(10)).lowercased()
    }

    public func isActive(at date: Date = Date()) -> Bool { expiresAt > date }
}

/// The way a secret is about to be used.
public enum SecretUse: String, Codable, Sendable {
    /// The daemon sends an HTTP request with it.
    case http
    /// The proxy inserts it into a request a child process made.
    case proxy
    /// It is placed in a child process's environment.
    case environment
    /// It signs an SSH authentication challenge or a git commit.
    case ssh
    /// A field of the record that is not a secret is placed in a child
    /// process's environment: a host name, an account id. Whoever may
    /// describe the record can read that field, so nothing is handed over
    /// and a record whose secret stays in the vault allows it. It is a use
    /// all the same: the daemon starts a program for it, and a person is
    /// asked as for any other.
    case field

    /// Whether the secret leaves the daemon. In every other use the daemon
    /// keeps it and does the work itself.
    public var handsOver: Bool { self == .environment }
}

/// The shape of an HTTP request, as far as policy cares.
public struct RequestShape: Sendable, Equatable {
    public var scheme: String
    public var host: String
    public var port: Int?
    public var method: String
    public var path: String

    public init(scheme: String, host: String, port: Int?, method: String, path: String) {
        self.scheme = scheme
        self.host = host
        self.port = port
        self.method = method.uppercased()
        self.path = path
    }

    /// `POST https://api.example.com/v1/things`, without the query string,
    /// which may carry data that does not belong in a prompt or a log.
    /// This is what a person approves, so the path is shown in a form that
    /// cannot be made to read as another path.
    public var summary: String {
        var text = "\(method) \(scheme)://\(host)"
        if let port, port != HostPattern.defaultPort(for: scheme) { text += ":\(port)" }
        return text + RequestPath.display(path)
    }

    /// `https://host`, with the port when it is not the default one.
    public var origin: String {
        var text = "\(scheme)://\(host)"
        if let port, port != HostPattern.defaultPort(for: scheme) { text += ":\(port)" }
        return text
    }

    /// Set when the path is written in a way servers may read differently
    /// from how it looks. Shown to the person who approves the request.
    public var pathNote: String? {
        RequestPath.isUnusual(path)
            ? "The path has encoded separators or unusual characters. A server may read it differently from how it looks."
            : nil
    }
}

/// What policy says about one use of one record.
public enum AccessDecision: Sendable, Equatable {
    /// Go ahead.
    case allow
    /// A person has to approve. If `rememberable`, the approval may become
    /// a grant that covers later uses.
    case ask(rememberable: Bool, reason: String)
    /// Refused.
    case deny(reason: String)

    public var isAllowed: Bool { self == .allow }
}

/// The rules that turn a record's settings into a decision.
///
/// This is pure: no clock, no storage, no prompts. The daemon supplies what
/// it knows (is there a grant, has a rate limit been hit) and acts on the
/// answer.
public enum Policy {
    /// Decides whether `record` may be used in the given way.
    ///
    /// - Parameters:
    ///   - request: the HTTP request, for uses that have one.
    ///   - hasGrant: whether an unexpired approval covers this requester.
    ///   - globalRules: rules that apply to all records.
    ///   - levelSatisfied: true when a person has already agreed to this
    ///     use as part of something larger, as with each request of a
    ///     command they approved. The record's level is then not asked
    ///     about again. Hosts and rules still decide.
    ///   - overLimit: asked with a rule's stable key when the rule has a rate
    ///     limit; returns true if the limit is already used up.
    public static func decide(
        record: Record, use: SecretUse, request: RequestShape? = nil, hasGrant: Bool,
        levelSatisfied: Bool = false, globalRules: [GlobalRule] = [],
        overLimit: (_ key: String, _ limitPerMinute: Int) -> Bool = { _, _ in false }
    ) -> AccessDecision {
        let decision = evaluate(
            record: record, use: use, request: request, hasGrant: hasGrant, levelSatisfied: levelSatisfied,
            globalRules: globalRules, overLimit: overLimit)
        // A person can only approve what they can read in full.
        if case .ask = decision, let request, !RequestPath.isShownInFull(request.path) {
            return .deny(reason:
                "this request needs approval, and its path is too long to show in full "
                + "(the limit is \(RequestPath.displayLimit) bytes)")
        }
        return decision
    }

    private static func evaluate(
        record: Record, use: SecretUse, request: RequestShape?, hasGrant: Bool, levelSatisfied: Bool,
        globalRules: [GlobalRule],
        overLimit: (_ key: String, _ limitPerMinute: Int) -> Bool
    ) -> AccessDecision {
        if record.level == .offLimits {
            return .deny(reason: "\(record.ref) is off limits to agents")
        }
        if use == .http || use == .proxy, !record.kind.isSentInRequests {
            // Not reachable for a record stored by this version, which
            // cannot have hosts. It is here so that the answer does not
            // depend on what a vault file happens to say.
            return .deny(reason:
                "\(record.ref) is a record of kind '\(record.kind.displayName)', which is never sent in a request")
        }
        if use == .environment, !record.allowEnvironment {
            let instead = record.kind == .sshKey
                ? "use it with `\(Brand.cli) ssh`, which signs with it"
                : "use it through `\(Brand.cli) http` or the proxy"
            // Only a person can change that, and is asked when it is tried.
            return .deny(reason:
                "\(record.ref) may not be handed to a program; \(instead). "
                + "A person can allow it with `\(Brand.cli) edit \(record.ref) --allow-env true`")
        }

        var ruleAction: RuleAction?
        var ruleText: String?

        if let request {
            guard record.allowsHost(scheme: request.scheme, host: request.host, port: request.port) else {
                let hosts = record.hosts.map(\.description).joined(separator: ", ")
                return .deny(reason: "\(record.ref) may only be sent to \(hosts.isEmpty ? "(no hosts set)" : hosts), not to \(request.origin)")
            }
            if let shared = record.sharedWildcard(scheme: request.scheme, host: request.host, port: request.port) {
                return .deny(reason:
                    "\(record.ref) lists '\(shared.pattern)', which takes in every host under \(shared.domain), and anybody "
                    + "can have one there. Name the host that is yours first: "
                    + "`\(Brand.cli) edit \(record.ref) --host NAME.\(shared.domain)`")
            }
            guard !RequestPath.hasDotSegment(request.path) else {
                return .deny(reason:
                    "the path has a '.' or '..' part, or one a server could read as such. "
                    + "Write the path out in full.")
            }
            // Every matching global rule applies, and the strictest
            // outcome wins: deny, then a used-up limit, then ask. Stopping
            // at the first match would let a later-added rule be shadowed.
            var globalAsk: String?
            var globalLimitReached: String?
            for global in globalRules where global.matches(
                scheme: request.scheme, host: request.host, port: request.port,
                method: request.method, path: request.path)
            {
                if global.rule.action == .deny {
                    return .deny(reason: "blocked by rule: \(global.summary)")
                }
                if let limit = global.rule.limitPerMinute, overLimit("global:\(global.id)", limit) {
                    globalLimitReached = globalLimitReached ?? global.summary
                }
                if global.rule.action == .ask {
                    globalAsk = globalAsk ?? global.summary
                }
            }
            if let globalLimitReached {
                return .deny(reason: "rate limit reached: \(globalLimitReached)")
            }
            if let globalAsk {
                ruleAction = .ask
                ruleText = globalAsk
            }
            // The first matching rule decides. A limit is not a decision:
            // it is counted and the search goes on, so a limit at the top
            // of the list cannot hide the "ask" or "deny" below it.
            search: for (index, rule) in record.rules.enumerated()
            where rule.matches(method: request.method, path: request.path) {
                if let limit = rule.limitPerMinute, overLimit("record:\(record.id.uuidString):\(index)", limit) {
                    return .deny(reason: "rate limit reached: \(rule.summary)")
                }
                switch rule.action {
                case .limit:
                    continue search
                case .deny:
                    return .deny(reason: "blocked by rule: \(rule.summary)")
                case .ask:
                    ruleAction = .ask
                    ruleText = rule.summary
                case .allow:
                    // A global "ask" is not overridden by a record's "allow".
                    if ruleAction == nil { ruleAction = .allow }
                }
                break search
            }
        }

        switch ruleAction {
        case .ask:
            return .ask(rememberable: false, reason: "rule: \(ruleText ?? "ask")")
        case .allow:
            return .allow
        case .deny, .limit, .none:
            break
        }

        // What the record's level asks for has been dealt with already.
        if levelSatisfied, record.level != .offLimits { return .allow }

        switch record.level {
        case .open:
            return .allow
        case .standard:
            return hasGrant ? .allow : .ask(rememberable: true, reason: "\(record.ref) needs approval")
        case .strict:
            return .ask(rememberable: false, reason: "\(record.ref) needs approval every time")
        case .offLimits:
            return .deny(reason: "\(record.ref) is off limits to agents")
        }
    }
}

/// Counts events per key over the last minute, for rate limits.
///
/// A request is decided first and counted when it goes ahead, and a
/// person may be asked in between. Looking at the count and adding to it
/// later would let any number of requests made at the same moment all see
/// room under the limit. So a request takes a place when it is decided:
/// `hold` gives one out only while there is room, counting the places
/// others hold. The place becomes an event when the request goes ahead
/// (`settle`), and is given back when it does not (`release`).
public struct RateWindow: Sendable {
    private var events: [String: [Date]] = [:]
    private var held: [String: Set<UUID>] = [:]

    public init() {}

    /// Number of events recorded for `key` in the minute before `now`,
    /// and of places held for requests that are still being decided.
    public mutating func count(_ key: String, now: Date = Date()) -> Int {
        prune(key, now: now)
        return (events[key]?.count ?? 0) + (held[key]?.count ?? 0)
    }

    public mutating func record(_ key: String, now: Date = Date()) {
        prune(key, now: now)
        events[key, default: []].append(now)
    }

    /// Takes a place under `limit` for a request that is being decided.
    ///
    /// - Returns: the place, or nil if the limit leaves no room.
    public mutating func hold(_ key: String, limit: Int, now: Date = Date()) -> UUID? {
        guard count(key, now: now) < limit else { return nil }
        let place = UUID()
        held[key, default: []].insert(place)
        return place
    }

    /// The request went ahead: its place becomes an event at `now`.
    public mutating func settle(_ key: String, place: UUID, now: Date = Date()) {
        guard drop(key, place: place) else { return }
        record(key, now: now)
    }

    /// The request did not go ahead: its place is free again.
    public mutating func release(_ key: String, place: UUID) {
        _ = drop(key, place: place)
    }

    private mutating func drop(_ key: String, place: UUID) -> Bool {
        guard held[key]?.remove(place) != nil else { return false }
        if held[key]?.isEmpty == true { held[key] = nil }
        return true
    }

    private mutating func prune(_ key: String, now: Date) {
        guard let list = events[key] else { return }
        let cutoff = now.addingTimeInterval(-60)
        let kept = list.filter { $0 > cutoff }
        events[key] = kept.isEmpty ? nil : kept
    }
}
