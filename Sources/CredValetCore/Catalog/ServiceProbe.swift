import Foundation

/// A request that tells whether a service still takes a key, and does
/// nothing else.
///
/// It is an ordinary request made with the record's credential, to one of
/// the record's own hosts. So it is asked about, counted and logged like
/// any other use, and it needs nothing from the daemon that `credvalet http`
/// does not already offer.
///
/// A check belongs here only if the service documents the endpoint, it
/// reads and never writes, it costs nothing, and a made-up key was seen to
/// be turned away by it. An endpoint that also answers without a key is no
/// check at all.
public struct ServiceProbe: Sendable, Equatable {
    /// Where in an answer something is said.
    public enum Source: Sendable, Equatable {
        /// A response header.
        case header(String)
        /// A value in the JSON body, by the keys that lead to it.
        case body([String])
    }

    public let method: String
    /// The whole URL, on one of the service's hosts. With a recipe that
    /// puts the secret at the start of the path, this is what follows it.
    public let url: String
    /// Headers the service wants besides the credential.
    public let headers: [String: String]
    /// The statuses with which this service turns a key away.
    public let refused: Set<Int>
    /// Where the answer says what the key may do.
    public let scopes: Source?
    /// Where the answer says when the key ends.
    public let expiry: Source?

    init(
        _ url: String, headers: [String: String] = [:], refused: Set<Int> = [401],
        scopes: Source? = nil, expiry: Source? = nil
    ) {
        self.method = "GET"
        self.url = url
        self.headers = headers
        self.refused = refused
        self.scopes = scopes
        self.expiry = expiry
    }

    /// What the service's answer says about the key.
    public func read(status: Int, headers: [HeaderField], body: Data, timeZone: TimeZone = .current) -> KeyCheck {
        var check = KeyCheck(verdict: Self.verdict(status: status, refused: refused), status: status)
        guard check.verdict == .works else { return check }
        let json = try? JSONSerialization.jsonObject(with: body.prefix(1 << 20))
        func text(at source: Source?) -> Any? {
            switch source {
            case .header(let name):
                return headers.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.value
            case .body(let path):
                var value: Any? = json
                for key in path { value = (value as? [String: Any])?[key] }
                return value
            case nil:
                return nil
            }
        }
        check.scopes = Self.list(text(at: scopes))
        if let written = text(at: expiry) as? String {
            check.expiresAt = Timestamp.lenient(written, timeZone: timeZone)
        }
        return check
    }

    /// What a status means when nothing more is known about the service
    /// than the statuses it refuses a key with.
    public static func verdict(status: Int, refused: Set<Int> = [401]) -> KeyCheck.Verdict {
        if (200..<300).contains(status) { return .works }
        if refused.contains(status) { return .refused }
        // The service knew whose key it was, and said no to the request.
        if status == 403 { return .limited }
        return .unclear
    }

    /// Scopes as a list, however the service writes them: an array, or one
    /// text with commas or spaces in it.
    private static func list(_ value: Any?) -> [String]? {
        var items: [String]
        if let array = value as? [Any] {
            items = array.compactMap { $0 as? String }
        } else if let text = value as? String {
            items = text.split(whereSeparator: { $0 == "," || $0 == " " }).map(String.init)
        } else {
            return nil
        }
        items = items.map { Printable.clean($0.trimmingCharacters(in: .whitespaces), limit: 80) }.filter { !$0.isEmpty }
        return items.isEmpty ? nil : Array(items.prefix(100))
    }
}

/// What a service said when it was asked about a key.
public struct KeyCheck: Codable, Sendable, Equatable {
    public enum Verdict: String, Codable, Sendable {
        /// The service took the key.
        case works
        /// The service turned the key away.
        case refused
        /// The service knows the key and does not let it make this
        /// request, as with a key limited to a few operations.
        case limited
        /// The answer says nothing about the key: the service was busy,
        /// had trouble of its own, or does not have this endpoint.
        case unclear
    }

    public var verdict: Verdict
    public var status: Int
    /// What the key may do, in the service's own words.
    public var scopes: [String]?
    /// When the service says the key ends.
    public var expiresAt: Date?

    public init(verdict: Verdict, status: Int, scopes: [String]? = nil, expiresAt: Date? = nil) {
        self.verdict = verdict
        self.status = status
        self.scopes = scopes
        self.expiresAt = expiresAt
    }
}

extension ServiceCatalog {
    /// The check for a service, if credvalet has one.
    public static func probe(forService id: String) -> ServiceProbe? {
        probes[id.lowercased()]
    }

    /// The ids of the services that have a check, in order.
    public static var servicesWithProbe: [String] { probes.keys.sorted() }

    /// The services that have a check, by id.
    ///
    /// Each was sent a made-up key on 2026-12-20 and answered with one of
    /// the statuses listed as `refused` (401 where none is given).
    static let probes: [String: ServiceProbe] = [
        // Model providers
        "anthropic": ServiceProbe("https://api.anthropic.com/v1/models", headers: ["anthropic-version": "2023-06-01"]),
        "openai": ServiceProbe("https://api.openai.com/v1/models"),
        // Google answers a key it does not know with 400.
        "gemini": ServiceProbe("https://generativelanguage.googleapis.com/v1beta/models?pageSize=1", refused: [400, 401]),
        "xai": ServiceProbe("https://api.x.ai/v1/api-key", refused: [400, 401], scopes: .body(["acls"])),
        "groq": ServiceProbe("https://api.groq.com/openai/v1/models"),
        "mistral": ServiceProbe("https://api.mistral.ai/v1/models"),
        "openrouter": ServiceProbe("https://openrouter.ai/api/v1/key", expiry: .body(["data", "expires_at"])),
        "deepseek": ServiceProbe("https://api.deepseek.com/models"),
        "together": ServiceProbe("https://api.together.xyz/v1/models"),
        "cohere": ServiceProbe("https://api.cohere.com/v1/models"),
        "huggingface": ServiceProbe(
            "https://huggingface.co/api/whoami-v2", scopes: .body(["auth", "accessToken", "role"])),
        "replicate": ServiceProbe("https://api.replicate.com/v1/account"),
        "stability": ServiceProbe("https://api.stability.ai/v1/user/account"),

        // Search and web data
        "firecrawl": ServiceProbe("https://api.firecrawl.dev/v1/team/credit-usage"),
        "tavily": ServiceProbe("https://api.tavily.com/usage"),
        "apify": ServiceProbe("https://api.apify.com/v2/users/me"),

        // Payments
        "stripe": ServiceProbe("https://api.stripe.com/v1/account"),
        "lemonsqueezy": ServiceProbe(
            "https://api.lemonsqueezy.com/v1/users/me", headers: ["Accept": "application/vnd.api+json"]),

        // Email and messaging
        "sendgrid": ServiceProbe("https://api.sendgrid.com/v3/scopes", scopes: .body(["scopes"])),
        "postmark": ServiceProbe("https://api.postmarkapp.com/server", headers: ["Accept": "application/json"]),
        // A token of the wrong shape is not found, one of the right shape
        // that is not known is refused.
        "telegram": ServiceProbe("https://api.telegram.org/getMe", refused: [401, 404]),
        "discord": ServiceProbe("https://discord.com/api/v10/users/@me"),

        // Code and deployment
        // Answers every kind of GitHub token, and is not counted against
        // the token's rate limit.
        "github": ServiceProbe(
            "https://api.github.com/rate_limit", scopes: .header("x-oauth-scopes"),
            expiry: .header("github-authentication-token-expiration")),
        "gitlab": ServiceProbe(
            "https://gitlab.com/api/v4/personal_access_tokens/self", scopes: .body(["scopes"]),
            expiry: .body(["expires_at"])),
        "npm": ServiceProbe("https://registry.npmjs.org/-/whoami"),
        // Vercel answers a token it does not know with 403.
        "vercel": ServiceProbe("https://api.vercel.com/v2/user", refused: [401, 403]),
        "netlify": ServiceProbe("https://api.netlify.com/api/v1/user"),
        // A token of the wrong shape is a bad request to Cloudflare.
        "cloudflare": ServiceProbe(
            "https://api.cloudflare.com/client/v4/user/tokens/verify", refused: [400, 401],
            expiry: .body(["result", "expires_on"])),
        "hetzner": ServiceProbe("https://api.hetzner.cloud/v1/locations"),
        "digitalocean": ServiceProbe("https://api.digitalocean.com/v2/account"),
        "render": ServiceProbe("https://api.render.com/v1/owners?limit=1"),

        // Data and backends
        "supabase-management": ServiceProbe("https://api.supabase.com/v1/projects"),
        "clerk": ServiceProbe("https://api.clerk.com/v1/users/count"),
        "airtable": ServiceProbe("https://api.airtable.com/v0/meta/whoami", scopes: .body(["scopes"])),
        "notion": ServiceProbe("https://api.notion.com/v1/users/me", headers: ["Notion-Version": "2022-06-28"]),
        "figma": ServiceProbe("https://api.figma.com/v1/me"),

        // Media
        "tmdb": ServiceProbe("https://api.themoviedb.org/3/authentication"),
        "tmdb-token": ServiceProbe("https://api.themoviedb.org/3/authentication"),
    ]
}
