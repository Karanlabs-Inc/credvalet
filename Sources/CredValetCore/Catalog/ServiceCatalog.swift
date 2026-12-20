import Foundation

/// What credvalet knows about one service: where its API lives and how a key is
/// presented to it.
///
/// With this, adding a key for a known service needs nothing but the key.
/// The hosts and the recipe come from here, and with them the guarantee that
/// the key is only ever sent to that service.
public struct ServiceDefinition: Sendable, Equatable {
    /// Short identifier, usable as a part of a ref: `anthropic`.
    public let id: String
    public let name: String
    public let hosts: [String]
    public let auth: AuthRecipe
    /// Environment variables programs read this credential from. The first
    /// is the conventional one.
    public let environmentNames: [String]
    public let kind: RecordKind
    /// Plain fields the recipe needs besides the secret.
    public let requiredFields: [String]
    /// Some clients check the shape of a key before using it. A placeholder
    /// given to a proxied program starts with this so it passes.
    public let placeholderPrefix: String?

    init(
        _ id: String, _ name: String, hosts: [String], auth: AuthRecipe, env: [String],
        kind: RecordKind = .apiKey, fields: [String] = [], placeholderPrefix: String? = nil
    ) {
        self.id = id
        self.name = name
        self.hosts = hosts
        self.auth = auth
        self.environmentNames = env
        self.kind = kind
        self.requiredFields = fields
        self.placeholderPrefix = placeholderPrefix
    }

    /// The hosts parsed into patterns.
    public var hostPatterns: [HostPattern] {
        hosts.compactMap { try? HostPattern($0) }
    }

    /// The hosts a new record for this service is given when none are
    /// named: the ones that are the service's own.
    ///
    /// `*.supabase.co` says where Supabase projects live, and that is how a
    /// host is recognised as one. It is not where a key may be sent: every
    /// project is there, one that somebody made to collect keys included.
    /// A key for such a service belongs to one project, and its record
    /// names that project's host.
    public var defaultHostPatterns: [HostPattern] {
        hostPatterns.filter { !$0.isWildcard }
    }

    /// An example of the host a record of this service has to name, if it
    /// is one of those where every customer has a host of their own:
    /// `NAME.supabase.co`.
    public var hostToName: String? {
        guard defaultHostPatterns.isEmpty,
              let shared = hostPatterns.first(where: \.isWildcard) else { return nil }
        return "NAME." + shared.host.dropFirst(2)
    }

    /// Whether this entry is about records of the given kind.
    ///
    /// An entry says how one kind of credential is presented to a service.
    /// For a record of another kind the service is a name to group it
    /// under and nothing more: the Stripe recipe is for a Stripe API key,
    /// not for the password of the Stripe dashboard, and `keys/hetzner` is
    /// an SSH key, not a Hetzner API token.
    ///
    /// People do not tell an API key from a token, so those two stand in
    /// for each other. Any other kind has to be the one the entry names.
    public func describes(_ kind: RecordKind) -> Bool {
        let interchangeable: Set<RecordKind> = [.apiKey, .token]
        if interchangeable.contains(kind), interchangeable.contains(self.kind) { return true }
        return kind == self.kind
    }
}

/// The built-in list of services.
///
/// An entry belongs here only if its host and authentication scheme are
/// documented by the service and stable. A wrong entry would send a key to
/// the wrong place or in the wrong form, so when in doubt, leave it out:
/// any service can still be added by hand with `--host` and `--auth`.
public enum ServiceCatalog {
    public static let all: [ServiceDefinition] = [
        // Model providers
        ServiceDefinition("anthropic", "Anthropic", hosts: ["api.anthropic.com"],
                          auth: .header("x-api-key"), env: ["ANTHROPIC_API_KEY"],
                          placeholderPrefix: "sk-ant-api03-"),
        ServiceDefinition("openai", "OpenAI", hosts: ["api.openai.com"],
                          auth: .bearer, env: ["OPENAI_API_KEY"], placeholderPrefix: "sk-proj-"),
        ServiceDefinition("gemini", "Google Gemini", hosts: ["generativelanguage.googleapis.com"],
                          auth: .header("x-goog-api-key"),
                          env: ["GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENERATIVE_AI_API_KEY"],
                          placeholderPrefix: "AIza"),
        ServiceDefinition("azure-openai", "Azure OpenAI", hosts: ["*.openai.azure.com"],
                          auth: .header("api-key"), env: ["AZURE_OPENAI_API_KEY"]),
        ServiceDefinition("xai", "xAI", hosts: ["api.x.ai"],
                          auth: .bearer, env: ["XAI_API_KEY"], placeholderPrefix: "xai-"),
        ServiceDefinition("groq", "Groq", hosts: ["api.groq.com"],
                          auth: .bearer, env: ["GROQ_API_KEY"], placeholderPrefix: "gsk_"),
        ServiceDefinition("mistral", "Mistral", hosts: ["api.mistral.ai"],
                          auth: .bearer, env: ["MISTRAL_API_KEY"]),
        ServiceDefinition("openrouter", "OpenRouter", hosts: ["openrouter.ai"],
                          auth: .bearer, env: ["OPENROUTER_API_KEY"], placeholderPrefix: "sk-or-v1-"),
        ServiceDefinition("deepseek", "DeepSeek", hosts: ["api.deepseek.com"],
                          auth: .bearer, env: ["DEEPSEEK_API_KEY"], placeholderPrefix: "sk-"),
        ServiceDefinition("perplexity", "Perplexity", hosts: ["api.perplexity.ai"],
                          auth: .bearer, env: ["PERPLEXITY_API_KEY"], placeholderPrefix: "pplx-"),
        ServiceDefinition("together", "Together AI", hosts: ["api.together.xyz"],
                          auth: .bearer, env: ["TOGETHER_API_KEY"]),
        ServiceDefinition("fireworks", "Fireworks AI", hosts: ["api.fireworks.ai"],
                          auth: .bearer, env: ["FIREWORKS_API_KEY"]),
        ServiceDefinition("cohere", "Cohere", hosts: ["api.cohere.com", "api.cohere.ai"],
                          auth: .bearer, env: ["COHERE_API_KEY", "CO_API_KEY"]),
        ServiceDefinition("voyage", "Voyage AI", hosts: ["api.voyageai.com"],
                          auth: .bearer, env: ["VOYAGE_API_KEY"]),
        ServiceDefinition("huggingface", "Hugging Face",
                          hosts: ["huggingface.co", "api-inference.huggingface.co", "router.huggingface.co"],
                          auth: .bearer, env: ["HF_TOKEN", "HUGGINGFACE_API_KEY", "HUGGING_FACE_HUB_TOKEN"],
                          kind: .token, placeholderPrefix: "hf_"),
        ServiceDefinition("replicate", "Replicate", hosts: ["api.replicate.com"],
                          auth: .bearer, env: ["REPLICATE_API_TOKEN"], kind: .token, placeholderPrefix: "r8_"),
        ServiceDefinition("fal", "fal", hosts: ["fal.run", "queue.fal.run"],
                          auth: .header("Authorization", prefix: "Key "), env: ["FAL_KEY", "FAL_API_KEY"]),
        ServiceDefinition("stability", "Stability AI", hosts: ["api.stability.ai"],
                          auth: .bearer, env: ["STABILITY_API_KEY"]),
        ServiceDefinition("elevenlabs", "ElevenLabs", hosts: ["api.elevenlabs.io"],
                          auth: .header("xi-api-key"), env: ["ELEVENLABS_API_KEY", "ELEVEN_API_KEY"]),
        ServiceDefinition("deepgram", "Deepgram", hosts: ["api.deepgram.com"],
                          auth: .header("Authorization", prefix: "Token "), env: ["DEEPGRAM_API_KEY"]),
        ServiceDefinition("assemblyai", "AssemblyAI", hosts: ["api.assemblyai.com"],
                          auth: .header("Authorization"), env: ["ASSEMBLYAI_API_KEY"]),
        ServiceDefinition("pinecone", "Pinecone", hosts: ["api.pinecone.io", "*.pinecone.io"],
                          auth: .header("Api-Key"), env: ["PINECONE_API_KEY"]),

        // Search and web data
        ServiceDefinition("serper", "Serper", hosts: ["google.serper.dev"],
                          auth: .header("X-API-KEY"), env: ["SERPER_API_KEY"]),
        ServiceDefinition("serpapi", "SerpApi", hosts: ["serpapi.com"],
                          auth: .query("api_key"), env: ["SERPAPI_API_KEY", "SERPAPI_KEY"]),
        ServiceDefinition("tavily", "Tavily", hosts: ["api.tavily.com"],
                          auth: .bearer, env: ["TAVILY_API_KEY"], placeholderPrefix: "tvly-"),
        ServiceDefinition("exa", "Exa", hosts: ["api.exa.ai"],
                          auth: .header("x-api-key"), env: ["EXA_API_KEY"]),
        ServiceDefinition("brave-search", "Brave Search", hosts: ["api.search.brave.com"],
                          auth: .header("X-Subscription-Token"), env: ["BRAVE_API_KEY", "BRAVE_SEARCH_API_KEY"]),
        ServiceDefinition("firecrawl", "Firecrawl", hosts: ["api.firecrawl.dev"],
                          auth: .bearer, env: ["FIRECRAWL_API_KEY"], placeholderPrefix: "fc-"),
        ServiceDefinition("jina", "Jina AI", hosts: ["api.jina.ai", "r.jina.ai", "s.jina.ai"],
                          auth: .bearer, env: ["JINA_API_KEY"], placeholderPrefix: "jina_"),
        ServiceDefinition("apify", "Apify", hosts: ["api.apify.com"],
                          auth: .bearer, env: ["APIFY_TOKEN", "APIFY_API_TOKEN"], kind: .token),
        ServiceDefinition("dataforseo", "DataForSEO", hosts: ["api.dataforseo.com"],
                          auth: AuthRecipe(basic: .init(username: "{field:login}", password: "{secret}")),
                          env: ["DATAFORSEO_PASSWORD"], kind: .login, fields: ["login"]),

        // Payments and subscriptions
        ServiceDefinition("stripe", "Stripe", hosts: ["api.stripe.com", "files.stripe.com"],
                          auth: .bearer, env: ["STRIPE_SECRET_KEY", "STRIPE_API_KEY"], placeholderPrefix: "sk_test_"),
        ServiceDefinition("polar", "Polar", hosts: ["api.polar.sh", "sandbox-api.polar.sh"],
                          auth: .bearer, env: ["POLAR_ACCESS_TOKEN"], kind: .token, placeholderPrefix: "polar_oat_"),
        ServiceDefinition("lemonsqueezy", "Lemon Squeezy", hosts: ["api.lemonsqueezy.com"],
                          auth: .bearer, env: ["LEMONSQUEEZY_API_KEY", "LEMON_SQUEEZY_API_KEY"]),
        ServiceDefinition("paddle", "Paddle", hosts: ["api.paddle.com", "sandbox-api.paddle.com"],
                          auth: .bearer, env: ["PADDLE_API_KEY"]),
        ServiceDefinition("revenuecat", "RevenueCat", hosts: ["api.revenuecat.com"],
                          auth: .bearer, env: ["REVENUECAT_API_KEY", "REVENUECAT_SECRET_KEY"]),

        // Email and messaging
        ServiceDefinition("resend", "Resend", hosts: ["api.resend.com"],
                          auth: .bearer, env: ["RESEND_API_KEY"], placeholderPrefix: "re_"),
        ServiceDefinition("sendgrid", "SendGrid", hosts: ["api.sendgrid.com"],
                          auth: .bearer, env: ["SENDGRID_API_KEY"], placeholderPrefix: "SG."),
        ServiceDefinition("postmark", "Postmark", hosts: ["api.postmarkapp.com"],
                          auth: .header("X-Postmark-Server-Token"),
                          env: ["POSTMARK_SERVER_TOKEN", "POSTMARK_API_TOKEN"], kind: .token),
        ServiceDefinition("mailgun", "Mailgun", hosts: ["api.mailgun.net", "api.eu.mailgun.net"],
                          auth: AuthRecipe(basic: .init(username: "api", password: "{secret}")),
                          env: ["MAILGUN_API_KEY"]),
        ServiceDefinition("twilio", "Twilio", hosts: ["api.twilio.com"],
                          auth: AuthRecipe(basic: .init(username: "{field:accountSid}", password: "{secret}")),
                          env: ["TWILIO_AUTH_TOKEN"], kind: .token, fields: ["accountSid"]),
        ServiceDefinition("telegram", "Telegram Bot", hosts: ["api.telegram.org"],
                          auth: AuthRecipe(pathPrefix: "/bot{secret}"),
                          env: ["TELEGRAM_BOT_TOKEN", "TELEGRAM_TOKEN"], kind: .token),
        ServiceDefinition("slack", "Slack", hosts: ["slack.com"],
                          auth: .bearer, env: ["SLACK_BOT_TOKEN", "SLACK_TOKEN"], kind: .token, placeholderPrefix: "xoxb-"),
        ServiceDefinition("discord", "Discord Bot", hosts: ["discord.com"],
                          auth: .header("Authorization", prefix: "Bot "),
                          env: ["DISCORD_BOT_TOKEN", "DISCORD_TOKEN"], kind: .token),

        // Code and deployment
        ServiceDefinition("github", "GitHub", hosts: ["api.github.com", "uploads.github.com"],
                          auth: .bearer, env: ["GITHUB_TOKEN", "GH_TOKEN"], kind: .token, placeholderPrefix: "ghp_"),
        ServiceDefinition("gitlab", "GitLab", hosts: ["gitlab.com"],
                          auth: .header("PRIVATE-TOKEN"), env: ["GITLAB_TOKEN", "GITLAB_PRIVATE_TOKEN"],
                          kind: .token, placeholderPrefix: "glpat-"),
        ServiceDefinition("npm", "npm", hosts: ["registry.npmjs.org"],
                          auth: .bearer, env: ["NPM_TOKEN"], kind: .token, placeholderPrefix: "npm_"),
        ServiceDefinition("pypi", "PyPI", hosts: ["upload.pypi.org"],
                          auth: AuthRecipe(basic: .init(username: "__token__", password: "{secret}")),
                          env: ["PYPI_TOKEN", "TWINE_PASSWORD"], kind: .token, placeholderPrefix: "pypi-"),
        ServiceDefinition("vercel", "Vercel", hosts: ["api.vercel.com"],
                          auth: .bearer, env: ["VERCEL_TOKEN"], kind: .token),
        ServiceDefinition("netlify", "Netlify", hosts: ["api.netlify.com"],
                          auth: .bearer, env: ["NETLIFY_AUTH_TOKEN"], kind: .token),
        ServiceDefinition("cloudflare", "Cloudflare", hosts: ["api.cloudflare.com"],
                          auth: .bearer, env: ["CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"], kind: .token),
        ServiceDefinition("hetzner", "Hetzner Cloud", hosts: ["api.hetzner.cloud"],
                          auth: .bearer, env: ["HCLOUD_TOKEN", "HETZNER_API_TOKEN", "HETZNER_TOKEN"], kind: .token),
        ServiceDefinition("digitalocean", "DigitalOcean", hosts: ["api.digitalocean.com"],
                          auth: .bearer, env: ["DIGITALOCEAN_TOKEN", "DIGITALOCEAN_ACCESS_TOKEN"],
                          kind: .token, placeholderPrefix: "dop_v1_"),
        ServiceDefinition("fly", "Fly.io", hosts: ["api.fly.io", "api.machines.dev"],
                          auth: .bearer, env: ["FLY_API_TOKEN"], kind: .token),
        ServiceDefinition("render", "Render", hosts: ["api.render.com"],
                          auth: .bearer, env: ["RENDER_API_KEY"], placeholderPrefix: "rnd_"),
        ServiceDefinition("expo", "Expo", hosts: ["api.expo.dev"],
                          auth: .bearer, env: ["EXPO_TOKEN"], kind: .token),
        ServiceDefinition("sentry", "Sentry", hosts: ["sentry.io", "*.sentry.io"],
                          auth: .bearer, env: ["SENTRY_AUTH_TOKEN"], kind: .token, placeholderPrefix: "sntrys_"),
        ServiceDefinition("posthog", "PostHog", hosts: ["us.posthog.com", "eu.posthog.com", "app.posthog.com"],
                          auth: .bearer, env: ["POSTHOG_PERSONAL_API_KEY"], placeholderPrefix: "phx_"),

        // Data and backends
        ServiceDefinition("supabase", "Supabase project", hosts: ["*.supabase.co"],
                          auth: AuthRecipe(headers: ["apikey": "{secret}", "Authorization": "Bearer {secret}"]),
                          env: ["SUPABASE_SERVICE_ROLE_KEY", "SUPABASE_SECRET_KEY", "SUPABASE_KEY"]),
        ServiceDefinition("supabase-management", "Supabase Management API", hosts: ["api.supabase.com"],
                          auth: .bearer, env: ["SUPABASE_ACCESS_TOKEN"], kind: .token, placeholderPrefix: "sbp_"),
        ServiceDefinition("neon", "Neon", hosts: ["console.neon.tech"],
                          auth: .bearer, env: ["NEON_API_KEY"]),
        ServiceDefinition("clerk", "Clerk", hosts: ["api.clerk.com"],
                          auth: .bearer, env: ["CLERK_SECRET_KEY"], placeholderPrefix: "sk_test_"),
        ServiceDefinition("algolia", "Algolia", hosts: ["*.algolia.net", "*.algolianet.com"],
                          auth: AuthRecipe(headers: [
                              "X-Algolia-API-Key": "{secret}", "X-Algolia-Application-Id": "{field:appId}",
                          ]),
                          env: ["ALGOLIA_API_KEY", "ALGOLIA_ADMIN_KEY", "ALGOLIA_ADMIN_API_KEY"], fields: ["appId"]),
        ServiceDefinition("airtable", "Airtable", hosts: ["api.airtable.com"],
                          auth: .bearer, env: ["AIRTABLE_API_KEY", "AIRTABLE_TOKEN"], kind: .token),
        ServiceDefinition("notion", "Notion", hosts: ["api.notion.com"],
                          auth: .bearer, env: ["NOTION_TOKEN", "NOTION_API_KEY"], kind: .token),
        ServiceDefinition("linear", "Linear", hosts: ["api.linear.app"],
                          auth: .header("Authorization"), env: ["LINEAR_API_KEY"], placeholderPrefix: "lin_api_"),
        ServiceDefinition("jira", "Atlassian", hosts: ["*.atlassian.net"],
                          auth: AuthRecipe(basic: .init(username: "{field:email}", password: "{secret}")),
                          env: ["ATLASSIAN_API_TOKEN", "JIRA_API_TOKEN"], kind: .token, fields: ["email"]),
        ServiceDefinition("figma", "Figma", hosts: ["api.figma.com"],
                          auth: .header("X-Figma-Token"), env: ["FIGMA_TOKEN", "FIGMA_ACCESS_TOKEN"], kind: .token),
        ServiceDefinition("shopify", "Shopify Admin", hosts: ["*.myshopify.com"],
                          auth: .header("X-Shopify-Access-Token"),
                          env: ["SHOPIFY_ACCESS_TOKEN", "SHOPIFY_ADMIN_API_ACCESS_TOKEN"], kind: .token),
        ServiceDefinition("bunny", "bunny.net", hosts: ["api.bunny.net"],
                          auth: .header("AccessKey"), env: ["BUNNY_API_KEY"]),

        // Maps, weather, media, translation
        ServiceDefinition("google-maps", "Google Maps", hosts: ["maps.googleapis.com"],
                          auth: .query("key"), env: ["GOOGLE_MAPS_API_KEY"], placeholderPrefix: "AIza"),
        ServiceDefinition("mapbox", "Mapbox", hosts: ["api.mapbox.com"],
                          auth: .query("access_token"), env: ["MAPBOX_ACCESS_TOKEN", "MAPBOX_TOKEN"], kind: .token),
        ServiceDefinition("openweather", "OpenWeather", hosts: ["api.openweathermap.org"],
                          auth: .query("appid"), env: ["OPENWEATHER_API_KEY", "OPENWEATHERMAP_API_KEY"]),
        ServiceDefinition("tmdb", "TMDB (v3 key)", hosts: ["api.themoviedb.org"],
                          auth: .query("api_key"), env: ["TMDB_API_KEY"]),
        ServiceDefinition("tmdb-token", "TMDB (read access token)", hosts: ["api.themoviedb.org"],
                          auth: .bearer, env: ["TMDB_ACCESS_TOKEN", "TMDB_READ_ACCESS_TOKEN", "TMDB_BEARER_TOKEN"],
                          kind: .token),
        ServiceDefinition("deepl", "DeepL", hosts: ["api.deepl.com", "api-free.deepl.com"],
                          auth: .header("Authorization", prefix: "DeepL-Auth-Key "),
                          env: ["DEEPL_API_KEY", "DEEPL_AUTH_KEY"]),
    ]

    private static let byID: [String: ServiceDefinition] =
        Dictionary(all.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })

    private static let byEnvironmentName: [String: ServiceDefinition] = {
        var table: [String: ServiceDefinition] = [:]
        for definition in all {
            for name in definition.environmentNames where table[name] == nil {
                table[name] = definition
            }
        }
        return table
    }()

    public static func definition(id: String) -> ServiceDefinition? {
        byID[id.lowercased()]
    }

    /// Domains under which anybody can have a host of their own: where
    /// the services above keep their customers' projects, and the places
    /// people put small programs on the web.
    ///
    /// `*.` in front of one of these is not a set of hosts that belong
    /// together. It includes whatever the next person signs up for.
    static let sharedDomains: Set<String> = {
        var domains: Set<String> = [
            "vercel.app", "netlify.app", "herokuapp.com", "github.io", "githubusercontent.com", "gitlab.io",
            "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "appspot.com", "run.app",
            "cloudfunctions.net", "amazonaws.com", "cloudfront.net", "azurewebsites.net", "azureedge.net",
            "windows.net", "onrender.com", "fly.dev", "railway.app", "up.railway.app", "deno.dev",
            "supabase.co", "supabase.in", "ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com",
            "loca.lt", "repl.co", "replit.app", "replit.dev", "glitch.me", "surge.sh", "modal.run",
            "hf.space", "streamlit.app", "webflow.io", "bubbleapps.io", "ondigitalocean.app",
        ]
        for definition in all {
            for pattern in definition.hostPatterns where pattern.isWildcard {
                domains.insert(String(pattern.host.dropFirst(2)))
            }
        }
        return domains
    }()

    /// The shared domain a wildcard pattern takes in whole, if it does.
    public static func sharedDomain(of pattern: HostPattern) -> String? {
        guard pattern.isWildcard else { return nil }
        let suffix = String(pattern.host.dropFirst(2))
        if let shared = sharedDomains.first(where: { suffix == $0 || suffix.hasSuffix("." + $0) }) { return shared }
        return isCountryRegistry(suffix) ? suffix : nil
    }

    /// The second labels under which the registries of most countries
    /// hand out names: `co.uk`, `com.au`, `or.jp`, `ac.nz`.
    private static let registryLabels: Set<String> = [
        "co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "mil", "gen", "ltd", "plc", "sch", "nom",
        "k12",
    ]

    /// Further ones that only some countries use.
    private static let registryLabelsByCountry: [String: Set<String>] = [
        "tr": ["web", "info", "biz", "name", "tv", "bel", "pol", "tsk", "av", "dr", "bbs", "tel", "kep"],
        "uk": ["me"],
        "jp": ["ad", "ed", "gr", "lg"],
        "br": ["art", "blog", "eco", "ind", "inf", "tec", "tv", "wiki"],
        "au": ["id", "asn"],
        "in": ["firm", "ind"],
    ]

    /// Whether a name is one that a country's registry hands out names
    /// under, such as `co.uk` or `com.tr`.
    ///
    /// `*.co.uk` is no more a set of hosts that belong together than
    /// `*.com` is, which is refused for having one label: it is every
    /// company in the country, and the next name anybody registers. The
    /// names are told by their shape, a known label and a country's two
    /// letters. This is not the whole list of such names. It is the part
    /// of it that people write by mistake.
    static func isCountryRegistry(_ domain: String) -> Bool {
        let labels = domain.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard labels.count == 2, labels[1].count == 2, labels[1].allSatisfy({ $0.isASCII && $0.isLetter }) else {
            return false
        }
        return registryLabels.contains(labels[0]) || registryLabelsByCountry[labels[1]]?.contains(labels[0]) == true
    }

    /// The service that conventionally uses this environment variable.
    public static func definition(forEnvironmentName name: String) -> ServiceDefinition? {
        byEnvironmentName[name.uppercased()]
    }

    /// Services whose API lives on this host.
    public static func definitions(forHost host: String) -> [ServiceDefinition] {
        all.filter { definition in definition.hostPatterns.contains { $0.matches(host: host) } }
    }

    /// Loose lookup for what a person typed: id, name or environment name.
    public static func lookup(_ text: String) -> ServiceDefinition? {
        let needle = text.trimmingCharacters(in: .whitespaces)
        if let exact = definition(id: needle) ?? definition(forEnvironmentName: needle) { return exact }
        let folded = Ref.slug(needle)
        return all.first { Ref.slug($0.name) == folded || $0.id.replacingOccurrences(of: "-", with: "") == folded.replacingOccurrences(of: "-", with: "") }
    }
}

extension Record {
    /// The pattern that lets this record's secret go to a destination, if
    /// every pattern that does takes in a whole shared domain.
    ///
    /// A record made before such patterns were refused may still have
    /// one. Its secret is not sent on the strength of it.
    public func sharedWildcard(scheme: String, host: String, port: Int?) -> (pattern: HostPattern, domain: String)? {
        var found: (pattern: HostPattern, domain: String)?
        for pattern in hosts where pattern.matches(scheme: scheme, host: host, port: port) {
            guard let domain = ServiceCatalog.sharedDomain(of: pattern) else { return nil }
            if found == nil { found = (pattern, domain) }
        }
        return found
    }
}

extension HostPattern {
    /// Refuses patterns that take in a whole domain where anybody can
    /// have a host.
    public static func refuseSharedDomains(_ hosts: [HostPattern]) throws {
        for host in hosts {
            guard let domain = ServiceCatalog.sharedDomain(of: host) else { continue }
            throw CredValetError.invalid(
                "'\(host)' takes in every host under \(domain), and anybody can have one there: a secret that may go "
                + "to all of them may go to the one somebody sets up to collect it. Name the host that is yours, "
                + "such as NAME.\(domain).")
        }
    }
}
