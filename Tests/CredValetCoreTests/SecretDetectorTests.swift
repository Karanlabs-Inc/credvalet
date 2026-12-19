import CredValetCore
import XCTest

/// Made-up credentials for the detector.
///
/// Every token here is put together at run time. A literal that matches a
/// real token format would be stopped by the secret scanning of the place
/// this repository is published, and would teach people to ignore it.
enum FakeSecret {
    static let base62 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    static let base64url = base62 + "-_"
    static let hex = "0123456789abcdef"
    static let upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    /// `count` characters of `alphabet`, the same ones on every run.
    static func body(_ count: Int, _ alphabet: String = base62, seed: UInt64 = 1) -> String {
        let characters = Array(alphabet)
        var state = seed &* 0x9E37_79B9_7F4A_7C15 &+ 0x2545_F491_4F6C_DD1D
        var result = ""
        for _ in 0..<count {
            state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            result.append(characters[Int((state >> 33) % UInt64(characters.count))])
        }
        return result
    }

    static func base64url(_ text: String) -> String {
        Data(text.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static var jwt: String {
        base64url(#"{"alg":"HS256","typ":"JWT"}"#) + "." + base64url(#"{"sub":"made-up","role":"service"}"#) + "." + body(43, base64url)
    }

    static var pem: String {
        let lines = (0..<6).map { body(64, base62 + "+/", seed: UInt64($0) + 20) }
        return (["-----BEGIN " + "PRIVATE KEY-----"] + lines + ["-----END " + "PRIVATE KEY-----"]).joined(separator: "\n")
    }

    /// One of each published format, with the kind the detector should name.
    static var tokens: [(kind: String, token: String)] {
        [
            ("Anthropic API key", "sk-ant-" + "api03-" + body(93, base64url)),
            ("OpenAI API key", "sk-proj-" + body(120, base64url)),
            ("OpenAI API key", "sk-" + body(20) + "T3BlbkFJ" + body(20, seed: 2)),
            ("API key", "sk-" + body(48, hex)),
            ("OpenRouter API key", "sk-or-v1-" + body(64, hex)),
            ("GitHub token", "ghp_" + body(36)),
            ("GitHub token", "gho_" + body(36, seed: 3)),
            ("GitHub token", "github_pat_" + body(22) + "_" + body(59, seed: 4)),
            ("GitLab token", "glpat-" + body(20, base64url)),
            ("live secret key", "sk_live_" + body(24)),
            ("live restricted key", "rk_live_" + body(99)),
            ("Slack token", "xoxb-" + "210987654321-2109876543210-" + body(24)),
            ("Slack token", "xoxp-" + "210987654321-210987654321-" + body(32, hex)),
            ("Slack app token", "xapp-" + "1-A0" + body(9, upper) + "-" + "2109876543210-" + body(64, hex)),
            ("Slack webhook URL", "https://hooks.slack.com/services/T" + body(10, upper) + "/B" + body(10, upper, seed: 5) + "/" + body(24)),
            ("Google API key", "AIza" + body(35, base64url)),
            ("Google OAuth client secret", "GOCSPX-" + body(28, base64url)),
            ("npm token", "npm_" + body(36)),
            ("SendGrid API key", "SG." + body(22, base64url) + "." + body(43, base64url, seed: 6)),
            ("Telegram bot token", "7654321098:AA" + body(33, base64url)),
            ("Hugging Face token", "hf_" + body(34)),
            ("DigitalOcean token", "dop_v1_" + body(64, hex)),
            ("Shopify token", "shpat_" + body(32, hex)),
            ("PyPI token", "pypi-AgEIcHlwaS5vcmc" + body(70, base64url)),
            ("Groq API key", "gsk_" + body(52)),
            ("Tailscale key", "tskey-auth-" + body(12) + "-" + body(32, seed: 7)),
            ("age secret key", "AGE-SECRET-KEY-1" + body(58, upper)),
        ]
    }
}

final class SecretDetectorTests: XCTestCase {
    private func kinds(_ text: String) -> [String] {
        SecretDetector.scan(text).map(\.kind)
    }

    func testFindsEachPublishedFormat() {
        for (kind, token) in FakeSecret.tokens {
            let text = "please use \(token) for the deploy"
            let findings = SecretDetector.scan(text)
            XCTAssertEqual(findings.map(\.kind), [kind], "for \(token.prefix(12))…")
            guard let finding = findings.first else { continue }
            // The token and nothing around it.
            XCTAssertEqual(String(decoding: Array(text.utf8)[finding.range], as: UTF8.self).suffix(token.count - 8), token.suffix(token.count - 8))
            XCTAssertLessThanOrEqual(finding.length, token.count)
            XCTAssertTrue(finding.preview.hasSuffix("…"))
        }
    }

    func testFindsTokensWhereverTheyStand() {
        let token = "ghp_" + FakeSecret.body(36)
        XCTAssertEqual(kinds(token), ["GitHub token"])
        XCTAssertEqual(kinds("GITHUB_TOKEN=\(token)"), ["GitHub token"])
        XCTAssertEqual(kinds("\"token\": \"\(token)\","), ["GitHub token"])
        XCTAssertEqual(kinds("git clone https://\(token)@github.com/acme/app.git"), ["GitHub token"])
        XCTAssertEqual(kinds("The token is \(token)."), ["GitHub token"])
        XCTAssertEqual(kinds("(\(token))\n\(token)"), ["GitHub token", "GitHub token"])
    }

    func testAWSKeyIsReportedWithItsSecret() {
        let id = "AKIA" + FakeSecret.body(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        let secret = FakeSecret.body(40, FakeSecret.base62 + "+/")
        // The id alone names an account. It opens nothing.
        XCTAssertEqual(kinds("my key id is \(id)"), [])
        let findings = SecretDetector.scan("AWS_ACCESS_KEY_ID=\(id)\nAWS_SECRET_ACCESS_KEY=\(secret)\n")
        XCTAssertEqual(findings.map(\.kind), ["AWS access key with its secret key"])
        XCTAssertEqual(findings.first?.preview, "AKIA…")
        XCTAssertEqual(findings.first?.length, 40)
        XCTAssertEqual(kinds("\(id),\(secret)"), ["AWS access key with its secret key"])
        // The pair AWS prints in its own documentation.
        XCTAssertEqual(kinds("AKIA" + "IOSFODNN7EXAMPLE" + " wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"), [])
    }

    func testPrivateKeyBlocks() {
        let findings = SecretDetector.scan("here is the deploy key\n\(FakeSecret.pem)\nthanks")
        XCTAssertEqual(findings.map(\.kind), ["private key (PEM block)"])
        XCTAssertEqual(findings.first?.preview, "-----BEGIN PRIVATE KEY-----")

        // As it sits inside a service account JSON file.
        let escaped = FakeSecret.pem.replacingOccurrences(of: "\n", with: "\\n")
        XCTAssertEqual(kinds("{\"private_key\": \"\(escaped)\\n\"}"), ["private key (PEM block)"])

        let openSSH = FakeSecret.pem.replacingOccurrences(of: "PRIVATE KEY", with: "OPENSSH PRIVATE KEY")
        XCTAssertEqual(kinds(openSSH), ["private key (PEM block)"])

        // Talking about keys is not pasting one.
        XCTAssertEqual(kinds("The file starts with -----BEGIN PRIVATE KEY----- and that is how openssl can tell which format it is in, see the manual."), [])
        XCTAssertEqual(kinds("-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"), [])
        XCTAssertEqual(kinds("-----BEGIN PRIVATE KEY-----\n<your key here>\n-----END PRIVATE KEY-----"), [])
        XCTAssertEqual(kinds(FakeSecret.pem.replacingOccurrences(of: "PRIVATE KEY", with: "PUBLIC KEY")), [])
        XCTAssertEqual(kinds(FakeSecret.pem.replacingOccurrences(of: "PRIVATE KEY", with: "CERTIFICATE")), [])
    }

    func testAssignmentsWithASecretNameAndARandomValue() {
        let value = FakeSecret.body(40)
        let hex = FakeSecret.body(64, FakeSecret.hex)
        let cases = [
            "DB_PASSWORD=\(value)",
            "export STRIPE_SECRET=\"\(value)\"",
            "{\"api_key\": \"\(value)\"}",
            "{\\\"apiKey\\\": \\\"\(value)\\\"}",
            "client_secret: \(value)",
            "const authToken = '\(value)';",
            "SECRET_KEY_BASE=\(hex)",
            "curl -H \"Authorization: Bearer \(value)\" https://api.example.org/v1/things",
            "curl -H 'X-API-Key: \(value)' https://api.example.org/v1/things",
            "deploy --token \(value) --region eu",
            "deploy --api-key=\(value)",
            "APP_KEY=base64:\(value)",
            "https://files.example.org/download?access_token=\(value)&name=report",
            "here is my token: \(value)",
        ]
        for text in cases {
            let findings = SecretDetector.scan(text)
            XCTAssertEqual(findings.map(\.kind), ["secret value"], text.replacingOccurrences(of: value, with: "<value>"))
            XCTAssertEqual(findings.first?.length, text.contains(hex) ? 64 : 40)
        }
        XCTAssertEqual(SecretDetector.scan("DB_PASSWORD=\(value)").first?.preview, "DB_PASSWORD=…")
        XCTAssertEqual(SecretDetector.scan("deploy --api-key \(value)").first?.preview, "api-key=…")
    }

    func testAssignmentsThatAreNotCredentials() {
        let value = FakeSecret.body(40)
        let hex = FakeSecret.body(32, FakeSecret.hex)
        let cases = [
            // The name does not say credential.
            "commit=\(FakeSecret.body(40, FakeSecret.hex))",
            "request_id: \(value)",
            "\"etag\": \"\(hex)\"",
            // It says where a credential is, or which one.
            "API_KEY_ID=\(value)",
            "TOKEN_URL=https://auth.example.org/oauth/token",
            "PASSWORD_FILE=/run/secrets/db_password",
            "SSH_KEY=~/.ssh/id_ed25519",
            "password_hash: \(hex)",
            // Keys and tokens that open nothing.
            "idempotency_key=\(value)",
            "\"cache_key\": \"\(hex)\"",
            "{\"key\": \"\(value)\"}",
            "next_page_token=\(value)",
            "max_tokens: 4096",
            // Meant to be public.
            "NEXT_PUBLIC_SUPABASE_ANON_KEY=\(FakeSecret.jwt)",
            "STRIPE_PUBLISHABLE_KEY=pk_live_\(value)",
            "STRIPE_KEY=pk_live_\(value)",
            "REVENUECAT_API_KEY=appl_\(value)",
            "POSTHOG_KEY=phc_\(value)",
            "authenticity_token=\(value)",
            // The id half of an AWS key.
            "access_key = \"AKIA\(FakeSecret.body(16, FakeSecret.upper))\"",
            // References and expressions, not values.
            "STRIPE_KEY=credvalet://myapp/stripe",
            "credvalet run -e STRIPE_KEY=credvalet://myapp/stripe#token -- npm test",
            "API_KEY=$STRIPE_API_KEY_FROM_THE_ENVIRONMENT",
            "API_KEY=${STRIPE_API_KEY_FROM_THE_ENVIRONMENT}",
            "apiKey: process.env.STRIPE_SECRET_KEY_FOR_PRODUCTION,",
            "api_key = os.environ[\"STRIPE_SECRET_KEY_FOR_PRODUCTION\"]",
            "token = load_token_from_keychain(account_name)",
            // Words, not random text.
            "DB_PASSWORD=correct-horse-battery-staple-2024",
            "API_KEY=this-is-where-the-api-key-goes-1",
            "SECRET_TOKEN=my_app_production_2024_01_15",
            // Too short to be a generated credential.
            "PASSWORD=hunter2",
            "token: abc123",
        ]
        for text in cases {
            XCTAssertEqual(kinds(text), [], text)
        }
    }

    func testJSONWebTokensOnlyWhenTheyAreCredentials() {
        let jwt = FakeSecret.jwt
        // Somebody debugging a token format.
        XCTAssertEqual(kinds("why does jwt.decode fail on \(jwt) ?"), [])
        XCTAssertEqual(kinds("curl -H 'Authorization: Bearer \(jwt)' https://api.example.org"), ["bearer token (JWT)"])
        XCTAssertEqual(kinds("SUPABASE_SERVICE_ROLE_KEY=\(jwt)"), ["JSON Web Token"])
        XCTAssertEqual(kinds("{\"access_token\": \"\(jwt)\"}"), ["JSON Web Token"])
        XCTAssertEqual(SecretDetector.scan("ID_TOKEN=\(jwt)").first?.preview, "ID_TOKEN=eyJ…")
    }

    func testPasswordsInsideURLs() {
        let password = FakeSecret.body(24)
        let findings = SecretDetector.scan("DATABASE_URL=postgres://app:\(password)@db.example.org:5432/app")
        XCTAssertEqual(findings.map(\.kind), ["password inside a URL"])
        XCTAssertEqual(findings.first?.preview, "postgres://…")
        XCTAssertEqual(findings.first?.length, 24)

        XCTAssertEqual(kinds("postgres://postgres:postgres@localhost:5432/app"), [])
        XCTAssertEqual(kinds("postgres://user:password@localhost:5432/app"), [])
        XCTAssertEqual(kinds("redis://default:<password>@cache.example.org:6379"), [])
        XCTAssertEqual(kinds("https://example.org:8443/a/b@c"), [])
        XCTAssertEqual(kinds("ssh://git@github.com/acme/app.git"), [])
    }

    func testStaysQuietOnThingsThatOnlyLookRandom() {
        let hex40 = FakeSecret.body(40, FakeSecret.hex)
        let hex64 = FakeSecret.body(64, FakeSecret.hex)
        let image = "data:image/png;base64,iVBORw0KGgo" + FakeSecret.body(4000, FakeSecret.base62 + "+/") + "=="
        let cases = [
            // Commit hashes.
            "revert \(hex40) please",
            "git show \(hex40.prefix(7))",
            "sha256:\(hex64)",
            "commit \(hex40)\nAuthor: Somebody <somebody@example.org>",
            // UUIDs.
            "the job 123e4567-e89b-42d3-a456-426614174000 failed",
            "API_KEY=123e4567-e89b-42d3-a456-426614174000",
            // Paths.
            "/Users/somebody/project/Sources/App/secret_key_manager.swift",
            "~/.ssh/id_ed25519 and ~/.aws/credentials",
            "open ./config/secrets/production.token.enc",
            // URLs with ids in them.
            "https://app.example.org/orgs/\(hex40)/projects/\(FakeSecret.body(22))/settings",
            "https://docs.example.org/document/d/\(FakeSecret.body(44, FakeSecret.base64url))/edit?usp=sharing",
            "https://example.org/watch?v=\(FakeSecret.body(11, FakeSecret.base64url))&t=42s",
            "https://example.org/session?id=\(FakeSecret.body(32))",
            // A pasted image.
            image,
            "![shot](\(image))",
            // Placeholders.
            "sk-xxxx",
            "sk-...",
            "sk-ant-api03-…",
            "OPENAI_API_KEY=sk-your-api-key-here",
            "OPENAI_API_KEY=<your key>",
            "ghp_" + String(repeating: "x", count: 36),
            "ghp_" + String(repeating: "a", count: 36),
            "ghp_" + String(repeating: "abc123", count: 6),
            "sk-" + String(repeating: "x", count: 48),
            "sk_live_" + "your_stripe_key_goes_here_ok",
            "xoxb-your-slack-bot-token-goes-here",
            "API_KEY=YOUR_API_KEY_HERE_0000000000000",
            "Authorization: Bearer <token>",
            "glpat-" + "XXXXXXXXXXXXXXXXXXXX",
            // Test-mode keys are for sharing.
            "sk_test_" + FakeSecret.body(24),
            "STRIPE_KEY=sk_test_" + FakeSecret.body(24),
            // References to a vault.
            "credvalet://myapp/stripe",
            "use credvalet://myapp/stripe#token for the charge",
            "op://Private/Stripe/credential",
            // What credvalet prints in place of a secret.
            "value=[redacted by credvalet] len=32",
            // Public keys.
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + FakeSecret.body(43, FakeSecret.base62 + "+/") + " somebody@laptop",
            // Ordinary words that start like a token.
            "the sk-learn pipeline and the hf_hub_download function",
            "dapibus sed lorem ipsum, npm_config_registry, gho_st, secret_santa_list",
            "",
        ]
        for text in cases {
            XCTAssertEqual(kinds(text), [], String(text.prefix(60)))
        }
    }

    func testAFindingNeverRepeatsTheSecret() {
        var texts = FakeSecret.tokens.map(\.token)
        texts.append("DB_PASSWORD=" + FakeSecret.body(40, seed: 9))
        texts.append("postgres://app:" + FakeSecret.body(24, seed: 10) + "@db.example.org/app")
        texts.append("AKIA" + FakeSecret.body(16, FakeSecret.upper) + " " + FakeSecret.body(40, FakeSecret.base62 + "+/"))
        for text in texts {
            let findings = SecretDetector.scan(text)
            XCTAssertEqual(findings.count, 1, String(text.prefix(12)))
            for finding in findings {
                let secret = Array(String(decoding: Array(text.utf8)[finding.range], as: UTF8.self))
                let shown = finding.kind + " " + finding.preview
                // No six characters in a row from the generated end of it.
                let tail = Array(secret.suffix(20))
                for start in 0...(tail.count - 6) {
                    XCTAssertFalse(shown.contains(String(tail[start..<start + 6])), finding.kind)
                }
                XCTAssertLessThan(finding.preview.count, 40, finding.kind)
            }
        }

        // A key block is described by its first line and nothing under it.
        let block = SecretDetector.scan(FakeSecret.pem)
        XCTAssertEqual(block.count, 1)
        for line in FakeSecret.pem.split(separator: "\n").dropFirst().dropLast() {
            XCTAssertFalse(block.contains { ($0.kind + $0.preview).contains(line.prefix(8)) })
        }
    }

    func testOrderLimitAndOffsets() {
        let first = "ghp_" + FakeSecret.body(36)
        let second = "npm_" + FakeSecret.body(36, seed: 11)
        // Offsets count UTF-8 bytes, so text before a token may be anything.
        let text = "çok gizli → \(first) ve \(second)"
        let findings = SecretDetector.scan(text)
        XCTAssertEqual(findings.map(\.kind), ["GitHub token", "npm token"])
        XCTAssertEqual(findings.map { String(decoding: Array(text.utf8)[$0.range], as: UTF8.self) }, [first, second])
        XCTAssertEqual(findings.map(\.length), [40, 40])
        XCTAssertEqual(SecretDetector.scan(text, limit: 1).map(\.kind), ["GitHub token"])
        XCTAssertEqual(SecretDetector.scan(text, limit: 0), [])
    }

    func testLargeInputTakesLinearTime() {
        // A long log with separators on every line and one token at the end.
        let line = "2026-01-01T00:00:00Z level=info key=value path=/var/log/app.log msg=\"request done\" id=\(FakeSecret.body(16))\n"
        let text = String(repeating: line, count: 20_000) + "ghp_" + FakeSecret.body(36)
        let started = Date()
        XCTAssertEqual(kinds(text), ["GitHub token"])
        XCTAssertLessThan(Date().timeIntervalSince(started), 20, "scanning two megabytes should take well under a second in a release build")
    }

    // MARK: Time

    /// Scans on another thread and gives up after `seconds`, so that a scan
    /// that would take an hour fails the test instead of hanging it.
    private func kindsWithin(_ seconds: TimeInterval, _ text: String) -> [String]? {
        final class Box: @unchecked Sendable {
            let lock = NSLock()
            var kinds: [String]?
        }
        let box = Box()
        let done = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .userInitiated).async {
            let kinds = SecretDetector.scan(text).map(\.kind)
            box.lock.withLock { box.kinds = kinds }
            done.signal()
        }
        guard done.wait(timeout: .now() + seconds) == .success else { return nil }
        return box.lock.withLock { box.kinds }
    }

    /// Texts written to cost as much as possible. The agent's hook gives
    /// the paste guard ten seconds and lets the message through when they
    /// run out, so a text that takes longer is a text that is not checked.
    ///
    /// Every one of these took time that grew with the square of its
    /// length, or four thousand steps for each byte: a megabyte took from
    /// a minute to hours. In a release build each takes a few hundredths
    /// of a second now. The limit below is for a debug build on a slow
    /// machine.
    func testTextsWrittenToBeSlowTakeLinearTime() {
        let hard: [(name: String, unit: String)] = [
            // A separator line. Each "=" used to walk to the end of the run.
            ("equals signs", "="),
            ("arrows", "=>"),
            // Headers of key blocks with no key under them. Each used to
            // read the 64 KiB after it.
            ("key block headers", "-----BEGIN " + "PRIVATE KEY-----\n"),
            // Prefixes of token formats whose alphabet lets the next
            // prefix be part of the body. Each used to read the rest.
            ("SendGrid prefixes", "SG" + "."),
            ("GitLab prefixes", "glpat" + "-."),
            ("Grafana prefixes", "glc" + "_/"),
            ("webhook prefixes", "hooks.slack" + ".com/services/"),
            ("key prefixes", "sk" + "-"),
            // Assignments inside the value of the one before.
            ("nested assignments", "ab="),
            ("nested passwords", "x1-pwd="),
            ("nested passwords in short runs", String(repeating: "x1-pwd=", count: 500) + " "),
            ("nested assignments before dots", String(repeating: "ab=", count: 600) + String(repeating: ".", count: 2000) + " "),
            // Key ids, each with a few hundred bytes around it to search.
            ("key ids", "AKIA" + "QRSTUVWXYZ234567" + " "),
            ("quotes", "a=\"b='c=`"),
            ("colons", ":"),
            ("dashes", "-"),
        ]
        let token = "ghp_" + FakeSecret.body(36)
        for (name, unit) in hard {
            // A megabyte of it, and one real token after it that must
            // still be found.
            let text = String(repeating: unit, count: 1_000_000 / unit.utf8.count) + "\n" + token
            let started = Date()
            guard let kinds = kindsWithin(30, text) else {
                XCTFail("a megabyte of \(name) was not scanned in 30 seconds")
                continue
            }
            XCTAssertEqual(kinds.last, "GitHub token", name)
            XCTAssertLessThan(Date().timeIntervalSince(started), 30, name)
        }
    }

    func testAMegabyteOfProseIsQuick() {
        let prose = "The quick brown fox jumps over the lazy dog, and then it reads the manual: section 4.2 says so. "
            + "Is that a key=value pair? No - it is \"just text\" (see https://example.org/docs/page#part).\n"
        let text = String(repeating: prose, count: 1_000_000 / prose.utf8.count)
        let started = Date()
        XCTAssertEqual(kindsWithin(30, text), [])
        // A release build takes about a hundredth of a second.
        XCTAssertLessThan(Date().timeIntervalSince(started), 30)
    }

    func testALongRunIsStillSearched() {
        // What makes the scan linear must not make it skip things: a key
        // right after a line of "=", and one glued to dots.
        let token = "ghp_" + FakeSecret.body(36)
        XCTAssertEqual(kinds(String(repeating: "=", count: 5000) + token), ["GitHub token"])
        XCTAssertEqual(kinds("API_KEY" + String(repeating: "=", count: 5000) + FakeSecret.body(40)), ["secret value"])
        XCTAssertEqual(kinds(String(repeating: "SG" + ".", count: 3000) + " " + token + "..."), ["GitHub token"])
        // A value longer than any credential is not one, however it is
        // named.
        XCTAssertEqual(kinds("API_KEY=" + FakeSecret.body(5000)), [])
        // A few made-up values before a real one in the same unbroken run
        // do not hide it.
        let nested = "a-pwd=changeme-b-pwd=changeme-c-pwd=" + FakeSecret.body(40)
        XCTAssertEqual(kinds(nested), ["secret value"])
    }

    func testAKeyBlockEndsWhereTheNextOneBegins() {
        // A header in a sentence, then a certificate: its Base64 lines are
        // not the private key the sentence talks about.
        let certificate = FakeSecret.pem.replacingOccurrences(of: "PRIVATE KEY", with: "CERTIFICATE")
        XCTAssertEqual(kinds("A key file starts with -----BEGIN PRIVATE KEY----- and a certificate looks like this:\n\(certificate)"), [])

        // A header in a sentence, then a real block: the block is found,
        // and it starts at its own header.
        let text = "It should start with -----BEGIN PRIVATE KEY----- like this one:\n\(FakeSecret.pem)\n"
        let findings = SecretDetector.scan(text)
        XCTAssertEqual(findings.map(\.kind), ["private key (PEM block)"])
        XCTAssertEqual(findings.first.map { String(decoding: Array(text.utf8)[$0.range], as: UTF8.self) }, FakeSecret.pem)

        // Two blocks are two findings.
        XCTAssertEqual(kinds(FakeSecret.pem + "\n" + FakeSecret.pem).count, 2)
        // Headers glued together do not confuse it.
        XCTAssertEqual(kinds("-----BEGIN PRIVATE KEY-----BEGIN PRIVATE KEY----------BEGIN "), [])
    }
}
