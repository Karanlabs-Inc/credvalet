import XCTest
@testable import CredValetCore

final class RefTests: XCTestCase {
    func testParsesPlainAndURLForms() throws {
        XCTAssertEqual(try Ref("layerten/anthropic/prod").path, "layerten/anthropic/prod")
        XCTAssertEqual(try Ref("credvalet://layerten/anthropic").path, "layerten/anthropic")
        XCTAssertEqual(try Ref("  CREDVALET://LayerTen/Anthropic/ ").path, "layerten/anthropic")
        XCTAssertEqual(try Ref("a.b_c-d/1").segments, ["a.b_c-d", "1"])
        XCTAssertEqual(try Ref("shared/openai").url, "credvalet://shared/openai")
        XCTAssertEqual(try Ref("shared/openai").name, "openai")
    }

    func testRejectsBadRefs() {
        for bad in ["", "/", "a//b", "a/../b", "a/./b", "has space", "ünïcode", "a/-b", "a/b?c",
                    String(repeating: "a", count: 201), "a/b/c/d/e/f/g/h/i"] {
            XCTAssertThrowsError(try Ref(bad), "'\(bad)' should be rejected")
        }
    }

    func testSlugFoldsWhatPeopleType() {
        XCTAssertEqual(Ref.slug("Karya Emlak"), "karya-emlak")
        XCTAssertEqual(Ref.slug("Fısıltı İşitme"), "fisilti-isitme")
        XCTAssertEqual(Ref.slug("  --My_App!! "), "my-app")
        XCTAssertEqual(Ref.slug("çğıöşü"), "cgiosu")
    }

    func testCodableRoundTrip() throws {
        let ref = try Ref("a/b")
        let data = try JSONEncoder().encode([ref])
        XCTAssertEqual(String(decoding: data, as: UTF8.self), "[\"a\\/b\"]")
        XCTAssertEqual(try JSONDecoder().decode([Ref].self, from: data), [ref])
        XCTAssertThrowsError(try JSONDecoder().decode([Ref].self, from: Data("[\"a b\"]".utf8)))
    }

    func testSecretPointer() throws {
        let pointer = try SecretPointer("credvalet://db/main#password")
        XCTAssertEqual(pointer.ref.path, "db/main")
        XCTAssertEqual(pointer.field, "password")
        XCTAssertEqual(pointer.description, "credvalet://db/main#password")
        XCTAssertNil(try SecretPointer("db/main").field)
        XCTAssertThrowsError(try SecretPointer("db/main#"))
        XCTAssertTrue(SecretPointer.looksLikeReference("credvalet://x"))
        XCTAssertFalse(SecretPointer.looksLikeReference("https://x"))
    }
}

final class HostPatternTests: XCTestCase {
    func testExactHostMeansHTTPSOnDefaultPort() throws {
        let pattern = try HostPattern("api.example.com")
        XCTAssertTrue(pattern.matches(scheme: "https", host: "api.example.com", port: nil))
        XCTAssertTrue(pattern.matches(scheme: "https", host: "API.Example.com.", port: 443))
        XCTAssertFalse(pattern.matches(scheme: "http", host: "api.example.com", port: nil))
        XCTAssertFalse(pattern.matches(scheme: "https", host: "api.example.com", port: 8443))
        XCTAssertFalse(pattern.matches(scheme: "https", host: "evil-api.example.com", port: nil))
        XCTAssertFalse(pattern.matches(scheme: "https", host: "api.example.com.evil.com", port: nil))
        XCTAssertFalse(pattern.matches(scheme: "https", host: "example.com", port: nil))
    }

    func testWildcardMatchesSubdomainsOnly() throws {
        let pattern = try HostPattern("*.supabase.co")
        XCTAssertTrue(pattern.matches(scheme: "https", host: "abc.supabase.co", port: nil))
        XCTAssertTrue(pattern.matches(scheme: "https", host: "a.b.supabase.co", port: nil))
        XCTAssertFalse(pattern.matches(scheme: "https", host: "supabase.co", port: nil))
        XCTAssertFalse(pattern.matches(scheme: "https", host: "notsupabase.co", port: nil))
        XCTAssertFalse(pattern.matches(scheme: "https", host: "abc.supabase.co.evil.com", port: nil))
    }

    func testPortsAndSchemes() throws {
        let custom = try HostPattern("internal.example.com:8443")
        XCTAssertTrue(custom.matches(scheme: "https", host: "internal.example.com", port: 8443))
        XCTAssertFalse(custom.matches(scheme: "https", host: "internal.example.com", port: nil))
        XCTAssertEqual(custom.description, "internal.example.com:8443")

        let local = try HostPattern("http://127.0.0.1:3000")
        XCTAssertTrue(local.matches(scheme: "http", host: "127.0.0.1", port: 3000))
        XCTAssertFalse(local.matches(scheme: "https", host: "127.0.0.1", port: 3000))
        XCTAssertEqual(local.description, "http://127.0.0.1:3000")

        let v6 = try HostPattern("http://[::1]:8080")
        XCTAssertTrue(v6.matches(scheme: "http", host: "[::1]", port: 8080))
        XCTAssertEqual(v6.description, "http://[::1]:8080")
    }

    func testRejectsBroadOrUnsafePatterns() {
        for bad in ["", "*", "*.com", "a.*.com", "api.*", "http://api.example.com", "http://127.evil.com",
                    "ftp://example.com", "example.com/path", "user@example.com", "example.com:0",
                    "example.com:99999", "exa mple.com"] {
            XCTAssertThrowsError(try HostPattern(bad), "'\(bad)' should be rejected")
        }
    }

    func testLoopbackDetectionLooksAtTheWholeAddress() {
        XCTAssertTrue(HostPattern.isLoopback("localhost"))
        XCTAssertTrue(HostPattern.isLoopback("127.0.0.1"))
        XCTAssertTrue(HostPattern.isLoopback("127.1.2.3"))
        XCTAssertTrue(HostPattern.isLoopback("::1"))
        XCTAssertFalse(HostPattern.isLoopback("127.0.0.1.evil.com"))
        XCTAssertFalse(HostPattern.isLoopback("127.evil.com"))
        XCTAssertFalse(HostPattern.isLoopback("127.0.0.256"))
        XCTAssertFalse(HostPattern.isLoopback("localhost.evil.com"))
    }
}

final class AuthRecipeTests: XCTestCase {
    func testTemplateRendering() throws {
        let template = try Template("Bearer {secret}")
        XCTAssertEqual(template.render { _ in "abc" }, "Bearer abc")
        let mixed = try Template("{field:user}:{secret}!")
        XCTAssertEqual(mixed.render { $0 == nil ? "S" : "F(\($0!))" }, "F(user):S!")
        XCTAssertFalse(try Template("literal").referencesValues)
        XCTAssertTrue(try Template("{secret}").referencesValues)
    }

    func testTemplateRejectsUnknownPlaceholders() {
        XCTAssertThrowsError(try Template("{password}"))
        XCTAssertThrowsError(try Template("{secret"))
        XCTAssertThrowsError(try Template("{field:}"))
    }

    func testRecipeValidation() throws {
        XCTAssertNoThrow(try AuthRecipe.bearer.validate())
        XCTAssertNoThrow(try AuthRecipe(pathPrefix: "/bot{secret}").validate())
        XCTAssertThrowsError(try AuthRecipe(headers: ["Host": "{secret}"]).validate())
        XCTAssertThrowsError(try AuthRecipe(headers: ["Bad Name": "{secret}"]).validate())
        XCTAssertThrowsError(try AuthRecipe(pathPrefix: "bot{secret}").validate())
        XCTAssertThrowsError(try AuthRecipe(headers: ["X": "{nope}"]).validate())
    }

    func testReservedHeaders() {
        let recipe = AuthRecipe(headers: ["X-Api-Key": "{secret}"], basic: .init(username: "u", password: "{secret}"))
        XCTAssertEqual(recipe.reservedHeaderNames, ["x-api-key", "authorization"])
    }

    func testDecodesWithMissingKeys() throws {
        let recipe = try JSONDecoder().decode(AuthRecipe.self, from: Data(#"{"query":{"key":"{secret}"}}"#.utf8))
        XCTAssertEqual(recipe, .query("key"))
    }
}

final class AccessRuleTests: XCTestCase {
    func testPathMatching() {
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/**", path: "/anything/at/all"))
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/v1/**", path: "/v1/charges/ch_1"))
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/v1/**", path: "/v1"))
        XCTAssertFalse(AccessRule.pathMatches(pattern: "/v1/**", path: "/v2/charges"))
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/v1/*/refunds", path: "/v1/ch_1/refunds"))
        XCTAssertFalse(AccessRule.pathMatches(pattern: "/v1/*/refunds", path: "/v1/a/b/refunds"))
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/v1/cust*", path: "/v1/customers"))
        XCTAssertFalse(AccessRule.pathMatches(pattern: "/v1/cust*", path: "/v1/customers/x"))
        // Without wildcards a pattern is a prefix on segment boundaries.
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/v1/charges", path: "/v1/charges/ch_1"))
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/v1/charges", path: "/v1/charges?limit=3"))
        XCTAssertFalse(AccessRule.pathMatches(pattern: "/v1/charges", path: "/v1/chargesX"))
    }

    func testPathTricksDoNotSlipPast() {
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/admin/**", path: "//admin//users"))
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/admin/**", path: "/public/../admin/users"))
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/admin/**", path: "/%61dmin/users"))
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/admin/**", path: "/public/%2e%2e/admin"))
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/admin/**", path: "/./admin/x"))
    }

    /// Servers disagree on what a path means. A restricting rule must
    /// match under any reading, a permitting rule only under all of them.
    func testRestrictingRulesMatchEveryReadingOfAPath() {
        let deny = AccessRule(path: "/admin/**", action: .deny)
        for path in [
            "/admin/users",
            "/public%2F..%2Fadmin/users",        // encoded slashes around a dot segment
            "/public%252F..%252Fadmin/users",    // the same, double-encoded
            "/public\\..\\admin/users",          // backslashes as separators
            "/admin;jsessionid=1/users",         // path parameters
            "/ADMIN/users",                      // a case-insensitive server
            "/%41dmin/users",
            "/x/..;/admin/users",
        ] {
            XCTAssertTrue(deny.matches(method: "GET", path: path), "deny should match \(path)")
        }
        XCTAssertFalse(deny.matches(method: "GET", path: "/public/admin-guide"))
        XCTAssertTrue(AccessRule(path: "/admin/**", action: .ask).matches(method: "GET", path: "/a%2F..%2Fadmin"))
    }

    func testPermittingRulesNeedEveryReadingToAgree() {
        let allow = AccessRule(methods: ["GET"], path: "/v1/models/**", action: .allow)
        XCTAssertTrue(allow.matches(method: "GET", path: "/v1/models/claude"))
        XCTAssertTrue(allow.matches(method: "GET", path: "/v1/models/a%20b"))
        // Read literally this stays under /v1/models. A server that decodes
        // first would be sent to /admin, so the rule must not apply.
        XCTAssertFalse(allow.matches(method: "GET", path: "/v1/models/%2e%2e%2F%2e%2e%2Fadmin"))
        XCTAssertFalse(allow.matches(method: "GET", path: "/v1/models/x%2F..%2F..%2F..%2Fadmin"))
        XCTAssertFalse(allow.matches(method: "GET", path: "/v1/models\\..\\..\\admin"))
        XCTAssertFalse(allow.matches(method: "GET", path: "/V1/Models/claude"))
        XCTAssertFalse(allow.matches(method: "GET", path: "/v1/models;x/../../admin"))
    }

    func testLenientSegments() {
        XCTAssertEqual(AccessRule.lenientSegments(of: "/a%2Fb/c;p=1/%2e%2e/d?q=%2F"), ["a", "b", "d"])
        XCTAssertEqual(AccessRule.segments(of: "/a%2Fb/c;p=1/%2e%2e/d?q=%2F"), ["a/b", "d"])
        XCTAssertEqual(AccessRule.lenientSegments(of: "/%25252e%25252e/x"), ["x"])
        // A malformed escape is left alone and does not stop the rest from
        // being decoded.
        XCTAssertEqual(AccessRule.lenientSegments(of: "/a%zz/b%2Fc/%4"), ["a%zz", "b", "c", "%4"])
        XCTAssertEqual(AccessRule.segments(of: "/a%zz/%61"), ["a%zz", "a"])
        // Fullwidth slash and dots.
        XCTAssertEqual(AccessRule.lenientSegments(of: "/x\u{FF0F}\u{FF0E}\u{FF0E}\u{FF0F}admin"), ["admin"])
    }

    /// One bad escape used to make the whole lenient reading fall back to
    /// the undecoded path, which let a deny rule be skipped.
    func testMalformedEscapesDoNotDisableDecoding() {
        let deny = AccessRule(path: "/admin/**", action: .deny)
        let allow = AccessRule(path: "/v1/models/**", action: .allow)
        for path in [
            "/public%2F..%2Fadmin/users%zz",
            "/public%2F..%2Fadmin/users%",
            "/public%2F..%2Fadmin/%ff",
            "/%zz/..%2Fadmin/users",
        ] {
            XCTAssertTrue(deny.matches(method: "GET", path: path), "deny should match \(path)")
        }
        XCTAssertFalse(allow.matches(method: "GET", path: "/v1/models/x%zz%2F..%2F..%2F..%2Fadmin"))
    }

    /// Folding look-alike characters can create new escapes and new
    /// separators, so it has to run in the same loop as decoding.
    func testFoldingAndDecodingFeedEachOther() {
        let deny = AccessRule(path: "/admin/**", action: .deny)
        let allow = AccessRule(path: "/v1/models/**", action: .allow)
        for path in [
            "/x\u{FF05}2F..\u{FF05}2Fadmin/users",        // fullwidth percent starts an escape
            "/x%EF%BC%852F..%EF%BC%852Fadmin/users",      // the same, itself percent-encoded
            "/x%5C..%5Cadmin/users",                      // an encoded backslash
            "/x\u{FF3C}..\u{FF3C}admin/users",            // a fullwidth backslash
            "/x%EF%BC%8F%EF%BC%8E%EF%BC%8E%EF%BC%8Fadmin", // encoded fullwidth "/../"
        ] {
            XCTAssertTrue(deny.matches(method: "GET", path: path), "deny should match \(path)")
        }
        // The same tricks used to climb out of an allowed prefix.
        for separator in ["\u{FF05}2F", "%EF%BC%852F", "%5C", "\u{FF3C}", "%EF%BC%8F"] {
            let path = "/v1/models/x" + String(repeating: separator + "..", count: 3) + separator + "admin"
            XCTAssertFalse(allow.matches(method: "GET", path: path), "allow should not match \(path)")
            XCTAssertTrue(deny.matches(method: "GET", path: path), "deny should match \(path)")
        }
        // An encoded or look-alike "?" could end the path early on some
        // servers, so such a path is treated as unreadable.
        XCTAssertNil(AccessRule.lenientSegments(of: "/admin%3F/x"))
        XCTAssertNil(AccessRule.lenientSegments(of: "/admin\u{FF1F}x"))
        XCTAssertNil(AccessRule.lenientSegments(of: "/admin%23x"))
        // A real query string is not part of the path and is fine.
        XCTAssertEqual(AccessRule.lenientSegments(of: "/v1/models?limit=3#top"), ["v1", "models"])
    }

    /// Paths that cannot be read with confidence count against the caller.
    func testUnreadablePathsFailClosed() {
        let deny = AccessRule(path: "/admin/**", action: .deny)
        let allow = AccessRule(path: "/**", action: .allow)
        // "%2F" percent-encoded twelve times over: "%25252525…2F".
        let nested = "/a%" + String(repeating: "25", count: 12) + "2Fb"
        for path in [nested, "/files/a%00.png", "/files/%c0%af..%c0%afadmin", "/a%0d%0ab"] {
            XCTAssertNil(AccessRule.lenientSegments(of: path), path)
            XCTAssertTrue(deny.matches(method: "GET", path: path), "deny should match \(path)")
            XCTAssertFalse(allow.matches(method: "GET", path: path), "allow should not match \(path)")
        }
    }

    /// A combining mark after a separator makes one Swift `Character` out
    /// of the two, so code that splits or searches by character does not
    /// see the separator. Every server does.
    func testCombiningMarksDoNotHideSeparators() {
        let deny = AccessRule(path: "/v1/admin/**", action: .deny)
        // A lenient server decodes the slashes, drops the odd segment with
        // ".." and arrives at /v1/admin/users.
        XCTAssertTrue(deny.matches(method: "GET", path: "/v1/public%2F..%2Fadmin%2F%CC%81%2F..%2Fusers"))
        XCTAssertTrue(deny.matches(method: "GET", path: "/v1/admin/\u{0301}/../users"))
        XCTAssertTrue(deny.matches(method: "GET", path: "/v1/admin\u{0338}/../admin/users"))

        let allow = AccessRule(path: "/v1/public/**", action: .allow)
        // Split by character this reads as /v1/public/y. It is sent to
        // /admin/v1/public/y.
        XCTAssertFalse(allow.matches(method: "GET", path: "/admin/\u{0301}x/../v1/public/y"))
        XCTAssertFalse(allow.matches(method: "GET", path: "/admin%2F%CC%81x/../v1/public/y"))
        XCTAssertTrue(allow.matches(method: "GET", path: "/v1/public/y"))

        XCTAssertEqual(AccessRule.segments(of: "/a/\u{0301}b/c"), ["a", "\u{0301}b", "c"])
        XCTAssertEqual(AccessRule.segments(of: "/v1/charges?\u{0301}x=1"), ["v1", "charges"])
        XCTAssertEqual(AccessRule.segments(of: "/v1/charges#\u{20DD}x"), ["v1", "charges"])
        // A mark on a separator is not something to guess about.
        XCTAssertNil(AccessRule.lenientSegments(of: "/a/%CC%81b"))
        XCTAssertNil(AccessRule.lenientSegments(of: "/a%3F%CC%81b"))
        XCTAssertNil(AccessRule.lenientSegments(of: "/a;%CC%81b/c"))
        XCTAssertNil(AccessRule.lenientSegments(of: "/a/..%CC%81/c"))
        XCTAssertNil(AccessRule.lenientSegments(of: "/a\\\u{0301}b"))
        // A mark on a letter is ordinary text.
        XCTAssertEqual(AccessRule.lenientSegments(of: "/caf%65%CC%81/x"), ["caf\u{00E9}", "x"])
    }

    func testCharactersServersMayDropMakeAPathUnreadable() {
        for path in [
            "/adm%E2%80%8Bin",        // zero-width space
            "/adm%C2%ADin",           // soft hyphen
            "/a%E2%80%AEnimda",       // right-to-left override
            "/a%EF%BB%BFb",           // byte order mark
            "/a%E2%80%A8b",           // line separator
            "/a%C0%AFb",              // overlong encoding of "/"
            "/a%ED%A0%80b",           // a surrogate
            "/a%EE%80%80b",           // private use
        ] {
            XCTAssertNil(AccessRule.lenientSegments(of: path), path)
            XCTAssertTrue(AccessRule(path: "/admin", action: .deny).matches(method: "GET", path: path), path)
            XCTAssertFalse(AccessRule(path: "/**", action: .allow).matches(method: "GET", path: path), path)
        }
        let long = "/" + String(repeating: "a/", count: 9000)
        XCTAssertNil(AccessRule.lenientSegments(of: long))
    }

    func testRestrictingRulesCompareLoosely() {
        let deny = AccessRule(path: "/v1/admin", action: .deny)
        for path in ["/v1/ADMIN", "/v1/admi%C5%84", "/v1/admin.", "/v1/admin%20", "/v1/\u{FF41}dmin", "/v1/admin/x"] {
            XCTAssertTrue(deny.matches(method: "GET", path: path), path)
        }
        XCTAssertFalse(deny.matches(method: "GET", path: "/v1/administrators"))

        let allow = AccessRule(path: "/v1/admin", action: .allow)
        XCTAssertTrue(allow.matches(method: "GET", path: "/v1/admin"))
        for path in ["/v1/ADMIN", "/v1/admi%C5%84", "/v1/admin.", "/v1/admin%20", "/v1/\u{FF41}dmin"] {
            XCTAssertFalse(allow.matches(method: "GET", path: path), path)
        }
        // A pattern with letters outside ASCII still works both ways.
        XCTAssertTrue(AccessRule(path: "/caf\u{00E9}/**", action: .allow).matches(method: "GET", path: "/caf%C3%A9/menu"))
        XCTAssertTrue(AccessRule(path: "/caf\u{00E9}/**", action: .deny).matches(method: "GET", path: "/cafe/menu"))
    }

    func testManyWildcardsStayFast() {
        let pattern = "/" + Array(repeating: "**/a", count: 12).joined(separator: "/") + "/**/b"
        let path = "/" + Array(repeating: "a", count: 400).joined(separator: "/")
        let started = Date()
        XCTAssertFalse(AccessRule.pathMatches(pattern: pattern, path: path))
        XCTAssertTrue(AccessRule.pathMatches(pattern: pattern, path: path + "/b"))
        XCTAssertLessThan(Date().timeIntervalSince(started), 2)

        XCTAssertTrue(AccessRule.pathMatches(pattern: "/a/**/z", path: "/a/z"))
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/a/**/z", path: "/a/b/c/z"))
        XCTAssertFalse(AccessRule.pathMatches(pattern: "/a/**/z", path: "/a/b/c"))
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/a/*b*c", path: "/a/xxbyyc"))
        XCTAssertFalse(AccessRule.pathMatches(pattern: "/a/*b*c", path: "/a/xxbyy"))
        XCTAssertTrue(AccessRule.pathMatches(pattern: "/a/*", path: "/a/anything"))
        XCTAssertFalse(AccessRule.pathMatches(pattern: "/a/*", path: "/a"))
    }

    func testRulePatternsAreValidated() {
        XCTAssertThrowsError(try AccessRule(path: "v1/x", action: .deny).validate())
        XCTAssertThrowsError(try AccessRule(path: "/v1/x?y=1", action: .deny).validate())
        XCTAssertThrowsError(try AccessRule(path: "/v1/x#y", action: .deny).validate())
        XCTAssertThrowsError(try AccessRule(path: "/v1/x\ny", action: .deny).validate())
        XCTAssertThrowsError(try AccessRule(path: "/" + String(repeating: "a", count: 600), action: .deny).validate())
        XCTAssertThrowsError(try AccessRule(methods: ["GE T"], path: "/v1", action: .deny).validate())
        XCTAssertThrowsError(try AccessRule(methods: [""], path: "/v1", action: .deny).validate())
        XCTAssertNoThrow(try AccessRule(methods: ["get"], path: "/v1/**", action: .deny).validate())
    }

    func testRequestSummaryCannotBeDisguised() {
        let shape = RequestShape(
            scheme: "https", host: "api.example.com", port: nil, method: "delete",
            path: "/v1/\u{202E}segrahc/\u{200B}x y?token=abc")
        XCTAssertEqual(shape.summary, "DELETE https://api.example.com/v1/%E2%80%AEsegrahc/%E2%80%8Bx%20y")
        XCTAssertEqual(
            RequestShape(scheme: "https", host: "h.example", port: 8443, method: "GET", path: "").summary,
            "GET https://h.example:8443/")
        let long = RequestShape(
            scheme: "https", host: "h.example", port: nil, method: "GET",
            path: "/" + String(repeating: "a", count: 1000))
        XCTAssertTrue(long.summary.hasSuffix("… (489 more bytes)"), long.summary)
    }

    func testDotSegmentsAreFoundInEveryReading() {
        for path in [
            "/v1/public/../admin",
            "/v1/./admin",
            "/v1/%2e%2e/admin",               // encoded
            "/v1/%252e%252e/admin",           // double-encoded
            "/v1/a%2F..%2Fadmin",             // behind encoded slashes
            "/v1/a\\..\\admin",               // behind backslashes
            "/v1/..;x=1/admin",               // with path parameters
            "/v1/..%20/admin",                // a trailing space, which Windows drops
            "/v1/.../admin",
            "/v1/%20/admin",                  // a part some servers drop
            "/v1/..%09/admin",
            "/v1/\u{FF0E}\u{FF0E}/admin",     // fullwidth dots
            "/v1/\u{2025}/admin",             // two dot leader
            "/v1/..%3Fx/admin",               // a decoded "?" may end the path
            "/v1/.%E2%80%8B./admin",          // dots around a zero-width space
            "/v1/..%FF/../admin",
            "/v1/x/..",
        ] {
            XCTAssertTrue(RequestPath.hasDotSegment(path), path)
        }
        for path in [
            "/", "", "/v1/models", "/.well-known/openid-configuration", "/v1/file.tar.gz",
            "/v1/..foo/bar", "/v1/a.b./c", "/v1/a%20b/c", "/v1/items;v=1.0/x", "/v1/x?next=../y",
            "/v1/caf%E9/x", "/api/v4/projects/group%2Fproject",
        ] {
            XCTAssertFalse(RequestPath.hasDotSegment(path), path)
        }
        // Too long or too deeply nested to search: the worst is assumed.
        XCTAssertTrue(RequestPath.hasDotSegment("/" + String(repeating: "a/", count: 9000)))
        XCTAssertTrue(RequestPath.hasDotSegment("/a%" + String(repeating: "25", count: 12) + "2Fb"))
    }

    func testUnusualPathsAreFlagged() {
        func shape(_ path: String) -> RequestShape {
            RequestShape(scheme: "https", host: "api.example.com", port: nil, method: "GET", path: path)
        }
        XCTAssertNil(shape("/v1/models?limit=3").pathNote)
        XCTAssertNil(shape("/v1/caf%C3%A9").pathNote)
        XCTAssertNotNil(shape("/api/v4/projects/group%2Fproject").pathNote)
        XCTAssertNotNil(shape("/v1/admin;x=1").pathNote)
        XCTAssertNotNil(shape("/v1/adm%E2%80%8Bin").pathNote)
        XCTAssertEqual(shape("/x").origin, "https://api.example.com")
        XCTAssertEqual(
            RequestShape(scheme: "http", host: "127.0.0.1", port: 3000, method: "GET", path: "/").origin,
            "http://127.0.0.1:3000")
    }

    func testOnlyPlainHostNamesMatchAPattern() throws {
        let exact = try HostPattern("api.example.com")
        XCTAssertTrue(exact.matches(host: "API.example.com."))
        XCTAssertFalse(exact.matches(host: "api.example.com\u{0301}"))
        XCTAssertFalse(exact.matches(host: "api.example.com/\u{0301}evil.test"))
        XCTAssertFalse(exact.matches(host: "api.example\u{FF0E}com"))
        XCTAssertFalse(exact.matches(host: "api.example.com%2eevil.test"))
        let wildcard = try HostPattern("*.example.com")
        XCTAssertTrue(wildcard.matches(host: "a.b.example.com"))
        XCTAssertFalse(wildcard.matches(host: "example.com"))
        XCTAssertFalse(wildcard.matches(host: ".example.com\u{0301}"))
        XCTAssertFalse(wildcard.matches(host: "evil.test/.example.com"))
        XCTAssertFalse(wildcard.matches(host: "*.example.com"))
    }

    func testParsingShortForm() throws {
        let deny = try AccessRule(parsing: "deny DELETE /v1/**")
        XCTAssertEqual(deny.action, .deny)
        XCTAssertEqual(deny.methods, ["DELETE"])
        XCTAssertEqual(deny.path, "/v1/**")
        XCTAssertTrue(deny.matches(method: "delete", path: "/v1/x"))
        XCTAssertFalse(deny.matches(method: "GET", path: "/v1/x"))

        let ask = try AccessRule(parsing: "ask post,put /v1/charges 30/min")
        XCTAssertEqual(ask.methods, ["POST", "PUT"])
        XCTAssertEqual(ask.limitPerMinute, 30)
        XCTAssertEqual(ask.summary, "ask POST,PUT /v1/charges 30/min")

        let any = try AccessRule(parsing: "allow *")
        XCTAssertTrue(any.matches(method: "PATCH", path: "/whatever"))

        XCTAssertThrowsError(try AccessRule(parsing: "maybe GET /"))
        XCTAssertThrowsError(try AccessRule(parsing: "deny GET 0/min"))
        XCTAssertThrowsError(try AccessRule(parsing: "deny G3T /"))
    }

    func testASecondPathOrLimitIsRefused() throws {
        // The last one used to win without a word: this rule denied /b
        // and left /a open.
        XCTAssertThrowsError(try AccessRule(parsing: "deny DELETE /a /b")) { error in
            XCTAssertTrue("\(error)".contains("two paths, '/a' and '/b'"), "\(error)")
        }
        XCTAssertThrowsError(try AccessRule(parsing: "allow GET /v1/** /v2/**"))
        XCTAssertThrowsError(try AccessRule(parsing: "ask * /a 5/min /a"))
        // And this one let 500 requests a minute through, not 5.
        XCTAssertThrowsError(try AccessRule(parsing: "limit * /x 5/min 500/min")) { error in
            XCTAssertTrue("\(error)".contains("two limits, '5/min' and '500/min'"), "\(error)")
        }
        XCTAssertThrowsError(try AccessRule(parsing: "allow GET 60/min /x 60/min"))

        // One of each, in any order, is a rule as before.
        XCTAssertEqual(try AccessRule(parsing: "limit 5/min /x GET").summary, "limit GET /x 5/min")
        XCTAssertEqual(try AccessRule(parsing: "deny DELETE /a").path, "/a")
        XCTAssertEqual(try AccessRule(parsing: "deny DELETE").path, "/**")
        // Methods may come in several words.
        XCTAssertEqual(try AccessRule(parsing: "ask POST PUT,patch /a").methods, ["POST", "PUT", "PATCH"])
    }

    func testAStarWithMethodsIsRefused() throws {
        // "allow GET *" allowed every method and "allow * GET" only GET.
        for text in ["allow GET * /a", "allow * GET /a", "deny DELETE,PUT *"] {
            XCTAssertThrowsError(try AccessRule(parsing: text), text) { error in
                XCTAssertTrue("\(error)".contains("every method"), "\(error)")
            }
        }
        XCTAssertEqual(try AccessRule(parsing: "allow * /a").methods, [])
    }

    func testEscapesInAPatternAreRefused() throws {
        // A request's path is decoded before it is compared and the
        // pattern is not, so a rule written with an escape matched nothing:
        // this one did not deny what it names.
        let neverMatched = AccessRule(methods: ["DELETE"], path: "/files/my%20docs/**", action: .deny)
        XCTAssertFalse(neverMatched.matches(method: "DELETE", path: "/files/my%20docs/report"))
        XCTAssertFalse(neverMatched.matches(method: "DELETE", path: "/files/my docs/report"))

        for text in ["deny DELETE /files/my%20docs/**", "deny * /a%2Fb", "allow GET /caf%C3%A9", "ask * /x%2a", "deny * /a/%41"] {
            XCTAssertThrowsError(try AccessRule(parsing: text), text) { error in
                XCTAssertTrue("\(error)".contains("Write the character itself"), "\(error)")
            }
        }
        XCTAssertThrowsError(try AccessRule(parsing: "deny * /a%2Fb")) { error in
            XCTAssertTrue("\(error)".contains("'%2F'"), "\(error)")
        }

        // Written with the character itself, or a "*" for a space, the
        // rule does what it says.
        let written = try AccessRule(parsing: "deny DELETE /files/my*docs/**")
        XCTAssertTrue(written.matches(method: "DELETE", path: "/files/my%20docs/report"))
        XCTAssertTrue(try AccessRule(parsing: "deny * /café").matches(method: "GET", path: "/caf%C3%A9"))

        // A "%" that starts no escape is a percent sign, and matches one.
        let percent = try AccessRule(parsing: "deny * /sale/100%/items")
        XCTAssertTrue(percent.matches(method: "GET", path: "/sale/100%25/items"))
        XCTAssertNoThrow(try AccessRule(parsing: "deny * /a%zz"))
        XCTAssertNoThrow(try AccessRule(parsing: "deny * /a%4"))
        XCTAssertNoThrow(try AccessRule(parsing: "deny * /100%"))
    }

    func testALimitIsItsOwnKindOfRule() throws {
        let limit = try AccessRule(parsing: "limit * /** 120/min")
        XCTAssertEqual(limit.action, .limit)
        XCTAssertEqual(limit.limitPerMinute, 120)
        XCTAssertEqual(limit.summary, "limit * /** 120/min")
        XCTAssertEqual(try AccessRule(parsing: limit.summary), limit)
        XCTAssertEqual(try AccessRule(parsing: "limit POST /v1/messages 30/min").methods, ["POST"])
        // A limit restricts, so it matches the way "deny" does: loosely.
        XCTAssertTrue(try AccessRule(parsing: "limit GET /v1/Things 5/min").matches(method: "GET", path: "/v1/things"))

        // A limit without a rate limits nothing.
        XCTAssertThrowsError(try AccessRule(parsing: "limit GET /v1/**")) { error in
            XCTAssertTrue("\(error)".contains("needs a rate"), "\(error)")
        }
        // "deny ... 120/min" used to be accepted and blocked everything,
        // which is not what its author meant.
        XCTAssertThrowsError(try AccessRule(parsing: "deny * /** 120/min")) { error in
            XCTAssertTrue("\(error)".contains("start the rule with 'limit'"), "\(error)")
        }

        // For all records, a limit is fine and an allow is not.
        XCTAssertNoThrow(try GlobalRule(host: "*", rule: limit).validate())
        XCTAssertThrowsError(try GlobalRule(host: "*", rule: AccessRule(parsing: "allow * /** 120/min")).validate())
    }

    func testGlobalRuleMatchesHost() throws {
        let rule = GlobalRule(host: "api.stripe.com", rule: AccessRule(methods: ["DELETE"], action: .deny))
        XCTAssertTrue(rule.matches(scheme: "https", host: "api.stripe.com", port: nil, method: "DELETE", path: "/v1/x"))
        XCTAssertFalse(rule.matches(scheme: "https", host: "api.openai.com", port: nil, method: "DELETE", path: "/v1/x"))
        let everywhere = GlobalRule(host: "*", rule: AccessRule(methods: ["DELETE"], action: .deny))
        XCTAssertTrue(everywhere.matches(scheme: "https", host: "anything.example", port: nil, method: "DELETE", path: "/"))
        XCTAssertThrowsError(try GlobalRule(host: "*.com", rule: AccessRule(action: .deny)).validate())
        // Global rules may be added without approval, so they must never
        // widen access.
        XCTAssertThrowsError(try GlobalRule(host: "*", rule: AccessRule(action: .allow)).validate())
        XCTAssertNoThrow(try GlobalRule(host: "*", rule: AccessRule(action: .ask)).validate())
    }
}

final class RecordTests: XCTestCase {
    func testPrimarySecretFollowsKind() throws {
        let sealed = SealedSecret(salt: Data(), box: Data(), updatedAt: Date())
        var record = Record(ref: try Ref("a/b"), kind: .login, fields: [
            Field(name: "username", value: .plain("me")),
            Field(name: "otp", value: .secret(sealed)),
            Field(name: "password", value: .secret(sealed)),
        ])
        XCTAssertEqual(record.primarySecretField?.name, "password")
        record.removeField("password")
        XCTAssertEqual(record.primarySecretField?.name, "otp")
        XCTAssertEqual(try record.resolveField("username").plainValue, "me")
        XCTAssertThrowsError(try record.resolveField("nope"))
        record.removeField("otp")
        XCTAssertThrowsError(try record.resolveField(nil))
    }

    func testValidation() throws {
        let ref = try Ref("a/b")
        XCTAssertNoThrow(try Record(ref: ref, kind: .apiKey).validate())
        XCTAssertThrowsError(try Record(ref: ref, kind: .apiKey, envName: "1BAD").validate())
        XCTAssertThrowsError(try Record(ref: ref, kind: .apiKey, envName: "HAS-DASH").validate())
        XCTAssertThrowsError(try Record(ref: ref, kind: .apiKey, fields: [
            Field(name: "x", value: .plain("1")), Field(name: "x", value: .plain("2")),
        ]).validate())
        XCTAssertThrowsError(try Record(ref: ref, kind: .apiKey, fields: [Field(name: "bad name", value: .plain("1"))]).validate())
        XCTAssertThrowsError(try Record(ref: ref, kind: .apiKey, auth: AuthRecipe(headers: ["Host": "x"])).validate())
    }

    func testFieldCodingKeepsPlainAndSealedApart() throws {
        let sealed = SealedSecret(salt: Data([1]), box: Data([2, 3]), updatedAt: Date(timeIntervalSince1970: 1_700_000_000))
        let fields = [Field(name: "host", value: .plain("example.com")), Field(name: "key", value: .secret(sealed))]
        let decoded = try CredValetJSON.decode([Field].self, from: try CredValetJSON.encode(fields))
        XCTAssertEqual(decoded, fields)
        XCTAssertTrue(decoded[1].isSecret)
        XCTAssertNil(decoded[1].plainValue)
    }

    func testBrokeredHTTPNeedsHostsRecipeAndSecret() throws {
        let sealed = SealedSecret(salt: Data(), box: Data(), updatedAt: Date())
        var record = Record(ref: try Ref("a/b"), kind: .apiKey, fields: [Field(name: "key", value: .secret(sealed))])
        XCTAssertFalse(record.supportsBrokeredHTTP)
        record.hosts = [try HostPattern("api.example.com")]
        XCTAssertFalse(record.supportsBrokeredHTTP)
        record.auth = .bearer
        XCTAssertTrue(record.supportsBrokeredHTTP)
        XCTAssertTrue(record.allowsHost(scheme: "https", host: "api.example.com", port: nil))
        XCTAssertFalse(record.allowsHost(scheme: "https", host: "example.com", port: nil))
    }
}

final class RecordSearchTests: XCTestCase {
    private func make(_ ref: String, service: String? = nil, environment: String? = nil, tags: [String] = [], host: String? = nil) throws -> Record {
        Record(ref: try Ref(ref), kind: .apiKey, service: service, environment: environment, tags: tags,
               hosts: try host.map { [try HostPattern($0)] } ?? [])
    }

    func testEveryWordMustMatch() throws {
        let records = [
            try make("layerten/anthropic/prod", service: "anthropic", environment: "prod"),
            try make("layerten/openai", service: "openai"),
            try make("shared/anthropic", service: "anthropic"),
            try make("uavforecast/openweather", service: "openweather", host: "api.openweathermap.org"),
        ]
        XCTAssertEqual(RecordSearch.rank(records, query: "layerten anthropic").map(\.ref.path), ["layerten/anthropic/prod"])
        XCTAssertEqual(Set(RecordSearch.rank(records, query: "anthropic").map(\.ref.path)), ["layerten/anthropic/prod", "shared/anthropic"])
        XCTAssertEqual(RecordSearch.rank(records, query: "credvalet://layerten/openai").map(\.ref.path), ["layerten/openai"])
        XCTAssertEqual(RecordSearch.rank(records, query: "weathermap").map(\.ref.path), ["uavforecast/openweather"])
        XCTAssertTrue(RecordSearch.rank(records, query: "layerten stripe").isEmpty)
        XCTAssertEqual(RecordSearch.rank(records, query: nil).count, 4)
        XCTAssertEqual(RecordSearch.rank(records, query: "LAYER").count, 2)
    }

    func testExactSegmentBeatsSubstring() throws {
        let records = [try make("app/openai-compatible"), try make("app/openai")]
        XCTAssertEqual(RecordSearch.rank(records, query: "openai").first?.ref.path, "app/openai")
    }

    func testFuzzyFallback() throws {
        let records = [try make("layerten/anthropic")]
        XCTAssertEqual(RecordSearch.rank(records, query: "lyrtn").count, 1)
        XCTAssertTrue(RecordSearch.isSubsequence("abc", of: "a-b-c"))
        XCTAssertFalse(RecordSearch.isSubsequence("abc", of: "acb"))
    }
}

final class CatalogTests: XCTestCase {
    func testEveryEntryIsWellFormed() throws {
        var ids = Set<String>()
        for definition in ServiceCatalog.all {
            XCTAssertTrue(ids.insert(definition.id).inserted, "duplicate id \(definition.id)")
            XCTAssertNoThrow(try Ref(definition.id), "\(definition.id) must be usable in a ref")
            XCTAssertFalse(definition.hosts.isEmpty, definition.id)
            for host in definition.hosts {
                XCTAssertNoThrow(try HostPattern(host), "\(definition.id): \(host)")
            }
            XCTAssertNoThrow(try definition.auth.validate(), definition.id)
            XCTAssertFalse(definition.auth.isEmpty, definition.id)
            XCTAssertFalse(definition.environmentNames.isEmpty, definition.id)
            for name in definition.environmentNames {
                XCTAssertNoThrow(try Record.validateEnvironmentName(name), "\(definition.id): \(name)")
            }
            // Every field a recipe refers to must be declared, so the app
            // and the CLI know to ask for it.
            for template in definition.auth.templates {
                for part in try Template(template).parts {
                    if case .field(let name) = part {
                        XCTAssertTrue(definition.requiredFields.contains(name), "\(definition.id) uses undeclared field \(name)")
                    }
                }
            }
        }
    }

    func testLookups() {
        XCTAssertEqual(ServiceCatalog.definition(forEnvironmentName: "anthropic_api_key")?.id, "anthropic")
        XCTAssertEqual(ServiceCatalog.definition(id: "Stripe")?.id, "stripe")
        XCTAssertEqual(ServiceCatalog.lookup("Hetzner Cloud")?.id, "hetzner")
        XCTAssertEqual(ServiceCatalog.lookup("OPENAI_API_KEY")?.id, "openai")
        XCTAssertNil(ServiceCatalog.lookup("no-such-service"))
        XCTAssertTrue(ServiceCatalog.definitions(forHost: "abc.supabase.co").contains { $0.id == "supabase" })
        XCTAssertTrue(ServiceCatalog.definitions(forHost: "example.com").isEmpty)
    }

    func testAnEntryIsAboutOneKindOfCredential() throws {
        // The Stripe entry says how a Stripe API key is sent. People do
        // not tell a key from a token, so it is about both.
        let stripe = try XCTUnwrap(ServiceCatalog.definition(id: "stripe"))
        XCTAssertEqual(stripe.kind, .apiKey)
        XCTAssertTrue(stripe.describes(.apiKey))
        XCTAssertTrue(stripe.describes(.token))

        // For any other kind the service is only a name: the password of
        // the Stripe dashboard is not sent as a bearer token, and an SSH
        // key filed under a provider is not that provider's API token.
        for kind in RecordKind.allCases where kind != .apiKey && kind != .token {
            XCTAssertFalse(stripe.describes(kind), "\(kind)")
        }

        // An entry about another kind is about that kind alone.
        for definition in ServiceCatalog.all where definition.kind != .apiKey && definition.kind != .token {
            for kind in RecordKind.allCases {
                XCTAssertEqual(definition.describes(kind), kind == definition.kind, "\(definition.id), \(kind)")
            }
        }
    }

    func testEnvironmentNamesAreNotShared() {
        var owners: [String: String] = [:]
        for definition in ServiceCatalog.all {
            for name in definition.environmentNames {
                XCTAssertNil(owners[name], "\(name) is claimed by \(owners[name] ?? "") and \(definition.id)")
                owners[name] = definition.id
            }
        }
    }
}
