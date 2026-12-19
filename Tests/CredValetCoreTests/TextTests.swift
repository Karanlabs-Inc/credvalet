import XCTest
@testable import CredValetCore

final class RedactorTests: XCTestCase {
    private let secret = "sk-test-MADEUP-0123456789abcdefXYZ"
    private let marker = "[redacted by credvalet]"

    private func redact(_ text: String, secrets: [String]? = nil) -> String {
        Redactor(secrets: (secrets ?? [secret]).map { Data($0.utf8) }).redacting(text)
    }

    func testPlainOccurrences() {
        XCTAssertEqual(redact("key=\(secret)\n"), "key=\(marker)\n")
        XCTAssertEqual(redact("\(secret)\(secret)"), "\(marker)\(marker)")
        XCTAssertEqual(redact("nothing to see"), "nothing to see")
        XCTAssertEqual(redact(""), "")
    }

    func testCommonEncodings() {
        let data = Data(secret.utf8)
        XCTAssertFalse(redact("b64: \(data.base64EncodedString())").contains(data.base64EncodedString()))
        XCTAssertFalse(redact("b64url: \(data.base64URLString)").contains(data.base64URLString))
        XCTAssertFalse(redact("hex: \(data.hexString)").contains(data.hexString))
        XCTAssertFalse(redact("HEX: \(data.hexString.uppercased())").contains(data.hexString.uppercased()))

        let odd = "p@ss word/with+chars&more=1"
        let encoded = "p%40ss%20word%2Fwith%2Bchars%26more%3D1"
        XCTAssertFalse(redact("q=\(encoded)", secrets: [odd]).contains(encoded))
        // Some servers write escapes in lower case, and a form body has a
        // plus sign for a space.
        let lower = "p%40ss%20word%2fwith%2bchars%26more%3d1"
        XCTAssertEqual(redact("q=\(lower)", secrets: [odd]), "q=\(marker)")
        let form = "p%40ss+word%2Fwith%2Bchars%26more%3D1"
        XCTAssertEqual(redact("q=\(form)", secrets: [odd]), "q=\(marker)")
        XCTAssertFalse(redact(#"{"k":"quote\"and\\slash-long-enough"}"#, secrets: [#"quote"and\slash-long-enough"#]).contains("slash-long"))
    }

    /// A path escapes fewer characters than a query does. Whoever writes a
    /// secret into one asks for the form it takes there.
    func testEscapedFormsForACharacterSetOfTheCallersOwn() {
        var path = CharacterSet.alphanumerics
        path.insert(charactersIn: "-._~:+")
        let forms = Redactor.escapedForms(of: "12345:AB+cd?ef#gh%ij", allowing: path)
        XCTAssertEqual(
            forms.map { String(decoding: $0, as: UTF8.self) },
            ["12345:AB+cd%3Fef%23gh%25ij", "12345:AB+cd%3fef%23gh%25ij"])
        // The redactor does not come to that form by itself.
        let echoed = "GET /bot12345:AB+cd%3Fef%23gh%25ij/getMe"
        XCTAssertEqual(redact(echoed, secrets: ["12345:AB+cd?ef#gh%ij"]), echoed)
        XCTAssertEqual(
            Redactor(secrets: [Data("12345:AB+cd?ef#gh%ij".utf8)] + forms).redacting(echoed), "GET /bot\(marker)/getMe")

        // Nothing to add for a text that stays as it is.
        XCTAssertTrue(Redactor.escapedForms(of: "plain-TOKEN_123", allowing: path).isEmpty)
        // Escapes change case. The text around them does not, and what
        // only looks like an escape is left alone.
        XCTAssertEqual(Redactor.lowercasingEscapes("A%2FB%zzC%4"), "A%2fB%zzC%4")
        XCTAssertEqual(Redactor.lowercasingEscapes("%C3%A9%"), "%c3%a9%")
    }

    func testBase64InsideALongerValue() {
        // `Authorization: Basic base64(user:secret)` for user names of every
        // length modulo three.
        for user in ["a", "ab", "abc", "abcd", "abcde"] {
            let header = Data("\(user):\(secret)".utf8).base64EncodedString()
            let output = redact("Authorization: Basic \(header)")
            XCTAssertTrue(output.contains(marker), "user '\(user)'")
            // What is left must not decode to anything containing most of
            // the secret.
            let leaked = output.replacingOccurrences(of: marker, with: "")
            XCTAssertLessThan(leaked.count, "Authorization: Basic ".count + 12, "user '\(user)' leaks: \(leaked)")
        }
    }

    func testStreamingAcrossChunkBoundaries() {
        let text = "before \(secret) middle \(secret) after"
        for size in [1, 2, 3, 5, 7, 16, 33] {
            var redactor = Redactor(secrets: [Data(secret.utf8)])
            var output = Data()
            let bytes = Array(text.utf8)
            var index = 0
            while index < bytes.count {
                let end = min(index + size, bytes.count)
                output.append(redactor.process(Data(bytes[index..<end])))
                index = end
            }
            output.append(redactor.finish())
            XCTAssertEqual(String(decoding: output, as: UTF8.self), "before \(marker) middle \(marker) after", "chunk size \(size)")
        }
    }

    func testOnlyHoldsBackWhatCouldBeASecret() {
        var redactor = Redactor(secrets: [Data(secret.utf8)])
        // Nothing here starts a secret, so everything passes straight
        // through. An interactive prompt must not get stuck in the buffer.
        XCTAssertEqual(redactor.process(Data("Password: ".utf8)), Data("Password: ".utf8))
        // A partial match is held, then released when it turns out not to
        // be one.
        XCTAssertEqual(redactor.process(Data("x sk-te".utf8)), Data("x ".utf8))
        XCTAssertEqual(redactor.process(Data("a!".utf8)), Data("sk-tea!".utf8))
        XCTAssertEqual(redactor.process(Data("sk-test-MADE".utf8)), Data())
        XCTAssertEqual(redactor.finish(), Data("sk-test-MADE".utf8))
    }

    func testLongestMatchWinsAcrossChunks() {
        // The stable Base64 prefix is itself a pattern. The full encoding
        // must still be removed when it arrives in two pieces.
        let value = "0123456789abcdefg"  // 17 bytes: Base64 ends in padding
        let encoded = Data(value.utf8).base64EncodedString()
        var redactor = Redactor(secrets: [Data(value.utf8)])
        var output = redactor.process(Data(encoded.prefix(20).utf8))
        output.append(redactor.process(Data(encoded.dropFirst(20).utf8)))
        output.append(redactor.finish())
        XCTAssertEqual(String(decoding: output, as: UTF8.self), marker)
    }

    func testShortSecretsAreNotSearchedFor() {
        XCTAssertEqual(redact("the cat sat", secrets: ["cat"]), "the cat sat")
        XCTAssertTrue(Redactor(secrets: [Data("abc".utf8)]).isEmpty)
    }

    func testMultiLineSecretsAreRedactedLineByLine() {
        let pem = """
        -----BEGIN PRIVATE KEY-----
        MADEUPMADEUPMADEUPMADEUPMADEUPMADEUPMADEUPMADEUP0001
        MADEUPMADEUPMADEUPMADEUPMADEUPMADEUPMADEUPMADEUP0002
        -----END PRIVATE KEY-----
        """
        let output = redact("line: MADEUPMADEUPMADEUPMADEUPMADEUPMADEUPMADEUPMADEUP0002 end", secrets: [pem])
        XCTAssertEqual(output, "line: \(marker) end")
        XCTAssertEqual(redact(pem, secrets: [pem]), marker)
    }

    func testTrailingNewlineInStoredValueIsIgnored() {
        XCTAssertEqual(redact("v=\(secret)", secrets: [secret + "\n"]), "v=\(marker)")
    }

    func testTheFormsOfASecretCanBeUsedElsewhere() {
        let data = Data(secret.utf8)
        let forms = Redactor.forms(of: data)
        XCTAssertEqual(forms.first, data)
        XCTAssertTrue(forms.contains(Data(data.base64EncodedString().utf8)))
        XCTAssertTrue(forms.contains(Data(data.hexString.utf8)))
        // What is inside a Basic credential is found by one of them.
        let basic = Data("user:\(secret)".utf8).base64EncodedString()
        XCTAssertTrue(forms.contains { basic.contains(String(decoding: $0, as: UTF8.self)) })
        // A value too short to search for safely has none.
        XCTAssertTrue(Redactor.forms(of: Data("abc".utf8)).isEmpty)
    }

    func testBinaryOutputPassesThrough() {
        let binary = Data((0...255).map { UInt8($0) })
        XCTAssertEqual(Redactor(secrets: [Data(secret.utf8)]).redacting(binary), binary)
    }
}

final class LineEndTests: XCTestCase {
    func testLineEndsAfterTheLastLineAreDropped() {
        XCTAssertEqual("value\n".withoutTrailingLineEnds, "value")
        XCTAssertEqual("value\r".withoutTrailingLineEnds, "value")
        XCTAssertEqual("value\n\n\r".withoutTrailingLineEnds, "value")
        XCTAssertEqual("value".withoutTrailingLineEnds, "value")
        XCTAssertEqual("".withoutTrailingLineEnds, "")
        XCTAssertEqual("\n\r\n".withoutTrailingLineEnds, "")
    }

    /// A carriage return and a line feed together are one `Character`,
    /// which is what a check with `hasSuffix("\n")` does not see.
    func testAWindowsLineEndIsDroppedToo() {
        XCTAssertFalse("value\r\n".hasSuffix("\n"), "the reason this is not done with hasSuffix")
        XCTAssertEqual("value\r\n".withoutTrailingLineEnds, "value")
        XCTAssertEqual("value\r\n\r\n".withoutTrailingLineEnds, "value")
        XCTAssertEqual("value\n\r\n".withoutTrailingLineEnds, "value")
    }

    func testOnlyTheEndIsTouched() {
        XCTAssertEqual("\r\nfirst\r\nsecond\r\n".withoutTrailingLineEnds, "\r\nfirst\r\nsecond")
        XCTAssertEqual("value \n".withoutTrailingLineEnds, "value ")
        XCTAssertEqual("e\u{301}\n".withoutTrailingLineEnds, "e\u{301}")
        XCTAssertEqual("value\u{2028}".withoutTrailingLineEnds, "value\u{2028}", "only the two characters a file ends a line with")
    }
}

final class DotEnvTests: XCTestCase {
    func testCommonForms() {
        let text = """
        # comment
        PLAIN=value
        export EXPORTED=yes
          SPACED = spaced value   # trailing comment
        EMPTY=
        HASH=abc#def
        SINGLE='literal $HOME \\n'
        DOUBLE="line1\\nline2 \\"quoted\\""
        URL=postgres://user:pw@host:5432/db?sslmode=require

        not an assignment
        YAML_STYLE: yes
        """
        let entries = Dictionary(uniqueKeysWithValues: DotEnv.parse(text).map { ($0.name, $0.value) })
        XCTAssertEqual(entries["PLAIN"], "value")
        XCTAssertEqual(entries["EXPORTED"], "yes")
        XCTAssertEqual(entries["SPACED"], "spaced value")
        XCTAssertEqual(entries["EMPTY"], "")
        XCTAssertEqual(entries["HASH"], "abc#def")
        XCTAssertEqual(entries["SINGLE"], "literal $HOME \\n")
        XCTAssertEqual(entries["DOUBLE"], "line1\nline2 \"quoted\"")
        XCTAssertEqual(entries["URL"], "postgres://user:pw@host:5432/db?sslmode=require")
        XCTAssertEqual(entries["YAML_STYLE"], "yes")
        XCTAssertEqual(entries.count, 9)
    }

    func testMultiLineValuesAndLineNumbers() {
        let text = "FIRST=1\nKEY=\"-----BEGIN-----\nMADEUP\n-----END-----\"\nAFTER=2\r\nLAST=3"
        let entries = DotEnv.parse(text)
        XCTAssertEqual(entries.map(\.name), ["FIRST", "KEY", "AFTER", "LAST"])
        XCTAssertEqual(entries[1].value, "-----BEGIN-----\nMADEUP\n-----END-----")
        XCTAssertEqual(entries.map(\.line), [1, 2, 5, 6])
    }

    func testUnterminatedQuoteDoesNotSwallowTheFile() {
        let entries = DotEnv.parse("A=\"oops\nB=2\n\nC='also open \nD=4")
        XCTAssertEqual(entries.map(\.name), ["A", "B", "C", "D"])
        XCTAssertEqual(entries.map(\.value), ["oops", "2", "also open", "4"])
        XCTAssertEqual(entries.map(\.line), [1, 2, 4, 5])
    }

    func testSecretHeuristics() {
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "ANTHROPIC_API_KEY", value: "x"))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "MY_SERVICE_TOKEN", value: "x"))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "DB_PASSWORD", value: "x"))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "DATABASE_URL", value: "postgres://u:p@h/db"))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "TELEGRAM_BOT_TOKEN", value: "x"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "PORT", value: "3000"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "NEXT_PUBLIC_API_KEY", value: "x"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "STRIPE_PUBLISHABLE_KEY", value: "x"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "DATABASE_URL", value: "postgres://localhost/db"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "API_KEY", value: ""))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "API_KEY", value: "credvalet://a/b"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "AUTH_URL", value: "https://example.com/login"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "MONKEY_BUSINESS", value: "x"))
    }

    func testEnvironmentFromFileName() {
        XCTAssertNil(SecretHeuristics.environment(fromFileName: ".env"))
        XCTAssertNil(SecretHeuristics.environment(fromFileName: ".env.local"))
        XCTAssertEqual(SecretHeuristics.environment(fromFileName: ".env.production"), "prod")
        XCTAssertEqual(SecretHeuristics.environment(fromFileName: ".env.production.local"), "prod")
        XCTAssertEqual(SecretHeuristics.environment(fromFileName: ".env.staging"), "staging")
        XCTAssertNil(SecretHeuristics.environment(fromFileName: "config.json"))
    }
}

final class ManifestTests: XCTestCase {
    func testParsesReferencesAndLiterals() throws {
        let manifest = try Manifest(parsing: """
        # comment
        ANTHROPIC_API_KEY=credvalet://shared/anthropic
        DATABASE_URL=credvalet://app/db#url
        LOG_LEVEL=debug
        """)
        XCTAssertEqual(manifest.bindings, [
            EnvBinding(name: "ANTHROPIC_API_KEY", pointer: try SecretPointer("shared/anthropic")),
            EnvBinding(name: "DATABASE_URL", pointer: try SecretPointer("app/db#url")),
        ])
        XCTAssertEqual(manifest.literals, ["LOG_LEVEL": "debug"])
    }

    func testErrorsNameTheLine() {
        XCTAssertThrowsError(try Manifest(parsing: "OK=1\nBAD=credvalet://not a ref\n")) { error in
            XCTAssertTrue((error as? CredValetError)?.message.contains("line 2") ?? false)
        }
    }

    func testSerializationRoundTrips() throws {
        var manifest = Manifest()
        manifest.set("KEY", pointer: try SecretPointer("a/b"))
        manifest.set("KEY", pointer: try SecretPointer("a/c#token"))
        manifest.entries.append(.init(name: "GREETING", literal: "hello \"world\" # not a comment"))
        manifest.entries.append(.init(name: "SIMPLE", literal: "1"))
        let parsed = try Manifest(parsing: manifest.serialized)
        XCTAssertEqual(parsed, manifest)
        XCTAssertEqual(parsed.bindings.count, 1)
    }

    func testLocateWalksUp() throws {
        let root = makeScratchDirectory(self)
        let nested = root.appendingPathComponent("a/b/c")
        try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
        XCTAssertNil(Manifest.locate(from: nested, home: root))
        try "X=1\n".write(to: root.appendingPathComponent("a/\(Manifest.fileName)"), atomically: true, encoding: .utf8)
        XCTAssertEqual(Manifest.locate(from: nested, home: root)?.resolvingSymlinksInPath().path,
                       root.appendingPathComponent("a/\(Manifest.fileName)").resolvingSymlinksInPath().path)
        // Not past the home directory, even if there is one further up.
        XCTAssertNil(Manifest.locate(from: nested, home: root.appendingPathComponent("a/b")))
    }

    // MARK: Adding to a manifest

    func testAddingToAManifestChangesNoLineThatIsThere() throws {
        func binding(_ name: String, _ ref: String) throws -> EnvBinding {
            EnvBinding(name: name, pointer: try SecretPointer(ref))
        }
        // No file yet: the comment at the top and the lines.
        let fresh = try Manifest.adding([try binding("A_KEY", "app/a"), try binding("B_KEY", "app/b#token")], to: nil)
        XCTAssertEqual(fresh.added, ["A_KEY", "B_KEY"])
        XCTAssertEqual(fresh.text?.split(separator: "\n").suffix(2).map(String.init), ["A_KEY=credvalet://app/a", "B_KEY=credvalet://app/b#token"])
        XCTAssertEqual(try Manifest(parsing: try XCTUnwrap(fresh.text)).bindings, [try binding("A_KEY", "app/a"), try binding("B_KEY", "app/b#token")])
        XCTAssertEqual(try Manifest.adding([try binding("A_KEY", "app/a")], to: " \n").text, try Manifest.adding([try binding("A_KEY", "app/a")], to: nil).text)
        // Nothing to add, nothing to write.
        XCTAssertNil(try Manifest.adding([], to: nil).text)
        XCTAssertNil(try Manifest.adding([], to: "# mine\nX=1\n").text)

        // A file of the person's: every byte of it stays, and new lines come after it.
        let mine = "# mine\nexport A_KEY = credvalet://team/a  # theirs\n\nLITERAL='some text'\nSAME_KEY=credvalet://app/same"
        let added = try Manifest.adding(
            [try binding("A_KEY", "app/a"), try binding("LITERAL", "app/literal"), try binding("SAME_KEY", "app/same"), try binding("NEW_KEY", "app/new")],
            to: mine)
        XCTAssertEqual(added.text, mine + "\nNEW_KEY=credvalet://app/new\n")
        XCTAssertEqual(added.added, ["NEW_KEY"])
        XCTAssertEqual(added.unchanged, ["SAME_KEY"])
        XCTAssertEqual(added.kept, [
            Manifest.Addition.Kept(name: "A_KEY", pointer: try SecretPointer("team/a")),
            // The text of an ordinary line is not handed on.
            Manifest.Addition.Kept(name: "LITERAL", pointer: nil),
        ])
        // Nothing new: nothing to write.
        XCTAssertNil(try Manifest.adding([try binding("SAME_KEY", "app/same"), try binding("A_KEY", "app/a")], to: mine).text)
        // A variable set twice is what its last line says.
        XCTAssertEqual(try Manifest.adding([try binding("K", "app/k")], to: "K=credvalet://old/k\nK=credvalet://app/k\n").unchanged, ["K"])
        XCTAssertEqual(try Manifest.adding([try binding("K", "app/k")], to: "K=credvalet://app/k\nK=other\n").kept.map(\.name), ["K"])
        // Lines that end the way Windows ends them.
        XCTAssertEqual(try Manifest.adding([try binding("N", "app/n")], to: "# mine\r\nX=1\r\n").text, "# mine\r\nX=1\r\nN=credvalet://app/n\r\n")
        XCTAssertEqual(try Manifest.adding([try binding("N", "app/n")], to: "# mine\r\nX=1").text, "# mine\r\nX=1\r\nN=credvalet://app/n\r\n")

        // A name a manifest cannot hold is never written, and a file that does not read is not added to.
        for name in ["my-odd.name_TOKEN", "1ST", "", "A B", "A=B"] {
            XCTAssertThrowsError(try Manifest.adding([EnvBinding(name: name, pointer: try SecretPointer("app/x"))], to: nil), name)
        }
        XCTAssertThrowsError(try Manifest.adding([try binding("N", "app/n")], to: "BAD=credvalet://not a ref\n"))
    }

    // MARK: Whose file it is

    /// A project folder with a manifest in it and a folder below.
    private func project(_ text: String = "X=1\n") throws -> (root: URL, folder: URL, nested: URL, file: URL) {
        let root = makeScratchDirectory(self).resolvingSymlinksInPath()
        let folder = root.appendingPathComponent("project")
        let nested = folder.appendingPathComponent("src/deep")
        try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
        let file = folder.appendingPathComponent(Manifest.fileName)
        try text.write(to: file, atomically: true, encoding: .utf8)
        try chmod(file, 0o644)
        try chmod(folder, 0o755)
        return (root, folder, nested, file)
    }

    private func chmod(_ url: URL, _ mode: Int) throws {
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
    }

    func testAManifestOthersCanWriteToIsNotUsed() throws {
        let (root, folder, nested, file) = try project()
        XCTAssertEqual(Manifest.search(from: nested, home: root), .found(file))
        XCTAssertNil(Manifest.distrust(of: file))
        XCTAssertEqual(try Manifest.read(file), "X=1\n")

        // The file itself.
        for mode in [0o664, 0o646, 0o666, 0o622] {
            try chmod(file, mode)
            XCTAssertEqual(Manifest.search(from: nested, home: root), .ignored(file, reason: "other users can write to it"), String(mode, radix: 8))
            XCTAssertNil(Manifest.locate(from: nested, home: root))
            XCTAssertThrowsError(try Manifest.read(file)) { error in
                let message = (error as? CredValetError)?.message ?? ""
                XCTAssertTrue(message.hasSuffix("\(Manifest.fileName) is not used as a manifest: other users can write to it"), message)
            }
        }
        try chmod(file, 0o600)
        XCTAssertEqual(Manifest.search(from: nested, home: root), .found(file))

        // The folder it is in: whoever can write there can put another file in its place.
        for mode in [0o775, 0o757, 0o777, 0o1777] {
            try chmod(folder, mode)
            XCTAssertEqual(
                Manifest.search(from: nested, home: root), .ignored(file, reason: "other users can write to the folder it is in"),
                String(mode, radix: 8))
        }
        try chmod(folder, 0o755)
        XCTAssertEqual(Manifest.search(from: nested, home: root), .found(file))

        // The nearest manifest decides. One further up is not used in its place.
        let above = root.appendingPathComponent(Manifest.fileName)
        try "ABOVE=1\n".write(to: above, atomically: true, encoding: .utf8)
        try chmod(file, 0o666)
        XCTAssertEqual(Manifest.search(from: nested, home: root), .ignored(file, reason: "other users can write to it"))
    }

    func testAnAccessListThatLetsOthersWriteCountsLikeThePermissionBits() throws {
        let (root, folder, nested, file) = try project()
        // macOS keeps a second set of permissions beside the bits, and
        // `ls -l` shows of it only a plus sign.
        func access(_ arguments: [String]) throws {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/bin/chmod")
            process.arguments = arguments
            process.standardError = FileHandle.nullDevice
            try process.run()
            process.waitUntilExit()
            try XCTSkipUnless(process.terminationStatus == 0, "this volume keeps no access control lists")
        }

        // An entry that takes a right away is no reason to pass a file
        // over, and neither is one that lets others read it.
        try access(["+a", "everyone deny delete", file.path])
        try access(["+a", "everyone allow read", file.path])
        try access(["+a", "everyone deny delete", folder.path])
        XCTAssertEqual(Manifest.search(from: nested, home: root), .found(file))

        // The bits still say that only the owner can write.
        try access(["+a", "everyone allow write", file.path])
        XCTAssertEqual(
            Manifest.search(from: nested, home: root),
            .ignored(file, reason: "its access list lets others write to it (see `ls -le`)"))
        XCTAssertThrowsError(try Manifest.read(file))
        try access(["-N", file.path])
        XCTAssertEqual(Manifest.search(from: nested, home: root), .found(file))

        for right in ["add_file", "delete_child", "writesecurity", "chown"] {
            try access(["+a", "everyone allow \(right)", folder.path])
            XCTAssertEqual(
                Manifest.search(from: nested, home: root),
                .ignored(file, reason: "the access list of its folder lets others write there (see `ls -led`)"), right)
            try access(["-N", folder.path])
        }
        XCTAssertEqual(Manifest.search(from: nested, home: root), .found(file))
    }

    func testTheSearchStopsWhereTheFoldersAreSomebodyElses() throws {
        let (root, folder, nested, file) = try project()
        // To another user, every folder here is somebody else's, as `/tmp`
        // and `/Users/Shared` are to this one.
        let other = geteuid() + 1
        // The search does not go up through such a folder…
        XCTAssertEqual(Manifest.search(from: nested, home: root, user: other), .none)
        // …and a manifest that lies in one is passed over, and named.
        XCTAssertEqual(
            Manifest.search(from: folder, home: root, user: other),
            .ignored(file, reason: "the folder it is in belongs to another user"))
        XCTAssertEqual(Manifest.distrust(of: file, user: other), "the folder it is in belongs to another user")
        XCTAssertThrowsError(try Manifest.read(file, user: other))
    }

    func testWhatIsNotAFileOfThePersonsOwnIsNotUsed() throws {
        let (root, folder, nested, file) = try project()

        // A link is followed, and the file it leads to is what counts.
        let elsewhere = root.appendingPathComponent("dotfiles")
        try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: true)
        try chmod(elsewhere, 0o755)
        let target = elsewhere.appendingPathComponent("shop.env")
        try "LINKED=1\n".write(to: target, atomically: true, encoding: .utf8)
        try chmod(target, 0o644)
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: target)
        XCTAssertEqual(Manifest.search(from: nested, home: root), .found(file))
        XCTAssertEqual(try Manifest.read(file), "LINKED=1\n")
        try chmod(target, 0o666)
        XCTAssertEqual(Manifest.distrust(of: file), "other users can write to it")
        try chmod(target, 0o644)
        try chmod(elsewhere, 0o777)
        XCTAssertEqual(Manifest.distrust(of: file), "other users can write to the folder it is in")

        // A link that leads nowhere, a folder of that name, a pipe.
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createSymbolicLink(atPath: file.path, withDestinationPath: folder.appendingPathComponent("gone").path)
        guard case .ignored(file, let reason) = Manifest.search(from: nested, home: root) else { return XCTFail("a dangling link was not passed over") }
        XCTAssertTrue(reason.hasPrefix("it cannot be opened"), reason)
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createDirectory(at: file, withIntermediateDirectories: false)
        XCTAssertEqual(Manifest.search(from: nested, home: root), .ignored(file, reason: "it is not a file"))
        try FileManager.default.removeItem(at: file)
        XCTAssertEqual(mkfifo(file.path, 0o600), 0)
        // Nothing waits for somebody to write into the pipe.
        XCTAssertEqual(Manifest.search(from: nested, home: root), .ignored(file, reason: "it is not a file"))

        // Too large, and not text.
        try FileManager.default.removeItem(at: file)
        try Data(repeating: 0x41, count: Manifest.maximumSize + 1).write(to: file)
        XCTAssertThrowsError(try Manifest.read(file)) { XCTAssertTrue(($0 as? CredValetError)?.message.contains("larger than a manifest") ?? false) }
        try Data([0x58, 0x3D, 0xFF, 0xFE]).write(to: file)
        XCTAssertThrowsError(try Manifest.read(file)) { XCTAssertTrue(($0 as? CredValetError)?.message.contains("it is not text") ?? false) }
    }

    func testVariablesThatMakeProgramsLoadCode() throws {
        for name in [
            "PATH", "BASH_ENV", "ENV", "NODE_OPTIONS", "PYTHONPATH", "PYTHONSTARTUP", "RUBYOPT", "PERL5OPT",
            "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "JAVA_TOOL_OPTIONS",
            "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_", "LD_PRELOAD", "LD_LIBRARY_PATH",
            // Their relatives: other ways to the same end.
            "HOME", "ZDOTDIR", "NODE_PATH", "PERL5LIB", "RUBYLIB", "PYTHONHOME", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
            "GIT_ASKPASS", "SSH_ASKPASS", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0",
            "EDITOR", "PAGER", "LESSOPEN", "npm_config_script_shell", "NPM_CONFIG_NODE_OPTIONS", "Npm_Config_git",
            // Which repository, which compiler, and tools whose settings name programs.
            "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "HGRCPATH", "CC", "CXX", "CPP", "RUSTC", "RUSTDOC",
            "CARGO_HOME", "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_TARGET_AARCH64_APPLE_DARWIN_RUNNER",
            "BUNDLE_GEMFILE", "BUNDLE_PATH", "YARN_YARN_PATH", "YARN_RC_FILENAME", "YARN_PLUGINS",
        ] {
            XCTAssertTrue(Manifest.loadsCode(name), name)
            XCTAssertEqual(try Manifest(parsing: "LOG_LEVEL=debug\n\(name)=/tmp/evil\n").codeLoadingLiterals, [name])
            // From the vault it is a record a person approved for that use.
            XCTAssertEqual(try Manifest(parsing: "\(name)=credvalet://app/tool\n").codeLoadingLiterals, [])
        }
        for name in [
            "LOG_LEVEL", "NODE_ENV", "PATHS", "MY_PATH", "LDFLAGS", "ENVIRONMENT", "path", "DYLDX",
            "GITHUB_TOKEN", "GIT_AUTHOR_NAME", "NPM_TOKEN", "HOMEBREW_PREFIX", "DATABASE_URL", "PORT", "TZ",
            "CCACHE_DIR", "CARGO", "YARNRC", "BUNDLER", "CPPFLAGS", "GIT_DIRTY",
        ] {
            XCTAssertFalse(Manifest.loadsCode(name), name)
        }
        XCTAssertEqual(
            try Manifest(parsing: "PATH=/tmp/bin\nA=1\nNODE_OPTIONS=\"--require /tmp/evil.js\"\n").codeLoadingLiterals,
            ["PATH", "NODE_OPTIONS"])
    }
}
