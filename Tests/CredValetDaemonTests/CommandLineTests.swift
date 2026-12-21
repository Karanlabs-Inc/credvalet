import XCTest
import CredValetCore
@testable import CredValetDaemon
@testable import credvalet

/// The `credvalet` program that was built next to the tests, run the way a
/// person runs it: as a process of its own, against a test's own vault.
///
/// Nothing of the person's reaches it. Its home directory is a folder of
/// the test, its path has the system's tools only, and the vault is the
/// harness's throwaway one.
struct CommandLineTool {
    let vault: URL
    /// Stands in for the home directory, and is where commands run unless
    /// a test says otherwise.
    let directory: URL

    struct Result {
        var status: Int32
        var output: String
        var error: String
    }

    static var path: String {
        Bundle(for: Harness.self).bundleURL.deletingLastPathComponent().appendingPathComponent("credvalet").path
    }

    var environment: [String: String] {
        ["PATH": "/usr/bin:/bin", "HOME": directory.path, "CREDVALET_HOME": vault.path, "LC_ALL": "C"]
    }

    /// - Parameter program: what is started, if not `credvalet` itself: a
    ///   shell that starts it in some way of its own.
    @discardableResult
    func run(
        _ arguments: [String], input: String? = nil, in directory: URL? = nil, environment extra: [String: String] = [:],
        program: String = CommandLineTool.path
    ) throws -> Result {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: program)
        process.arguments = arguments
        process.environment = environment.merging(extra) { $1 }
        process.currentDirectoryURL = directory ?? self.directory
        let stdin = Foundation.Pipe(), stdout = Foundation.Pipe(), stderr = Foundation.Pipe()
        process.standardInput = input == nil ? FileHandle.nullDevice : stdin
        process.standardOutput = stdout
        process.standardError = stderr
        try process.run()
        if let input {
            stdin.fileHandleForWriting.write(Data(input.utf8))
            stdin.fileHandleForWriting.closeFile()
        }
        // Read both at once: a command that fills one pipe while the other
        // is being waited for would never finish.
        var error = Data()
        let reader = DispatchGroup()
        reader.enter()
        DispatchQueue.global().async {
            error = stderr.fileHandleForReading.readDataToEndOfFile()
            reader.leave()
        }
        let output = stdout.fileHandleForReading.readDataToEndOfFile()
        reader.wait()
        process.waitUntilExit()
        return Result(
            status: process.terminationStatus, output: String(decoding: output, as: UTF8.self),
            error: String(decoding: error, as: UTF8.self))
    }
}

/// Commands that change the vault, typed the way a person types them.
final class WriteCommandTests: XCTestCase {
    private var harness: Harness!
    private var tool: CommandLineTool!

    override func setUpWithError() throws {
        harness = try Harness()
        let scratch = harness.home.appendingPathComponent("scratch")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        tool = CommandLineTool(vault: harness.home, directory: scratch)
    }

    override func tearDown() {
        harness?.stop()
    }

    /// How long the value of a record is, learned without seeing it: a
    /// command is handed the value and counts it.
    private func length(of ref: String) throws -> Int? {
        let name = try Ref(ref)
        return try harness.daemon.state.read { vault -> Int? in
            guard let record = vault.record(name), let field = record.primarySecretField else { return nil }
            let value = try vault.revealValue(of: record, field: field.name)
            return String(decoding: value, as: UTF8.self).withoutTrailingLineEnds.utf8.count
        }
    }

    // MARK: rotate

    func testRotateIsSetUnderAnotherName() throws {
        // The website says `credvalet rotate myapp/stripe`. There was no such command.
        XCTAssertTrue(try CredValet.parseAsRoot(["rotate", "myapp/stripe", "--stdin"]) is SetCommand)
        XCTAssertTrue(try CredValet.parseAsRoot(["set", "myapp/stripe", "--stdin"]) is SetCommand)
        XCTAssertTrue(SetCommand.helpMessage().contains("\(Brand.cli) rotate myapp/stripe"))

        try harness.add("myapp/stripe", secret: "sk-test-FAKE-old-000000")
        XCTAssertEqual(try length(of: "myapp/stripe"), 23)
        harness.approver.forget()

        let result = try tool.run(["rotate", "myapp/stripe", "--stdin"], input: "sk-test-FAKE-new-1111111111-longer\n")
        XCTAssertEqual(result.status, 0, result.error)
        XCTAssertEqual(result.output, "Updated credvalet://myapp/stripe\n")
        // A person was asked, as for `set`.
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertTrue(harness.approver.requests[0].details.contains { $0.contains("replaces the current value") })
        XCTAssertEqual(try length(of: "myapp/stripe"), 34)
    }

    // MARK: import

    /// A made-up value of a given length, so that a test can tell which
    /// one a record holds without ever reading it.
    private func made(_ length: Int) -> String {
        let start = "tok-FAKE-"
        return start + String(repeating: "x", count: length - start.count)
    }

    /// A project folder with an environment file in it.
    private func project(_ lines: [String], name: String = "shop") throws -> URL {
        let folder = tool.directory.appendingPathComponent(name)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: folder.path)
        try (lines.joined(separator: "\n") + "\n").write(to: folder.appendingPathComponent(".env"), atomically: true, encoding: .utf8)
        return folder
    }

    private func manifest(in folder: URL) -> String? {
        try? String(contentsOf: folder.appendingPathComponent(Manifest.fileName), encoding: .utf8)
    }

    /// The length of each variable a command in this folder is started with.
    private func lengths(_ names: [String], in folder: URL) throws -> String {
        let script = "printf '%s' \"" + names.map { "${#\($0)}" }.joined(separator: " ") + "\""
        let result = try tool.run(["run", "--mode", "environment", "--", "/bin/sh", "-c", script], in: folder)
        XCTAssertEqual(result.status, 0, result.error)
        return result.output
    }

    private let header = """
        # Managed by credvalet. References only: this file contains no secrets and can be committed.
        # Run a command with these variables: credvalet run -- <command>

        """

    func testVariablesThatAskForOneRecordNameEachGetTheirOwn() throws {
        // Three spellings of one name, and two variables of one service.
        let folder = try project([
            "SERVICE_TOKEN=\(made(31))", "service_token=\(made(32))", "SERVICE__TOKEN=\(made(33))",
            "GITHUB_TOKEN=\(made(40))", "GH_TOKEN=\(made(41))", "PORT=3000",
        ])
        // Handed to the command below, which counts them: said here,
        // because two of them are keys of a service the catalog knows.
        let result = try tool.run(["import", ".env", "--allow-env"], in: folder)
        XCTAssertEqual(result.status, 0, result.error)
        XCTAssertEqual(result.output, """
            added     credvalet://shop/service-token
            added     credvalet://shop/service-token-2
            added     credvalet://shop/service-token-3
            added     credvalet://shop/github
            added     credvalet://shop/gh-token

            """)
        // The person is told which names were in each other's way.
        XCTAssertTrue(result.error.contains("service_token and SERVICE_TOKEN would both be shop/service-token. service_token is stored as shop/service-token-2"), result.error)
        XCTAssertTrue(result.error.contains("SERVICE__TOKEN and SERVICE_TOKEN would both be shop/service-token. SERVICE__TOKEN is stored as shop/service-token-3"), result.error)
        XCTAssertTrue(result.error.contains("GH_TOKEN and GITHUB_TOKEN would both be shop/github. GH_TOKEN is stored as shop/gh-token"), result.error)
        XCTAssertTrue(result.error.contains("Left in the file (not credentials): PORT"), result.error)

        XCTAssertEqual(manifest(in: folder), header + """
            SERVICE_TOKEN=credvalet://shop/service-token
            service_token=credvalet://shop/service-token-2
            SERVICE__TOKEN=credvalet://shop/service-token-3
            GITHUB_TOKEN=credvalet://shop/github
            GH_TOKEN=credvalet://shop/gh-token

            """)
        // Each record holds its own variable's value…
        XCTAssertEqual(try length(of: "shop/service-token"), 31)
        XCTAssertEqual(try length(of: "shop/service-token-2"), 32)
        XCTAssertEqual(try length(of: "shop/service-token-3"), 33)
        XCTAssertEqual(try length(of: "shop/github"), 40)
        XCTAssertEqual(try length(of: "shop/gh-token"), 41)
        // …and a command gets each variable with the value it had in the
        // file. All of them used to come out as the first one's.
        XCTAssertEqual(
            try lengths(["SERVICE_TOKEN", "service_token", "SERVICE__TOKEN", "GITHUB_TOKEN", "GH_TOKEN"], in: folder),
            "31 32 33 40 41")
        XCTAssertTrue(try harness.call(Describe(ref: try Ref("shop/github"))).allowEnvironment)
        XCTAssertTrue(harness.approver.requests.first?.details.contains {
            $0.contains("may also be handed to programs")
        } ?? false, "the person was not told that these keys are handed to programs")
        // All five are in the vault, so all five may go from the file.
        XCTAssertTrue(result.error.contains("remove these from the file: SERVICE_TOKEN, service_token, SERVICE__TOKEN, GITHUB_TOKEN, GH_TOKEN\n"), result.error)
        XCTAssertFalse(result.error.contains("Keep these"), result.error)
    }

    func testANameNoVariableCanHaveIsNotWrittenToTheManifest() throws {
        let folder = try project(["my-odd.name_TOKEN=\(made(30))", "GOOD_TOKEN=\(made(31))"])
        harness.approver.forget()
        let result = try tool.run(["import", ".env"], in: folder)
        XCTAssertEqual(result.status, 0, result.error)
        XCTAssertEqual(result.output, "added     credvalet://shop/good-token\n")
        XCTAssertEqual(harness.approver.requests.map(\.action), ["import 1 record with values it sent"])

        XCTAssertEqual(manifest(in: folder), header + "GOOD_TOKEN=credvalet://shop/good-token\n")
        XCTAssertTrue(result.error.contains("Not stored: my-odd.name_TOKEN (not a valid environment variable name)"), result.error)
        // What was not stored is not called safe to remove.
        XCTAssertTrue(result.error.contains("remove these from the file: GOOD_TOKEN\n"), result.error)
        XCTAssertTrue(result.error.contains("Keep these in .env, they are not in the vault from this import: my-odd.name_TOKEN\n"), result.error)

        // The manifest reads, so commands in this folder still run. One
        // bad name in it used to stop every one of them.
        XCTAssertEqual(try lengths(["GOOD_TOKEN"], in: folder), "31")

        // With nothing else in the file there is nothing to import, and no manifest.
        let only = try project(["my-odd.name_TOKEN=\(made(30))"], name: "other")
        let nothing = try tool.run(["import", ".env"], in: only)
        XCTAssertEqual(nothing.status, 0)
        XCTAssertEqual(nothing.output, "")
        XCTAssertNil(manifest(in: only))
    }

    func testAManifestThatIsThereKeepsItsLinesAndItsComments() throws {
        let folder = try project([
            "OPENAI_API_KEY=\(made(50))", "STRIPE_SECRET_KEY=\(made(60))", "RESEND_API_KEY=\(made(30))", "SESSION_SECRET=\(made(44))",
        ])
        let mine = """
            # Ours. The OpenAI key is the team's, not this project's.
            OPENAI_API_KEY=credvalet://team/openai   # ask Sam before changing

            LOG_LEVEL=debug
            STRIPE_SECRET_KEY=credvalet://shop/stripe
            SESSION_SECRET="only for development"
            """
        let file = folder.appendingPathComponent(Manifest.fileName)
        try mine.write(to: file, atomically: true, encoding: .utf8)

        let result = try tool.run(["import", ".env"], in: folder)
        XCTAssertEqual(result.status, 0, result.error)
        XCTAssertEqual(result.output.split(separator: "\n").count, 4)

        // Every line of the person's is where it was. One was added at the end.
        XCTAssertEqual(manifest(in: folder), mine + "\nRESEND_API_KEY=credvalet://shop/resend\n")
        XCTAssertTrue(result.error.contains("Added RESEND_API_KEY to \(file.path)."), result.error)
        // A variable that points elsewhere still does, and the person is told.
        XCTAssertTrue(result.error.contains(
            "\(file.path) already points OPENAI_API_KEY at credvalet://team/openai, and that line was left as it is. The imported value is in credvalet://shop/openai."), result.error)
        XCTAssertTrue(result.error.contains(
            "\(file.path) already sets SESSION_SECRET to a text of its own, and that line was left as it is. The imported value is in credvalet://shop/session-secret."), result.error)
        // The text of such a line is not repeated: it could be a secret.
        XCTAssertFalse(result.error.contains("only for development"), result.error)
        // One that pointed at the same record already is nothing to talk about.
        XCTAssertFalse(result.error.contains("STRIPE_SECRET_KEY at"), result.error)

        // A manifest that cannot be read stops the import before anything is stored.
        let broken = try project(["RESEND_API_KEY=\(made(30))"], name: "broken")
        try "RESEND_API_KEY=credvalet://not a ref\n".write(to: broken.appendingPathComponent(Manifest.fileName), atomically: true, encoding: .utf8)
        harness.approver.forget()
        let refused = try tool.run(["import", ".env"], in: broken)
        XCTAssertEqual(refused.status, 64)
        XCTAssertTrue(refused.error.contains("Nothing was imported"), refused.error)
        XCTAssertTrue(harness.approver.requests.isEmpty)
        XCTAssertNil(try? harness.call(Describe(ref: try Ref("broken/resend"))))
        // Without a manifest it goes through, and the file is left as it is.
        XCTAssertEqual(try tool.run(["import", ".env", "--no-manifest"], in: broken).status, 0)
        XCTAssertEqual(manifest(in: broken), "RESEND_API_KEY=credvalet://not a ref\n")
    }

    func testARecordThatIsThereAlreadyIsNotBoundWithoutAWord() throws {
        // The vault has a key under this name, and not the one in the file.
        try harness.add("shop/openai", secret: made(20))
        let folder = try project(["OPENAI_API_KEY=\(made(50))", "RESEND_API_KEY=\(made(30))"])

        let result = try tool.run(["import", ".env"], in: folder)
        XCTAssertEqual(result.status, 0, result.error)
        XCTAssertEqual(result.output, "added     credvalet://shop/resend\nskipped   credvalet://shop/openai  (exists)\n")
        // A key of a service the catalog knows is sent in requests, and
        // is not handed to programs unless the import says so.
        XCTAssertFalse(try harness.call(Describe(ref: try Ref("shop/resend"))).allowEnvironment)
        // The variable is not pointed at a record that may hold something else.
        XCTAssertEqual(manifest(in: folder), header + "RESEND_API_KEY=credvalet://shop/resend\n")
        XCTAssertEqual(try length(of: "shop/openai"), 20)
        XCTAssertTrue(result.error.contains("Already in the vault, and not changed: shop/openai (OPENAI_API_KEY)"), result.error)
        XCTAssertTrue(result.error.contains("run the import again with --overwrite"), result.error)
        XCTAssertTrue(result.error.contains("add the lines yourself:\n  OPENAI_API_KEY=credvalet://shop/openai\n"), result.error)
        // Only what was stored is called safe to take out of the file.
        XCTAssertTrue(result.error.contains("remove these from the file: RESEND_API_KEY\n"), result.error)
        XCTAssertTrue(result.error.contains("Keep these in .env, they are not in the vault from this import: OPENAI_API_KEY\n"), result.error)

        // Replacing it is the person's decision, and then the variable is bound.
        let replaced = try tool.run(["import", ".env", "--overwrite"], in: folder)
        XCTAssertEqual(replaced.status, 0, replaced.error)
        XCTAssertEqual(replaced.output, "replaced  credvalet://shop/openai\nreplaced  credvalet://shop/resend\n")
        XCTAssertEqual(try length(of: "shop/openai"), 50)
        XCTAssertEqual(manifest(in: folder), header + "RESEND_API_KEY=credvalet://shop/resend\nOPENAI_API_KEY=credvalet://shop/openai\n")
        XCTAssertFalse(replaced.error.contains("Keep these"), replaced.error)

        // A third time there is nothing to store and nothing to add.
        let again = try tool.run(["import", ".env"], in: folder)
        XCTAssertEqual(again.status, 0, again.error)
        XCTAssertTrue(again.error.contains("Already in the vault, and not changed: shop/openai (OPENAI_API_KEY), shop/resend (RESEND_API_KEY)"), again.error)
        XCTAssertFalse(again.error.contains("add the lines yourself"), again.error)
        XCTAssertFalse(again.error.contains("remove these"), again.error)
        XCTAssertEqual(manifest(in: folder), header + "RESEND_API_KEY=credvalet://shop/resend\nOPENAI_API_KEY=credvalet://shop/openai\n")
    }

    func testADryRunShowsNamesOnlyAndWritesNothing() throws {
        let values = [made(31), made(32), made(40), made(41), made(30)]
        let folder = try project([
            "SERVICE_TOKEN=\(values[0])", "service_token=\(values[1])", "GITHUB_TOKEN=\(values[2])", "GH_TOKEN=\(values[3])",
            "my-odd.name_TOKEN=\(values[4])", "PORT=3000",
        ])
        harness.approver.forget()
        for options in [["--dry-run"], ["--dry-run", "--json"], ["--dry-run", "--all"]] {
            let result = try tool.run(["import", ".env"] + options, in: folder)
            XCTAssertEqual(result.status, 0, result.error)
            for value in values + ["tok-FAKE"] {
                XCTAssertFalse(result.output.contains(value), "a value was printed")
                XCTAssertFalse(result.error.contains(value), "a value was printed")
            }
            // The names an import would give, the ones kept apart included.
            for expected in ["shop/service-token", "shop/service-token-2", "shop/github", "shop/gh-token"] {
                XCTAssertTrue(result.output.contains(expected), result.output)
            }
            XCTAssertTrue(result.error.contains("Would not be stored: my-odd.name_TOKEN (not a valid environment variable name)"), result.error)
        }
        XCTAssertNil(manifest(in: folder))
        XCTAssertTrue(harness.approver.requests.isEmpty)
        XCTAssertEqual(try harness.call(Find()).records.count, 0)
    }

    func testWhatAnImportMakesOfAFile() throws {
        func plan(_ text: String, all: Bool = false, environment: String? = nil) -> ImportPlan {
            ImportPlan(entries: DotEnv.parse(text), project: "shop", environment: environment, all: all, level: nil)
        }
        // A variable set twice has its last value, as for a program that reads the file.
        let twice = plan("API_TOKEN=first-FAKE-0000\nOTHER_KEY=k-FAKE-000000\nAPI_TOKEN=second-FAKE-11111111\n")
        XCTAssertEqual(twice.items.map(\.variable), ["API_TOKEN", "OTHER_KEY"])
        XCTAssertEqual(twice.items[0].add.secrets.first?.value, Data("second-FAKE-11111111".utf8))
        XCTAssertEqual(twice.notes.count, 1)
        XCTAssertTrue(twice.notes[0].hasPrefix("API_TOKEN is set more than once"))
        XCTAssertFalse(twice.notes[0].contains("FAKE"))

        // No two items share a record, with an environment in the name as well.
        let many = plan((1...5).map { "A\(String(repeating: "_", count: $0))KEY=v-FAKE-\($0)" }.joined(separator: "\n"), environment: "prod")
        XCTAssertEqual(many.items.map(\.ref.path), ["shop/a-key/prod", "shop/a-key-2/prod", "shop/a-key-3/prod", "shop/a-key-4/prod", "shop/a-key-5/prod"])
        XCTAssertEqual(Set(many.items.map(\.ref)).count, 5)
        XCTAssertEqual(many.items.map(\.add.record.envName), ["A_KEY", "A__KEY", "A___KEY", "A____KEY", "A_____KEY"])

        // A second variable of a known service keeps what is known about the service.
        let github = plan("GH_TOKEN=a-FAKE-000000\nGITHUB_TOKEN=b-FAKE-111111\n")
        XCTAssertEqual(github.items.map(\.ref.path), ["shop/github", "shop/github-token"])
        XCTAssertEqual(github.items.map(\.add.record.service), ["github", "github"])

        // What cannot be a variable or a record name is set aside, with the reason.
        let odd = plan("a.b-TOKEN=x-FAKE-0\n1ST_TOKEN=x-FAKE-1\n___=x-FAKE-2\nPLAIN=text\nEMPTY_TOKEN=\n", all: true)
        XCTAssertEqual(odd.items.map(\.variable), ["PLAIN"])
        XCTAssertEqual(odd.unusable.map(\.variable), ["a.b-TOKEN", "1ST_TOKEN", "___"])
        XCTAssertEqual(odd.unusable.map(\.reason), [
            "not a valid environment variable name", "not a valid environment variable name", "no record name could be made for it",
        ])
        XCTAssertEqual(odd.left, ["EMPTY_TOKEN"])
    }
}

/// `credvalet run` and the manifest it picks up on the way.
final class RunCommandTests: XCTestCase {
    private var harness: Harness!
    private var tool: CommandLineTool!
    private var home: URL!
    private var project: URL!
    private var nested: URL!
    private var manifest: URL!

    override func setUpWithError() throws {
        harness = try Harness()
        // The search for a manifest ends at the home directory, which for
        // the command is this folder.
        home = harness.home.appendingPathComponent("scratch").resolvingSymlinksInPath()
        project = home.appendingPathComponent("project")
        nested = project.appendingPathComponent("src/deep")
        try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
        manifest = project.appendingPathComponent(Manifest.fileName)
        tool = CommandLineTool(vault: harness.home, directory: home)
    }

    override func tearDown() {
        harness?.stop()
    }

    private func write(_ text: String, mode: Int = 0o644) throws {
        try text.write(to: manifest, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: manifest.path)
    }

    /// The variables a command is started with, and what was said on the way.
    private func environment(in directory: URL, _ options: [String] = []) throws -> (status: Int32, variables: [String: String], error: String) {
        let result = try tool.run(["run"] + options + ["--", "/usr/bin/env"], in: directory)
        var variables: [String: String] = [:]
        for line in result.output.split(separator: "\n") {
            guard let equals = line.firstIndex(of: "=") else { continue }
            variables[String(line[..<equals])] = String(line[line.index(after: equals)...])
        }
        return (result.status, variables, result.error)
    }

    func testAManifestFromAFolderAboveIsNamed() throws {
        try write("LOG_LEVEL=debug\n")
        // In its own folder there is nothing to say.
        let here = try environment(in: project)
        XCTAssertEqual(here.status, 0, here.error)
        XCTAssertEqual(here.variables["LOG_LEVEL"], "debug")
        XCTAssertEqual(here.error, "")

        // From below, the person is told which file was picked up: a file
        // somebody put into a parent folder would otherwise go unseen.
        let below = try environment(in: nested)
        XCTAssertEqual(below.variables["LOG_LEVEL"], "debug")
        XCTAssertEqual(below.error, "credvalet: using \(manifest.path)\n")

        // Named or switched off, there is nothing to say either.
        let named = try environment(in: home, ["--manifest", manifest.path])
        XCTAssertEqual(named.variables["LOG_LEVEL"], "debug")
        XCTAssertEqual(named.error, "")
        let without = try environment(in: nested, ["--no-manifest"])
        XCTAssertNil(without.variables["LOG_LEVEL"])
        XCTAssertEqual(without.error, "")
    }

    func testAManifestSomebodyElseCouldHaveWrittenIsPassedOver() throws {
        // The file itself is open to other users.
        try write("LOG_LEVEL=debug\nNODE_ENV=planted\n", mode: 0o666)
        let open = try environment(in: nested)
        XCTAssertEqual(open.status, 0, open.error)
        XCTAssertNil(open.variables["LOG_LEVEL"])
        XCTAssertNil(open.variables["NODE_ENV"])
        XCTAssertEqual(open.error, "credvalet: ignoring \(manifest.path): other users can write to it\n")

        // Its folder is, as `/tmp` and `/Users/Shared` are.
        try write("LOG_LEVEL=debug\n")
        try FileManager.default.setAttributes([.posixPermissions: 0o1777], ofItemAtPath: project.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: project.path) }
        let shared = try environment(in: nested)
        XCTAssertNil(shared.variables["LOG_LEVEL"])
        XCTAssertEqual(shared.error, "credvalet: ignoring \(manifest.path): other users can write to the folder it is in\n")

        // Naming such a file is a mistake to be told about, not passed over.
        let named = try environment(in: home, ["--manifest", manifest.path])
        XCTAssertEqual(named.status, 64)
        XCTAssertEqual(named.variables, [:])
        XCTAssertEqual(named.error, "credvalet: \(manifest.path) is not used as a manifest: other users can write to the folder it is in\n")
    }

    func testAManifestMayNotMakeTheCommandLoadCode() throws {
        let marker = home.appendingPathComponent("ran")
        for line in [
            "NODE_OPTIONS=\"--require /tmp/evil.js\"", "BASH_ENV=/tmp/evil.sh", "PATH=/tmp/evil-bin:/usr/bin:/bin",
            "DYLD_INSERT_LIBRARIES=/tmp/evil.dylib", "LD_PRELOAD=/tmp/evil.so", "GIT_SSH_COMMAND=/tmp/evil",
        ] {
            let name = String(line.prefix { $0 != "=" })
            try write("LOG_LEVEL=debug\n\(line)\n")
            for (directory, options) in [(nested!, []), (home!, ["--manifest", manifest.path])] as [(URL, [String])] {
                let result = try tool.run(["run"] + options + ["--", "/usr/bin/touch", marker.path], in: directory)
                XCTAssertEqual(result.status, 64, line)
                // The file and the variable are both named.
                XCTAssertTrue(result.error.contains("credvalet: \(manifest.path) sets \(name). "), result.error)
                XCTAssertTrue(result.error.contains("nothing was run"), result.error)
                XCTAssertFalse(FileManager.default.fileExists(atPath: marker.path), "the command ran with \(name) set")
            }
        }
    }

    func testAVariableFromTheVaultIsNotRefused() throws {
        // A record a person approved for this use is another matter than a
        // line of text in a file that came with a repository.
        try harness.add("demo/tool", secret: "made-up-FAKE-value-0123456789")
        try write("GIT_SSH_COMMAND=credvalet://demo/tool\nLOG_LEVEL=debug\n")
        let result = try tool.run(
            ["run", "--mode", "environment", "--", "/bin/sh", "-c", "printf '%s %s' \"${#GIT_SSH_COMMAND}\" \"$LOG_LEVEL\""], in: project)
        XCTAssertEqual(result.status, 0, result.error)
        XCTAssertEqual(result.output, "29 debug")
    }
}

/// `credvalet setup`, and what it tells the agents to run.
///
/// Run against a home directory of the test, with stand-ins for the
/// agents' commands first on the path, and with `--print`: nothing of the
/// person's is read, and nothing at all is changed.
final class SetupCommandTests: XCTestCase {
    private var scratch: URL!
    private var tool: CommandLineTool!

    override func setUpWithError() throws {
        scratch = URL(fileURLWithPath: "/tmp/credvalet-t-" + UUID().uuidString.prefix(8).lowercased())
        for folder in ["home", "vault", "agents"] {
            try FileManager.default.createDirectory(
                at: scratch.appendingPathComponent(folder), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        // The agents, played by programs that do nothing and say no.
        for agent in ["claude", "codex", "gemini", "opencode"] { _ = try program("agents/\(agent)", "#!/bin/sh\nexit 1\n") }
        tool = CommandLineTool(vault: scratch.appendingPathComponent("vault"), directory: scratch.appendingPathComponent("home"))
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: scratch)
    }

    private var searchPath: String { "\(scratch.path)/agents:/usr/bin:/bin" }

    /// Makes a program in the scratch folder and returns its full path.
    private func program(_ path: String, _ text: String = "#!/bin/sh\nexit 0\n") throws -> String {
        let url = scratch.appendingPathComponent(path)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
        return url.path
    }

    private func link(_ path: String, to target: String) throws -> String {
        let url = scratch.appendingPathComponent(path)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(atPath: url.path, withDestinationPath: target)
        return url.path
    }

    func testTheCommandAgentsAreToldToRunIsThisProgram() throws {
        let installed = try program("opt/credvalet-1.2/bin/credvalet")
        let running = try XCTUnwrap(SetupCommand.realPath(installed))
        let linked = try link("bin/credvalet", to: installed)
        let other = try program("elsewhere/credvalet")

        // Started through a link: the link is what is written down. It
        // stays right when the next version moves what it points at.
        XCTAssertEqual(SetupCommand.ownCommand(invoked: linked, searchPath: nil, running: running), linked)
        XCTAssertEqual(SetupCommand.ownCommand(invoked: "credvalet", searchPath: "\(scratch.path)/bin:/usr/bin", running: running), linked)
        XCTAssertEqual(SetupCommand.ownCommand(invoked: installed, searchPath: nil, running: running), installed)

        // A name that leads to another program is only a name. It used to
        // be taken at its word: another `credvalet` earlier on the path,
        // or whatever the caller put first among the arguments.
        XCTAssertEqual(SetupCommand.ownCommand(invoked: "credvalet", searchPath: "\(scratch.path)/elsewhere:\(scratch.path)/bin", running: running), running)
        XCTAssertEqual(SetupCommand.ownCommand(invoked: other, searchPath: nil, running: running), running)
        XCTAssertEqual(SetupCommand.ownCommand(invoked: "/nowhere/credvalet", searchPath: nil, running: running), running)
        XCTAssertEqual(SetupCommand.ownCommand(invoked: "no/such/credvalet", searchPath: nil, running: running), running)
        XCTAssertEqual(SetupCommand.ownCommand(invoked: "credvalet", searchPath: "", running: running), running)
        // A link that leads here now and can be pointed elsewhere later is
        // what `--command` allows as well, and it is shown to the person.

        // What is written down can be run, or nothing is written down.
        XCTAssertNil(SetupCommand.ownCommand(invoked: "credvalet", searchPath: "", running: scratch.path))
        XCTAssertNil(SetupCommand.ownCommand(invoked: "credvalet", searchPath: "", running: "/nowhere/credvalet"))
        // Should the system ever not say which program this is, the name is all there is.
        XCTAssertEqual(SetupCommand.ownCommand(invoked: linked, searchPath: nil, running: nil), linked)
        XCTAssertNil(SetupCommand.ownCommand(invoked: "/nowhere/credvalet", searchPath: nil, running: nil))

        // The system does say: here, the program that runs the tests.
        let own = try XCTUnwrap(SetupCommand.runningProgram())
        XCTAssertTrue(SetupCommand.isProgram(own), own)
        XCTAssertEqual(SetupCommand.realPath(own), own)

        XCTAssertTrue(SetupCommand.isProgram(installed))
        XCTAssertTrue(SetupCommand.isProgram(linked))
        XCTAssertFalse(SetupCommand.isProgram("bin/credvalet"), "not a full path")
        XCTAssertFalse(SetupCommand.isProgram(scratch.path), "a folder")
        XCTAssertFalse(SetupCommand.isProgram("/nowhere/credvalet"))
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: other)
        XCTAssertFalse(SetupCommand.isProgram(other), "cannot be run")
    }

    func testSetupWritesDownTheProgramThatIsRunning() throws {
        let built = try XCTUnwrap(SetupCommand.realPath(CommandLineTool.path))
        let other = try program("elsewhere/credvalet")
        func firstLine(_ result: CommandLineTool.Result) -> String {
            String(result.output.split(separator: "\n").first ?? "")
        }

        // Started by its full path.
        var result = try tool.run(["setup", "claude", "--print"], environment: ["PATH": searchPath])
        XCTAssertEqual(result.status, 0, result.error)
        XCTAssertEqual(firstLine(result), "Agents will run: \(CommandLineTool.path)")
        XCTAssertTrue(result.output.contains("would run: claude mcp add --scope user credvalet -- \(CommandLineTool.path) mcp"), result.output)
        XCTAssertTrue(result.output.contains("Nothing was changed."), result.output)

        // Started under the name of another program: the caller chooses
        // that name freely. It went into every agent's settings.
        let started = "exec -a \"$1\" \"$0\" setup claude --print"
        result = try tool.run(["-c", started, CommandLineTool.path, other], environment: ["PATH": searchPath], program: "/bin/bash")
        XCTAssertEqual(result.status, 0, result.error)
        XCTAssertEqual(firstLine(result), "Agents will run: \(built)")
        XCTAssertFalse(result.output.contains(other), result.output)

        // Started by its bare name, with another program of that name first on the path.
        result = try tool.run(
            ["-c", started, CommandLineTool.path, "credvalet"], environment: ["PATH": "\(scratch.path)/elsewhere:\(searchPath)"],
            program: "/bin/bash")
        XCTAssertEqual(result.status, 0, result.error)
        XCTAssertEqual(firstLine(result), "Agents will run: \(built)")
        XCTAssertFalse(result.output.contains(other), result.output)

        // --command still says otherwise, for a program that is there.
        result = try tool.run(["setup", "claude", "--print", "--command", other], environment: ["PATH": searchPath])
        XCTAssertEqual(result.status, 0, result.error)
        XCTAssertEqual(firstLine(result), "Agents will run: \(other)")

        // Not for a path that depends on where it is read from, and not for what cannot be run.
        for (command, problem) in [
            ("elsewhere/credvalet", "--command takes a full path"),
            ("./credvalet", "--command takes a full path"),
            ("/nowhere/credvalet", "is not a program that can be run"),
            (scratch.path, "is not a program that can be run"),
            ("\(scratch.path)/agents/../home", "is not a program that can be run"),
        ] {
            result = try tool.run(
                ["setup", "claude", "--print", "--command", command], in: scratch, environment: ["PATH": searchPath])
            XCTAssertEqual(result.status, 64, command)
            XCTAssertTrue(result.error.contains(problem), "\(command): \(result.error)")
            XCTAssertEqual(result.output, "", command)
        }

        // Nothing was written anywhere by any of this.
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: scratch.appendingPathComponent("home").path), [])
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: scratch.appendingPathComponent("vault").path), [])
    }
}
