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

    @discardableResult
    func run(
        _ arguments: [String], input: String? = nil, in directory: URL? = nil, environment extra: [String: String] = [:]
    ) throws -> Result {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: Self.path)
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
        let result = try harness.run(
            ["/bin/sh", "-c", "printf %s \"$VALUE\" | /usr/bin/wc -c"], bindings: ["VALUE": ref], mode: .environment)
        return Int(result.output.trimmingCharacters(in: .whitespacesAndNewlines))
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
