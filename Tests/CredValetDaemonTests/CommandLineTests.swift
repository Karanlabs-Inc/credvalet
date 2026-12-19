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
