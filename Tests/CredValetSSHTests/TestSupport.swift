import Foundation
import XCTest

// MARK: - Files

/// A private directory with a short name directly under `/tmp`.
///
/// Short because the path of a Unix socket has to fit in about 100 bytes,
/// which the usual temporary directory of macOS already uses up.
final class TemporaryDirectory {
    let path: String

    init() throws {
        var template = Array("/tmp/kssh.XXXXXX".utf8CString)
        guard mkdtemp(&template) != nil else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        path = String(cString: template)
    }

    func file(_ name: String) -> String {
        path + "/" + name
    }

    /// Writes a file only its owner can read, as OpenSSH demands of
    /// private keys.
    func write(_ contents: Data, to name: String) throws -> String {
        let path = file(name)
        guard
            FileManager.default.createFile(
                atPath: path, contents: contents, attributes: [.posixPermissions: 0o600])
        else {
            throw CocoaError(.fileWriteUnknown)
        }
        return path
    }

    func remove() {
        try? FileManager.default.removeItem(atPath: path)
    }
}

// MARK: - OpenSSH tools

/// Runs the OpenSSH programs that ship with macOS, as an independent check
/// of what this module reads and writes.
enum SSHTools {
    static let keygen = "/usr/bin/ssh-keygen"
    static let add = "/usr/bin/ssh-add"

    struct Output {
        let status: Int32
        let standardOutput: String
        let standardError: String
        let processIdentifier: pid_t

        var succeeded: Bool { status == 0 }
    }

    struct TimedOut: Error, CustomStringConvertible {
        let description: String
    }

    /// Skips the calling test when the tools are not installed.
    static func require() throws {
        for tool in [keygen, add] {
            try XCTSkipUnless(
                FileManager.default.isExecutableFile(atPath: tool), "\(tool) is not installed")
        }
    }

    /// Runs a tool and waits for it.
    ///
    /// The child gets an environment made here and nothing from the
    /// developer's: no `SSH_AUTH_SOCK` unless `agentSocket` is given, a
    /// home directory inside `directory`, and an askpass program that
    /// always fails, so that nothing can ever stop to ask a question.
    @discardableResult
    static func run(
        _ tool: String, _ arguments: [String], in directory: TemporaryDirectory,
        agentSocket: String? = nil, inputFile: String? = nil, timeout: TimeInterval = 120
    ) throws -> Output {
        var environment = [
            "PATH": "/usr/bin:/bin",
            "HOME": directory.path,
            "LC_ALL": "C",
            "SSH_ASKPASS": "/usr/bin/false",
            "SSH_ASKPASS_REQUIRE": "force",
        ]
        if let agentSocket {
            environment["SSH_AUTH_SOCK"] = agentSocket
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        process.environment = environment
        process.currentDirectoryURL = URL(fileURLWithPath: directory.path)
        let standardOutput = Pipe()
        let standardError = Pipe()
        process.standardOutput = standardOutput
        process.standardError = standardError
        if let inputFile {
            process.standardInput = try FileHandle(forReadingFrom: URL(fileURLWithPath: inputFile))
        } else {
            process.standardInput = FileHandle.nullDevice
        }
        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        try process.run()

        // Read both pipes while the tool runs, so that it can never block
        // on a full pipe.
        let collected = Collected()
        let readers = DispatchGroup()
        DispatchQueue.global().async(group: readers) {
            collected.set(output: standardOutput.fileHandleForReading.readDataToEndOfFile())
        }
        DispatchQueue.global().async(group: readers) {
            collected.set(error: standardError.fileHandleForReading.readDataToEndOfFile())
        }

        if exited.wait(timeout: .now() + timeout) == .timedOut {
            kill(process.processIdentifier, SIGKILL)
            exited.wait()
            readers.wait()
            throw TimedOut(description: "\(tool) \(arguments.joined(separator: " ")) did not finish")
        }
        readers.wait()
        let (output, error) = collected.take()
        return Output(
            status: process.terminationStatus,
            standardOutput: String(decoding: output, as: UTF8.self),
            standardError: String(decoding: error, as: UTF8.self),
            processIdentifier: process.processIdentifier)
    }

    private final class Collected: @unchecked Sendable {
        private let lock = NSLock()
        private var output = Data()
        private var error = Data()

        func set(output data: Data) { lock.withLock { output = data } }
        func set(error data: Data) { lock.withLock { error = data } }
        func take() -> (Data, Data) { lock.withLock { (output, error) } }
    }
}

// MARK: - Small helpers

/// Number of file descriptors this process has open.
func openFileDescriptorCount() -> Int {
    // The table can be as large as the limit allows, which may be huge.
    // Descriptors are handed out lowest first, so the start of it is enough.
    (0..<min(getdtablesize(), 65_536)).reduce(0) { $0 + (fcntl($1, F_GETFD) != -1 ? 1 : 0) }
}

extension XCTestCase {
    /// Polls `condition` until it holds or `timeout` passes.
    func waitUntil(
        timeout: TimeInterval = 20, _ description: String, file: StaticString = #filePath,
        line: UInt = #line, _ condition: () -> Bool
    ) {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() {
                return
            }
            usleep(5_000)
        }
        XCTFail("timed out waiting until \(description)", file: file, line: line)
    }
}
