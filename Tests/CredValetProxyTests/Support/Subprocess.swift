import Foundation
import XCTest

/// Output of a finished subprocess.
struct ProcessResult {
    let exitCode: Int32
    let output: Data
    let errors: String
    /// How long the program ran, in seconds.
    let duration: TimeInterval

    var text: String { String(decoding: self.output, as: UTF8.self) }
}

enum Subprocess {
    /// Runs a program to completion with a clean environment, so that no
    /// proxy variable or configuration file of the developer leaks into a
    /// test. Output goes through files: a pipe would fill up on a large
    /// download. A program that outlives `timeout` is killed.
    static func run(
        _ executable: String,
        _ arguments: [String],
        input: Data? = nil,
        timeout: TimeInterval = 60
    ) throws -> ProcessResult {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("credvalet-proxy-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let outputURL = directory.appendingPathComponent("stdout")
        let errorURL = directory.appendingPathComponent("stderr")
        let inputURL = directory.appendingPathComponent("stdin")
        FileManager.default.createFile(atPath: outputURL.path, contents: nil)
        FileManager.default.createFile(atPath: errorURL.path, contents: nil)
        try (input ?? Data()).write(to: inputURL)

        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.environment = ["PATH": "/usr/bin:/bin", "HOME": directory.path, "LC_ALL": "C"]
        process.currentDirectoryURL = directory
        process.standardInput = try FileHandle(forReadingFrom: inputURL)
        process.standardOutput = try FileHandle(forWritingTo: outputURL)
        process.standardError = try FileHandle(forWritingTo: errorURL)

        let finished = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in finished.signal() }
        let started = Date()
        try process.run()
        if finished.wait(timeout: .now() + timeout) == .timedOut {
            kill(process.processIdentifier, SIGKILL)
            finished.wait()
            XCTFail("\(executable) did not finish within \(timeout) seconds")
        }

        return ProcessResult(
            exitCode: process.terminationStatus,
            output: try Data(contentsOf: outputURL),
            errors: String(decoding: try Data(contentsOf: errorURL), as: UTF8.self),
            duration: Date().timeIntervalSince(started)
        )
    }

    /// Options every curl transfer of the tests runs with.
    static let curlDefaults = ["--silent", "--show-error", "--max-time", "30"]

    /// Runs `/usr/bin/curl` without reading a `.curlrc`.
    static func curl(_ arguments: [String], input: Data? = nil, timeout: TimeInterval = 60) throws -> ProcessResult {
        try self.run("/usr/bin/curl", ["-q"] + self.curlDefaults + arguments, input: input, timeout: timeout)
    }

    /// Runs `/usr/bin/openssl`, an implementation independent of the one
    /// that produced the certificates under test.
    static func openssl(_ arguments: [String], input: Data? = nil, timeout: TimeInterval = 60) throws -> ProcessResult {
        try self.run("/usr/bin/openssl", arguments, input: input, timeout: timeout)
    }
}

/// A directory for the files of one test, removed afterwards.
final class Scratch {
    let url: URL

    init() throws {
        self.url = FileManager.default.temporaryDirectory
            .appendingPathComponent("credvalet-proxy-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: self.url, withIntermediateDirectories: true)
    }

    func write(_ name: String, _ contents: Data) throws -> String {
        let file = self.url.appendingPathComponent(name)
        try contents.write(to: file)
        return file.path
    }

    func write(_ name: String, _ contents: String) throws -> String {
        try self.write(name, Data(contents.utf8))
    }

    func path(_ name: String) -> String {
        self.url.appendingPathComponent(name).path
    }

    deinit {
        try? FileManager.default.removeItem(at: self.url)
    }
}
