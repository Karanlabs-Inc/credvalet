import Foundation
import XCTest
import CredValetCore
@testable import CredValetUpdate

/// A folder for one test, removed after it.
final class TestFolder {
    let url: URL

    init() throws {
        url = FileManager.default.temporaryDirectory
            .appendingPathComponent("credvalet-update-tests-\(UUID().uuidString.prefix(8).lowercased())")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    }

    func remove() {
        try? FileManager.default.removeItem(at: url)
    }

    func folder(_ name: String) throws -> URL {
        let folder = url.appendingPathComponent(name)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }
}

/// GitHub, made up: it sends on to an address a test chooses, or cannot
/// be reached. No test asks the network anything.
struct MadeUpGitHub: ReleaseTransport {
    var leadsTo: URL?
    let asked = Counter()

    func destination(of url: URL) async throws -> URL {
        asked.add()
        guard let leadsTo else { throw CredValetError.unavailable("github.com could not be reached") }
        return leadsTo
    }

    func download(_ url: URL, to file: URL, limit: Int64, progress: (@Sendable (Double) -> Void)?) async throws {
        XCTAssertTrue(url.isFileURL, "a test downloads from a folder")
        try await NetworkTransport().download(url, to: file, limit: limit, progress: progress)
    }
}

final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    func add() {
        lock.withLock { count += 1 }
    }

    var value: Int { lock.withLock { count } }
}

extension SignatureCheck {
    /// Takes whatever it is shown. For the steps around the signature:
    /// what is built here is signed for this Mac only.
    static let anything = SignatureCheck(verify: { _ in }, isHardened: { _ in true })
}

/// The files of a release, made from the `credvalet` that was built next
/// to these tests: what `scripts/release.sh` leaves in `dist/`, with
/// programs that are signed for this Mac only.
enum MadeUpRelease {
    /// The command line tool the tests were built with. It says the
    /// version of `Brand`.
    static var tool: URL {
        Bundle(for: TestFolder.self).bundleURL.deletingLastPathComponent().appendingPathComponent(Brand.cli)
    }

    @discardableResult
    static func shell(_ arguments: [String], in folder: URL? = nil) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: arguments[0])
        process.arguments = Array(arguments.dropFirst())
        process.currentDirectoryURL = folder
        var environment = ProcessInfo.processInfo.environment
        environment["COPYFILE_DISABLE"] = "1"
        process.environment = environment
        let pipe = Pipe()
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let said = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw CredValetError.failed("\(arguments.joined(separator: " ")): \(said)")
        }
        return said
    }

    /// An app bundle with the tool as its program and inside it.
    static func app(in folder: URL, identifier: String = Brand.bundleIdentifier, marker: String? = nil) throws -> URL {
        let app = folder.appendingPathComponent("\(Brand.displayName).app")
        for part in ["Contents/MacOS", "Contents/Helpers", "Contents/Resources"] {
            try FileManager.default.createDirectory(at: app.appendingPathComponent(part), withIntermediateDirectories: true)
        }
        try FileManager.default.copyItem(at: tool, to: app.appendingPathComponent("Contents/MacOS/\(Brand.displayName)"))
        try FileManager.default.copyItem(at: tool, to: app.appendingPathComponent("Contents/Helpers/\(Brand.cli)"))
        let about: [String: Any] = [
            "CFBundleIdentifier": identifier, "CFBundleExecutable": Brand.displayName,
            "CFBundleShortVersionString": Brand.version, "CFBundlePackageType": "APPL",
        ]
        try PropertyListSerialization.data(fromPropertyList: about, format: .xml, options: 0)
            .write(to: app.appendingPathComponent("Contents/Info.plist"))
        if let marker {
            try Data(marker.utf8).write(to: app.appendingPathComponent("Contents/Resources/marker"))
        }
        return app
    }

    /// Makes `CredValet.app.zip`, `credvalet-cli.tar.gz` and `SHA256SUMS`
    /// in `folder`.
    static func make(in folder: URL, identifier: String = Brand.bundleIdentifier, marker: String? = nil) throws {
        let staging = folder.appendingPathComponent("staging-\(UUID().uuidString.prefix(6))")
        try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: staging) }

        let app = try app(in: staging, identifier: identifier, marker: marker)
        try shell(["/usr/bin/ditto", "-c", "-k", "--keepParent", app.path, folder.appendingPathComponent(InstallKind.app.archive).path])

        let programs = staging.appendingPathComponent("\(Brand.cli)-cli")
        try FileManager.default.createDirectory(at: programs, withIntermediateDirectories: true)
        for program in [Brand.cli, "\(Brand.cli)d"] {
            try FileManager.default.copyItem(at: tool, to: programs.appendingPathComponent(program))
        }
        try shell(["/usr/bin/tar", "-czf", folder.appendingPathComponent(InstallKind.programs.archive).path,
                   "-C", staging.path, "\(Brand.cli)-cli"])
        try writeSums(in: folder)
    }

    static func writeSums(in folder: URL) throws {
        var lines = ""
        for kind in [InstallKind.app, .programs] {
            let file = folder.appendingPathComponent(kind.archive)
            guard FileManager.default.fileExists(atPath: file.path) else { continue }
            lines += "\(try ReleaseFetcher.sum(of: file))  \(kind.archive)\n"
        }
        try Data(lines.utf8).write(to: folder.appendingPathComponent(ReleaseFetcher.sums))
    }
}

/// The version before every other, so that what is built here counts as
/// newer than what is "installed".
let longAgo = ReleaseVersion(0, 0, 1)
