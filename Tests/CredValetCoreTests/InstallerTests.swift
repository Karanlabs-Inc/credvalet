import XCTest

@testable import CredValetCore

/// `install.sh` is run from a download, on its own, so it cannot read the
/// names from `Brand`. It carries them itself. These tests keep the two the
/// same, and the scripts in a state that a shell takes.
///
/// What the installer does with a release is tried by `scripts/release.sh`,
/// which has it install what was just made.
final class InstallerTests: XCTestCase {
    /// The checkout these tests are part of.
    private static let checkout = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    private static var installer: URL { checkout.appendingPathComponent("install.sh") }

    /// The value of `name="value"` at the start of a line of the installer.
    private func named(_ name: String) throws -> String? {
        let text = try String(contentsOf: Self.installer, encoding: .utf8)
        for line in text.split(separator: "\n") where line.hasPrefix("\(name)=\"") && line.hasSuffix("\"") {
            return String(line.dropFirst(name.count + 2).dropLast())
        }
        return nil
    }

    private func shell(_ arguments: [String]) throws -> (status: Int32, output: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/bash")
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        process.standardInput = FileHandle.nullDevice
        try process.run()
        let said = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: said, as: UTF8.self))
    }

    func testTheInstallerCarriesTheNamesOfTheBrand() throws {
        XCTAssertEqual(try named("name"), Brand.displayName)
        XCTAssertEqual(try named("cli"), Brand.cli)
    }

    func testTheInstallerNamesATeamAndARepository() throws {
        let team = try XCTUnwrap(try named("team"))
        XCTAssertEqual(team.count, 10, "a team id of Apple's has ten characters")
        XCTAssertTrue(team.allSatisfy { $0.isASCII && ($0.isNumber || $0.isUppercase) })
        let repository = try XCTUnwrap(try named("repository"))
        XCTAssertEqual(repository.split(separator: "/").count, 2)
    }

    /// The programs update themselves from where the installer installs
    /// them, and take only what the same team signed. An installer that
    /// named another would install what then refuses every update.
    func testThePlaceAndTheTeamAreTheOnesTheProgramsUpdateFrom() throws {
        XCTAssertEqual(try named("team"), Brand.releaseTeam)
        XCTAssertEqual(try named("repository"), Brand.repository)
    }

    func testTheScriptsAreShellThatParses() throws {
        let scripts = Self.checkout.appendingPathComponent("scripts")
        var files = [Self.installer]
        files += try FileManager.default.contentsOfDirectory(at: scripts, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "sh" }
        XCTAssertGreaterThanOrEqual(files.count, 4)
        for file in files {
            let checked = try shell(["-n", file.path])
            XCTAssertEqual(checked.status, 0, "\(file.lastPathComponent): \(checked.output)")
            XCTAssertTrue(FileManager.default.isExecutableFile(atPath: file.path), "\(file.lastPathComponent) cannot be run")
        }
    }

    /// Both stop before anything is looked at or changed.
    func testTheInstallerStopsAtWhatItDoesNotKnow() throws {
        let unknown = try shell([Self.installer.path, "--no-such-option"])
        XCTAssertEqual(unknown.status, 1)
        XCTAssertTrue(unknown.output.contains("there is no option --no-such-option"), unknown.output)

        let unfinished = try shell([Self.installer.path, "--prefix"])
        XCTAssertEqual(unfinished.status, 1)
        XCTAssertTrue(unfinished.output.contains("--prefix needs a value"), unfinished.output)

        let help = try shell([Self.installer.path, "--help"])
        XCTAssertEqual(help.status, 0)
        XCTAssertTrue(help.output.contains("--uninstall"), help.output)
    }

    /// A version goes into the address that is downloaded from.
    func testTheInstallerTakesAVersionAndNothingElseForOne() throws {
        let odd = try shell([Self.installer.path, "--version", "1.0/../../x"])
        XCTAssertEqual(odd.status, 1)
        XCTAssertTrue(odd.output.contains("--version takes a version"), odd.output)
    }
}
