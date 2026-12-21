import Foundation
import XCTest
import CredValetCore
@testable import CredValetUpdate

/// What is downloaded is checked before anything is put in place. The
/// programs here are the ones built next to the tests: signed for this
/// Mac only, so the check of the signature itself is tried on them as a
/// refusal, and the steps around it with a check that takes anything.
final class ReleaseFetcherTests: XCTestCase {
    private var folder: TestFolder!
    private var release: URL!

    override func setUpWithError() throws {
        folder = try TestFolder()
        release = try folder.folder("release")
        try MadeUpRelease.make(in: release)
    }

    override func tearDown() {
        folder.remove()
    }

    private func fetcher(current: ReleaseVersion = longAgo, signature: SignatureCheck = .anything) -> ReleaseFetcher {
        ReleaseFetcher(transport: MadeUpGitHub(), current: current, signature: signature)
    }

    private func refusal(
        _ kind: InstallKind, _ fetcher: ReleaseFetcher, expecting: ReleaseVersion? = nil,
        file: StaticString = #filePath, line: UInt = #line
    ) async -> CredValetError? {
        do {
            let staged = try await fetcher.stage(kind, from: release, expecting: expecting)
            staged.discard()
            XCTFail("it was staged", file: file, line: line)
            return nil
        } catch {
            return error as? CredValetError
        }
    }

    func testTheProgramsOfAReleaseAreStaged() async throws {
        let steps = Steps()
        let staged = try await fetcher().stage(.programs, from: release, expecting: .current) { steps.add($0) }
        defer { staged.discard() }
        XCTAssertEqual(staged.kind, .programs)
        XCTAssertEqual(staged.version, .current)
        for program in [Brand.cli, "\(Brand.cli)d"] {
            XCTAssertTrue(ReleaseFetcher.isProgram(staged.item.appendingPathComponent(program)), program)
        }
        XCTAssertEqual(steps.all.first, .downloading(0))
        XCTAssertEqual(steps.all.last, .checking)
        let mode = (try? FileManager.default.attributesOfItem(atPath: staged.work.path))?[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o700, "the folder that is worked in is this account's alone")
    }

    func testTheAppOfAReleaseIsStaged() async throws {
        let staged = try await fetcher().stage(.app, from: release)
        defer { staged.discard() }
        XCTAssertEqual(staged.item.lastPathComponent, "\(Brand.displayName).app")
        XCTAssertTrue(ReleaseFetcher.isProgram(staged.item.appendingPathComponent("Contents/Helpers/\(Brand.cli)")))
        XCTAssertEqual(staged.version, .current)
    }

    func testNothingIsLeftBehindWhenItIsRefused() async throws {
        let before = try workFolders()
        _ = await refusal(.programs, fetcher(current: .current))
        XCTAssertEqual(try workFolders(), before)
    }

    private func workFolders() throws -> Set<String> {
        Set(try FileManager.default.contentsOfDirectory(atPath: FileManager.default.temporaryDirectory.path)
            .filter { $0.hasPrefix("\(Brand.cli)-update-") })
    }

    // MARK: Who made it

    /// The check that is used outside of tests. What was built here is
    /// signed, by this Mac, and that is not the Developer ID.
    func testAProgramSignedBySomebodyElseIsNotTaken() async throws {
        let programs = await refusal(.programs, fetcher(signature: .release))
        XCTAssertEqual(programs?.code, .denied)
        XCTAssertTrue(programs?.message.contains("Nothing was installed") == true, programs?.message ?? "")
        let app = await refusal(.app, fetcher(signature: .release))
        XCTAssertEqual(app?.code, .denied)
    }

    func testTheRequirementNamesTheTeamTheInstallerNames() throws {
        XCTAssertTrue(CodeSignature.releaseRequirement.contains("certificate leaf[subject.OU] = \"\(Brand.releaseTeam)\""))
        XCTAssertTrue(CodeSignature.releaseRequirement.hasPrefix("anchor apple generic and "))
        // The same words as in install.sh, which a release is tried with.
        let checkout = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let installer = try String(contentsOf: checkout.appendingPathComponent("install.sh"), encoding: .utf8)
        let line = try XCTUnwrap(installer.split(separator: "\n").first { $0.hasPrefix("release_requirement=") })
        let words = line.dropFirst("release_requirement=\"".count).dropLast()
            .replacingOccurrences(of: "\\\"", with: "\"").replacingOccurrences(of: "$team", with: Brand.releaseTeam)
        XCTAssertEqual(CodeSignature.releaseRequirement, words)
    }

    func testTheTestsThemselvesAreNotARelease() {
        XCTAssertFalse(CodeSignature.runningProgramIsRelease())
    }

    func testAProgramThatWasChangedAfterItWasSignedIsNotTaken() throws {
        let copy = folder.url.appendingPathComponent("changed")
        try FileManager.default.copyItem(at: MadeUpRelease.tool, to: copy)
        XCTAssertNoThrow(try CodeSignature.verify(copy, requirement: "anchor apple generic or !anchor apple generic"))
        let handle = try FileHandle(forWritingTo: copy)
        try handle.seek(toOffset: 64 * 1024)
        try handle.write(contentsOf: Data(repeating: 0x90, count: 64))
        try handle.close()
        XCTAssertThrowsError(try CodeSignature.verify(copy, requirement: "anchor apple generic or !anchor apple generic")) {
            XCTAssertTrue(($0 as? CredValetError)?.message.contains("no valid code signature") == true, "\($0)")
        }
    }

    func testAProgramWithoutTheHardenedRuntimeIsNotTaken() async {
        let soft = SignatureCheck(verify: { _ in }, isHardened: { _ in false })
        let refused = await refusal(.programs, fetcher(signature: soft))
        XCTAssertTrue(refused?.message.contains("hardened runtime") == true, refused?.message ?? "")
        let unknown = SignatureCheck(verify: { _ in }, isHardened: { _ in nil })
        let alsoRefused = await refusal(.app, fetcher(signature: unknown))
        XCTAssertTrue(alsoRefused?.message.contains("hardened runtime") == true, alsoRefused?.message ?? "")
    }

    func testAnAppThatIsAnotherAppIsNotTaken() async throws {
        try FileManager.default.removeItem(at: release.appendingPathComponent(InstallKind.app.archive))
        try MadeUpRelease.make(in: try folder.folder("other"), identifier: "com.example.other")
        try FileManager.default.copyItem(
            at: folder.url.appendingPathComponent("other/\(InstallKind.app.archive)"),
            to: release.appendingPathComponent(InstallKind.app.archive))
        try MadeUpRelease.writeSums(in: release)
        let refused = await refusal(.app, fetcher())
        XCTAssertEqual(refused?.code, .denied)
        XCTAssertTrue(refused?.message.contains("is not \(Brand.displayName)") == true, refused?.message ?? "")
    }

    // MARK: Whether it is the right release

    func testWhatIsNotNewerIsNotTaken() async {
        let same = await refusal(.programs, fetcher(current: .current))
        XCTAssertTrue(same?.message.contains("is not newer than") == true, same?.message ?? "")
        // Somebody offers an older release, with a real signature, to
        // bring a bug back.
        let later = ReleaseVersion(ReleaseVersion.current.major + 1, 0, 0)
        let older = await refusal(.app, fetcher(current: later))
        XCTAssertTrue(older?.message.contains("is not newer than \(later)") == true, older?.message ?? "")
    }

    func testAReleaseThatIsNotTheOneGitHubNamedIsNotTaken() async {
        let named = ReleaseVersion(ReleaseVersion.current.major, ReleaseVersion.current.minor, ReleaseVersion.current.patch + 1)
        let refused = await refusal(.programs, fetcher(), expecting: named)
        XCTAssertTrue(
            refused?.message.contains("the release is \(named), and the program in it says it is \(ReleaseVersion.current)") == true,
            refused?.message ?? "")
    }

    // MARK: Whether it arrived whole

    func testAnArchiveThatIsNotTheOneListedIsNotUnpacked() async throws {
        let archive = release.appendingPathComponent(InstallKind.programs.archive)
        let handle = try FileHandle(forWritingTo: archive)
        try handle.seekToEnd()
        try handle.write(contentsOf: Data([0]))
        try handle.close()
        let refused = await refusal(.programs, fetcher())
        XCTAssertTrue(refused?.message.contains("is not the file the release lists") == true, refused?.message ?? "")
    }

    func testAnArchiveTheListDoesNotNameIsNotUnpacked() async throws {
        try Data("\(String(repeating: "a", count: 64))  something-else.zip\n".utf8)
            .write(to: release.appendingPathComponent(ReleaseFetcher.sums))
        let refused = await refusal(.app, fetcher())
        XCTAssertTrue(refused?.message.contains("does not list") == true, refused?.message ?? "")
    }

    func testAReleaseWithoutTheFilesIsSaidToHaveNone() async throws {
        try FileManager.default.removeItem(at: release.appendingPathComponent(InstallKind.app.archive))
        let refused = await refusal(.app, fetcher())
        XCTAssertEqual(refused?.code, .notFound)
    }

    func testTheListOfSumsIsReadAsShasumWritesIt() {
        let sum = String(repeating: "0123456789abcdef", count: 4)
        XCTAssertEqual(ReleaseFetcher.listedSum(for: "a.zip", in: "\(sum)  a.zip\n"), sum)
        XCTAssertEqual(ReleaseFetcher.listedSum(for: "a.zip", in: "\(sum) *a.zip\n"), sum)
        XCTAssertEqual(ReleaseFetcher.listedSum(for: "a.zip", in: "\(sum.uppercased())  a.zip"), sum)
        XCTAssertEqual(ReleaseFetcher.listedSum(for: "b.zip", in: "ffff  a.zip\n\(sum)  b.zip\n"), sum)
        XCTAssertNil(ReleaseFetcher.listedSum(for: "a.zip", in: "\(sum)  b.zip\n"))
        XCTAssertNil(ReleaseFetcher.listedSum(for: "a.zip", in: "\(sum.dropLast())  a.zip\n"))
        XCTAssertNil(ReleaseFetcher.listedSum(for: "a.zip", in: "\(sum.dropLast())g  a.zip\n"))
        XCTAssertNil(ReleaseFetcher.listedSum(for: "a.zip", in: ""))
    }

    /// A link where a program should be would have the signature of
    /// whatever it leads to.
    func testALinkInThePlaceOfAProgramIsNotTaken() async throws {
        let staging = try folder.folder("linked")
        let programs = try folder.folder("linked/\(Brand.cli)-cli")
        try FileManager.default.copyItem(at: MadeUpRelease.tool, to: programs.appendingPathComponent(Brand.cli))
        try FileManager.default.createSymbolicLink(
            at: programs.appendingPathComponent("\(Brand.cli)d"), withDestinationURL: MadeUpRelease.tool)
        try MadeUpRelease.shell([
            "/usr/bin/tar", "-czf", release.appendingPathComponent(InstallKind.programs.archive).path,
            "-C", staging.path, "\(Brand.cli)-cli",
        ])
        try MadeUpRelease.writeSums(in: release)
        let refused = await refusal(.programs, fetcher())
        XCTAssertEqual(refused?.code, .denied)
        XCTAssertTrue(refused?.message.contains("which is a link or not a file") == true, refused?.message ?? "")
    }

    // MARK: An archive that anybody could have made

    // The archive is unpacked before any signature can be read: the
    // signature is on the programs inside it. Whoever can put files into
    // a release can put any archive there, with a list of sums to match.

    private func top(_ kind: InstallKind) -> String {
        kind == .app ? "\(Brand.displayName).app" : "\(Brand.cli)-cli"
    }

    /// A folder like the one a release is packed from, with a file
    /// `stray` beside what belongs in the archive.
    private func staging(_ kind: InstallKind) throws -> URL {
        let staging = try folder.folder("staging-\(UUID().uuidString.prefix(6))")
        switch kind {
        case .app:
            _ = try MadeUpRelease.app(in: staging)
        case .programs:
            let programs = staging.appendingPathComponent(top(kind))
            try FileManager.default.createDirectory(at: programs, withIntermediateDirectories: true)
            for program in [Brand.cli, "\(Brand.cli)d"] {
                try FileManager.default.copyItem(at: MadeUpRelease.tool, to: programs.appendingPathComponent(program))
            }
        }
        try Data("made up".utf8).write(to: staging.appendingPathComponent("stray"))
        return staging
    }

    /// Packs `staging` with `tar`, which writes both kinds of archive,
    /// puts the result in the place of the release's own and writes the
    /// list of sums anew.
    ///
    /// - Returns: the names in the archive, as `tar` reads them back.
    @discardableResult
    private func pack(_ kind: InstallKind, from staging: URL, _ arguments: [String]) throws -> [String] {
        let archive = release.appendingPathComponent(kind.archive)
        try FileManager.default.removeItem(at: archive)
        let format = kind == .app ? ["--format", "zip"] : ["-z"]
        try MadeUpRelease.shell(["/usr/bin/tar", "-c", "-f", archive.path, "-C", staging.path] + format + arguments)
        try MadeUpRelease.writeSums(in: release)
        return ReleaseFetcher.run(["/usr/bin/tar", "-tf", archive.path], withErrors: false).output
            .split(separator: "\n").map(String.init)
    }

    /// Everything under the folder of this test with this name.
    private func found(_ name: String) -> [String] {
        (FileManager.default.enumerator(atPath: folder.url.path)?.allObjects as? [String] ?? [])
            .filter { ($0 as NSString).lastPathComponent == name }
    }

    func testANameThatLeadsOutOfTheArchiveIsNotUnpacked() async throws {
        for kind in [InstallKind.app, .programs] {
            let staging = try staging(kind)
            let names = try pack(kind, from: staging, ["-s", ",^stray$,../escaped,", top(kind), "stray"])
            XCTAssertTrue(names.contains("../escaped"), "the archive is not what this test is about: \(names.suffix(3))")
            let before = try workFolders()
            let refused = await refusal(kind, fetcher())
            XCTAssertEqual(refused?.code, .denied, kind.archive)
            XCTAssertTrue(refused?.message.contains("which is outside of \(top(kind))") == true, refused?.message ?? "")
            XCTAssertEqual(found("escaped"), [], kind.archive)
            XCTAssertEqual(try workFolders(), before)
        }
    }

    func testANameThatStartsAtTheRootIsNotUnpacked() async throws {
        for kind in [InstallKind.app, .programs] {
            let staging = try staging(kind)
            let target = folder.url.appendingPathComponent("escaped").path
            let names = try pack(kind, from: staging, ["-P", "-s", ",^stray$,\(target),", top(kind), "stray"])
            XCTAssertTrue(names.contains(target), "the archive is not what this test is about: \(names.suffix(3))")
            let refused = await refusal(kind, fetcher())
            XCTAssertEqual(refused?.code, .denied, kind.archive)
            XCTAssertEqual(found("escaped"), [], kind.archive)
        }
    }

    func testWhatLiesBesideTheReleaseInItsArchiveIsNotUnpacked() async throws {
        for kind in [InstallKind.app, .programs] {
            let staging = try staging(kind)
            try pack(kind, from: staging, [top(kind), "stray"])
            let refused = await refusal(kind, fetcher())
            XCTAssertEqual(refused?.code, .denied, kind.archive)
            XCTAssertTrue(refused?.message.contains("holds stray, which is outside of") == true, refused?.message ?? "")
        }
    }

    /// A link is where a later file could be written through, and what a
    /// signature is read through. A release has none.
    func testALinkAnywhereInTheReleaseIsNotTaken() async throws {
        let outside = try folder.folder("outside")
        for kind in [InstallKind.app, .programs] {
            let staging = try staging(kind)
            let inside = kind == .app ? "\(top(kind))/Contents/Resources/link" : "\(top(kind))/link"
            try FileManager.default.createSymbolicLink(
                at: staging.appendingPathComponent(inside), withDestinationURL: outside)
            try pack(kind, from: staging, [top(kind)])
            let refused = await refusal(kind, fetcher())
            XCTAssertEqual(refused?.code, .denied, kind.archive)
            XCTAssertTrue(refused?.message.contains("which is a link or not a file") == true, refused?.message ?? "")
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: outside.path), [])
    }

    /// A file that is written through a link, to a place outside.
    func testAFileThatGoesThroughALinkIsNotWritten() async throws {
        let outside = try folder.folder("outside")
        let staging = try staging(.programs)
        let programs = staging.appendingPathComponent(top(.programs))
        try FileManager.default.createSymbolicLink(at: programs.appendingPathComponent("way"), withDestinationURL: outside)
        // The link first, then a file whose name goes through it.
        let names = try pack(
            .programs, from: staging, ["-s", ",^stray$,\(top(.programs))/way/escaped,", top(.programs), "stray"])
        XCTAssertTrue(names.contains("\(top(.programs))/way/escaped"), "\(names.suffix(3))")
        let refused = await refusal(.programs, fetcher())
        XCTAssertNotNil(refused)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: outside.path), [])
        XCTAssertEqual(found("escaped"), [])
    }

    func testAFileUnderTwoNamesIsNotTaken() async throws {
        let staging = try staging(.programs)
        let programs = staging.appendingPathComponent(top(.programs))
        try FileManager.default.linkItem(
            at: programs.appendingPathComponent(Brand.cli), to: programs.appendingPathComponent("also"))
        try pack(.programs, from: staging, [top(.programs)])
        let refused = await refusal(.programs, fetcher())
        XCTAssertEqual(refused?.code, .denied)
        XCTAssertTrue(refused?.message.contains("which is a link or not a file") == true, refused?.message ?? "")
    }

    func testWhatIsNoArchiveIsSaidToBeNone() async throws {
        let archive = release.appendingPathComponent(InstallKind.app.archive)
        try Data("not an archive".utf8).write(to: archive)
        try MadeUpRelease.writeSums(in: release)
        let refused = await refusal(.app, fetcher())
        XCTAssertTrue(refused?.message.contains("is not an archive of a release") == true, refused?.message ?? "")
    }

    func testANameBelongsOnlyInTheFolderOfTheRelease() {
        let top = "\(Brand.cli)-cli"
        for name in [top, "\(top)/", "\(top)/\(Brand.cli)", "\(top)/a/b/c", "\(top)/a/"] {
            XCTAssertTrue(ReleaseFetcher.belongs(name, in: top), name)
        }
        for name in [
            "", "/", "stray", "../escaped", "/\(top)/x", "\(top)/../x", "\(top)/a/../../x", "\(top)//x", "\(top)/./x",
            "\(top)-other/x", "./\(top)/x", "..", "\(top)/..", "__MACOSX/\(top)/._x",
        ] {
            XCTAssertFalse(ReleaseFetcher.belongs(name, in: top), name)
        }
    }

    // MARK: A release as it is published

    /// The files `scripts/release.sh` left in a folder, signed with the
    /// Developer ID: the one check the tests above cannot pass. Runs when
    /// it is asked to:
    ///
    ///     CREDVALET_RELEASE_FILES=dist swift test --filter testAPublishedReleaseIsTaken
    func testAPublishedReleaseIsTaken() async throws {
        guard let path = ProcessInfo.processInfo.environment["CREDVALET_RELEASE_FILES"], !path.isEmpty else {
            throw XCTSkip("set CREDVALET_RELEASE_FILES to a folder with the files of a release")
        }
        let files = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
        for kind in [InstallKind.programs, .app] {
            let staged = try await ReleaseFetcher(transport: NetworkTransport(), current: longAgo).stage(kind, from: files)
            defer { staged.discard() }
            XCTAssertGreaterThan(staged.version, longAgo)
            XCTAssertNoThrow(try SignatureCheck.release.check(staged.item.appendingPathComponent(
                kind == .app ? "Contents/Helpers/\(Brand.cli)" : Brand.cli), called: Brand.cli))
        }
    }
}

final class Steps: @unchecked Sendable {
    private let lock = NSLock()
    private var steps: [ReleaseFetcher.Step] = []

    func add(_ step: ReleaseFetcher.Step) {
        lock.withLock { steps.append(step) }
    }

    var all: [ReleaseFetcher.Step] { lock.withLock { steps } }
}
