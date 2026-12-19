import XCTest
import CredValetCore
import CredValetDaemon
@testable import CredValetApp

/// Numbers, dates and untrusted text, as the app writes them.
final class FormattingTests: XCTestCase {
    func testDurationsInWords() {
        XCTAssertEqual(Formatting.duration(0), "0 seconds")
        XCTAssertEqual(Formatting.duration(1), "1 second")
        XCTAssertEqual(Formatting.duration(45), "45 seconds")
        XCTAssertEqual(Formatting.duration(60), "1 minute")
        XCTAssertEqual(Formatting.duration(90), "1 minute 30 seconds")
        XCTAssertEqual(Formatting.duration(30 * 60), "30 minutes")
        XCTAssertEqual(Formatting.duration(3600), "1 hour")
        XCTAssertEqual(Formatting.duration(4 * 3600), "4 hours")
        XCTAssertEqual(Formatting.duration(5400), "1 hour 30 minutes")
        XCTAssertEqual(Formatting.duration(86400), "24 hours")
        XCTAssertEqual(Formatting.duration(7205), "2 hours", "seconds next to hours are noise")
        XCTAssertEqual(Formatting.duration(-5), "0 seconds")
        XCTAssertEqual(Formatting.duration(59.6), "1 minute")
    }

    func testCounts() {
        XCTAssertEqual(Formatting.count(0, "record"), "0 records")
        XCTAssertEqual(Formatting.count(1, "record"), "1 record")
        XCTAssertEqual(Formatting.count(3, "record"), "3 records")
        XCTAssertEqual(Formatting.count(1, "entry", plural: "entries"), "1 entry")
        XCTAssertEqual(Formatting.count(2, "entry", plural: "entries"), "2 entries")
    }

    func testHowFarAwayAMomentIs() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        func relative(_ offset: TimeInterval) -> String {
            Formatting.relative(now.addingTimeInterval(offset), to: now)
        }
        XCTAssertEqual(relative(0), "now")
        XCTAssertEqual(relative(3), "now")
        XCTAssertEqual(relative(-4), "now")
        XCTAssertEqual(relative(30), "in 30 s")
        XCTAssertEqual(relative(-30), "30 s ago")
        XCTAssertEqual(relative(5 * 60), "in 5 min")
        XCTAssertEqual(relative(-59 * 60), "59 min ago")
        XCTAssertEqual(relative(3600), "in 1 h")
        XCTAssertEqual(relative(3 * 3600 + 12 * 60), "in 3 h 12 min")
        XCTAssertEqual(relative(-(2 * 3600 + 60)), "2 h 1 min ago")
        XCTAssertEqual(relative(86400), "in 1 day")
        XCTAssertEqual(relative(-3 * 86400), "3 days ago")
    }

    func testTimesAreWrittenInThePersonsTimeZone() throws {
        // 2026-12-17 09:30:15 UTC.
        var components = DateComponents()
        components.year = 2026
        components.month = 12
        components.day = 17
        components.hour = 9
        components.minute = 30
        components.second = 15
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try XCTUnwrap(TimeZone(identifier: "UTC"))
        let date = try XCTUnwrap(calendar.date(from: components))
        let locale = Locale(identifier: "en_US_POSIX")
        let istanbul = try XCTUnwrap(TimeZone(identifier: "Europe/Istanbul"))
        let losAngeles = try XCTUnwrap(TimeZone(identifier: "America/Los_Angeles"))

        let inIstanbul = Formatting.timestamp(date, timeZone: istanbul, locale: locale)
        XCTAssertTrue(inIstanbul.contains("12:30:15"), inIstanbul)
        XCTAssertTrue(inIstanbul.contains("17"), inIstanbul)
        XCTAssertTrue(inIstanbul.contains("2026"), inIstanbul)

        let inLosAngeles = Formatting.timestamp(date, timeZone: losAngeles, locale: locale)
        XCTAssertTrue(inLosAngeles.contains("1:30:15"), inLosAngeles)
        XCTAssertFalse(inLosAngeles.contains("9:30:15"), "the log's UTC time is not what is shown: \(inLosAngeles)")

        let day = Formatting.day(date, timeZone: istanbul, locale: locale)
        XCTAssertTrue(day.contains("12:30"), day)
        XCTAssertFalse(day.contains("12:30:15"), "created and changed dates go to the minute: \(day)")
    }

    // MARK: Text that came from somewhere else

    func testALineCannotHideOrReorderWhatItSays() {
        XCTAssertEqual(Shown.line("plain text, ünïcödé and 日本語 stay"), "plain text, ünïcödé and 日本語 stay")
        XCTAssertEqual(Shown.line("one\ntwo"), "one\\u{A}two")
        XCTAssertEqual(Shown.line("clear\u{1B}[2J"), "clear\\u{1B}[2J")
        XCTAssertEqual(Shown.line("abc\u{202E}dcba"), "abc\\u{202E}dcba")
        XCTAssertEqual(Shown.line("zero\u{200B}width"), "zero\\u{200B}width")
        XCTAssertEqual(Shown.line("tab\there"), "tab\\u{9}here")
    }

    func testALongLineIsCutAndSaysSo() {
        let long = String(repeating: "x", count: 1000)
        let shown = Shown.line(long, limit: 20)
        XCTAssertEqual(shown, String(repeating: "x", count: 20) + "… (980 more characters)")
        XCTAssertLessThan(Shown.line(long).count, 500, "a line is limited even when no limit is given")
    }

    func testABlockKeepsItsLineBreaksAndNothingElse() {
        XCTAssertEqual(Shown.block("first\nsecond\r\nthird"), "first\nsecond\nthird")
        XCTAssertEqual(Shown.block("a\u{1B}[31mred\nb\u{202E}c"), "a\\u{1B}[31mred\nb\\u{202E}c")
        XCTAssertEqual(Shown.block(""), "")
    }

    // MARK: The development switches

    func testWithoutSwitchesTheAppRunsAsItShould() {
        let options = LaunchOptions(arguments: ["/Applications/CredValet.app/Contents/MacOS/CredValet"])
        XCTAssertFalse(options.insecureFileKey)
        XCTAssertFalse(options.noPresence)
        XCTAssertFalse(options.isDevelopment)
        XCTAssertEqual(options.warnings, [])
        XCTAssertNil(options.shortWarning)
        XCTAssertEqual(options, LaunchOptions())
    }

    func testEachSwitchIsReadAndComesWithItsWarning() {
        let fileKey = LaunchOptions(arguments: ["CredValet", "--insecure-file-key"])
        XCTAssertTrue(fileKey.insecureFileKey)
        XCTAssertFalse(fileKey.noPresence)
        XCTAssertTrue(fileKey.isDevelopment)
        XCTAssertEqual(fileKey.warnings.count, 1)
        XCTAssertTrue(fileKey.warnings[0].contains("master key is kept in a file"), fileKey.warnings[0])
        XCTAssertEqual(fileKey.shortWarning, "insecure key")

        let noPresence = LaunchOptions(arguments: ["CredValet", "--no-presence"])
        XCTAssertFalse(noPresence.insecureFileKey)
        XCTAssertTrue(noPresence.noPresence)
        XCTAssertEqual(noPresence.warnings.count, 1)
        XCTAssertTrue(noPresence.warnings[0].contains("Touch ID and password checks are off"), noPresence.warnings[0])
        XCTAssertEqual(noPresence.shortWarning, "no checks")

        let both = LaunchOptions(arguments: ["CredValet", "--no-presence", "--insecure-file-key"])
        XCTAssertEqual(both, LaunchOptions(insecureFileKey: true, noPresence: true))
        XCTAssertEqual(both.warnings.count, 2)
        XCTAssertEqual(both.shortWarning, "insecure key, no checks")
    }

    func testTheChecksCannotBeSwitchedOffForAVaultInTheKeychain() throws {
        // An agent can quit the app and start it again with any command
        // line it likes. The one that takes Touch ID away must not open a
        // vault the keychain guards.
        let alone = LaunchOptions(arguments: ["CredValet", "--no-presence"])
        let refusal = try XCTUnwrap(alone.refusal)
        XCTAssertTrue(refusal.contains("--insecure-file-key"), refusal)

        XCTAssertNil(LaunchOptions().refusal)
        XCTAssertNil(LaunchOptions(insecureFileKey: true).refusal)
        XCTAssertNil(LaunchOptions(insecureFileKey: true, noPresence: true).refusal)

        // The daemon holds the same line by itself for the pair the app
        // would hand it: a key that is guarded, and a check that asks
        // nobody. Looked at here on their own word. Making the provider
        // reads nothing from the keychain.
        let paths = CredValetPaths(home: URL(fileURLWithPath: "/tmp/credvalet-t-00000000"))
        XCTAssertTrue(DaemonHost.keyProvider(for: alone, paths: paths).guardsKey)
        XCTAssertFalse(DaemonHost.presence(for: alone).asksPerson)
        XCTAssertTrue(DaemonHost.presence(for: LaunchOptions()).asksPerson)
        let development = LaunchOptions(insecureFileKey: true, noPresence: true)
        XCTAssertFalse(DaemonHost.keyProvider(for: development, paths: paths).guardsKey)
    }

    func testArgumentsTheAppDoesNotKnowAreLeftAlone() {
        let options = LaunchOptions(arguments: [
            "CredValet", "-NSDocumentRevisionsDebugMode", "YES", "--insecure-file-key=no", "-psn_0_12345", "--No-Presence",
        ])
        XCTAssertEqual(options, LaunchOptions())

        // The program's own name is not a switch, whatever it is called.
        XCTAssertEqual(LaunchOptions(arguments: ["--no-presence"]), LaunchOptions())
        XCTAssertEqual(LaunchOptions(arguments: []), LaunchOptions())
    }

    func testTheSwitchesDecideHowTheDaemonIsSetUp() throws {
        let paths = CredValetPaths(home: URL(fileURLWithPath: "/tmp/credvalet-t-00000000"))

        XCTAssertTrue(DaemonHost.presence(for: LaunchOptions()) is DevicePresence)
        let fixed = try XCTUnwrap(DaemonHost.presence(for: LaunchOptions(noPresence: true)) as? FixedPresence)
        XCTAssertTrue(fixed.present)

        // Only the file branch is exercised: the other one is the keychain,
        // which a test must not touch.
        let provider = DaemonHost.keyProvider(for: LaunchOptions(insecureFileKey: true), paths: paths)
        XCTAssertTrue(provider is FileKeyProvider)
    }
}
