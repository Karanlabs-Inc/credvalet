import XCTest
import CredValetCore
import CredValetDaemon
@testable import CredValetApp

/// Which records the search panel lists first: the ones used last, as the
/// audit log tells it.
@MainActor
final class RecentRecordsTests: XCTestCase {
    private func record(_ path: String, kind: RecordKind = .apiKey, service: String? = nil) throws -> RecordInfo {
        RecordInfo(Record(ref: try Ref(path), kind: kind, service: service))
    }

    private func entry(
        _ operation: String, _ records: [String], _ outcome: AuditEntry.Outcome = .allowed
    ) -> AuditEntry {
        AuditEntry(requester: "claude-code (pid 4242)", operation: operation, records: records, outcome: outcome)
    }

    // MARK: Which records were used last

    func testTheRecordsUsedLastAreNamedNewestFirstAndOnce() {
        // Oldest first, as the daemon returns them.
        let log = [
            entry("http", ["myapp/stripe"]),
            entry("run", ["shop/github"], .approved),
            entry("copy", ["myapp/stripe"]),
            entry("ssh", ["keys/deploy"]),
        ]
        XCTAssertEqual(RecentRecords.names(in: log), ["keys/deploy", "myapp/stripe", "shop/github"])
        XCTAssertEqual(RecentRecords.names(in: log, limit: 2), ["keys/deploy", "myapp/stripe"])
        XCTAssertEqual(RecentRecords.names(in: []), [])
    }

    func testOnlyAUseThatWentThroughCounts() {
        let log = [
            entry("proxy", ["myapp/stripe"]),
            entry("reveal", ["blog/admin"]),
            // Changes to a record are not uses of it.
            entry("edit", ["ops/web1"], .changed),
            entry("add", ["ops/web2"], .changed),
            entry("setSecret", ["ops/web3"], .changed),
            // Neither is a use that was refused, or one that did not work.
            entry("run", ["myapp/anthropic"], .denied),
            entry("http", ["internal/metrics"], .failed),
        ]
        XCTAssertEqual(RecentRecords.names(in: log), ["blog/admin", "myapp/stripe"])
    }

    func testAUseOfSeveralRecordsNamesEachOfThem() {
        let log = [entry("run", ["a/one", "a/two", "a/three"]), entry("http", ["a/two"])]
        XCTAssertEqual(RecentRecords.names(in: log), ["a/two", "a/one", "a/three"])
        XCTAssertEqual(RecentRecords.names(in: log, limit: 1), ["a/two"])
    }

    // MARK: Putting them first

    func testRecentRecordsAreListedAheadOfTheRest() throws {
        let all = try ["a/one", "b/two", "c/three", "d/four", "e/five", "f/six"].map { try record($0) }

        let arranged = RecentRecords.arrange(all, recent: ["e/five", "b/two"])

        XCTAssertEqual(arranged.records.map(\.ref.path), ["e/five", "b/two", "a/one", "c/three", "d/four", "f/six"])
        XCTAssertEqual(arranged.recentCount, 2)
    }

    func testNoMoreAreCalledRecentThanTheLimit() throws {
        let all = try (1...8).map { try record("bulk/key-\($0)") }
        let used = (1...8).reversed().map { "bulk/key-\($0)" }

        let arranged = RecentRecords.arrange(all, recent: used)

        XCTAssertEqual(arranged.recentCount, RecentRecords.limit)
        XCTAssertEqual(arranged.records.prefix(4).map(\.ref.path), ["bulk/key-8", "bulk/key-7", "bulk/key-6", "bulk/key-5"])
        XCTAssertEqual(arranged.records.count, 8, "every record is still listed, once")
        XCTAssertEqual(Set(arranged.records.map(\.ref.path)).count, 8)
    }

    func testAShortListIsLeftAsItIs() throws {
        let few = try ["a/one", "b/two", "c/three", "d/four"].map { try record($0) }
        let arranged = RecentRecords.arrange(few, recent: ["d/four", "c/three"])
        XCTAssertEqual(arranged.records, few)
        XCTAssertEqual(arranged.recentCount, 0)
    }

    func testARecordThatIsGoneIsPassedOver() throws {
        let all = try ["a/one", "b/two", "c/three", "d/four", "e/five"].map { try record($0) }

        let arranged = RecentRecords.arrange(all, recent: ["x/removed", "c/three", "c/three"])
        XCTAssertEqual(arranged.records.map(\.ref.path), ["c/three", "a/one", "b/two", "d/four", "e/five"])
        XCTAssertEqual(arranged.recentCount, 1)

        let none = RecentRecords.arrange(all, recent: ["x/removed"])
        XCTAssertEqual(none.records, all)
        XCTAssertEqual(none.recentCount, 0)
    }

    // MARK: The panel's list

    func testThePanelOpensWithTheRecentRecordsOnTop() throws {
        let all = try ["a/one", "b/two", "c/three", "d/four", "e/five", "f/six"].map { try record($0) }
        let model = QuickAccessModel(search: { _ in all }, recent: { ["d/four", "f/six"] })

        model.opened()

        XCTAssertEqual(model.results.map(\.ref.path), ["d/four", "f/six", "a/one", "b/two", "c/three", "e/five"])
        XCTAssertEqual(model.recentResults.map(\.ref.path), ["d/four", "f/six"])
        XCTAssertEqual(model.otherResults.map(\.ref.path), ["a/one", "b/two", "c/three", "e/five"])
        XCTAssertTrue(model.listsRecent)
        XCTAssertEqual(model.selection?.path, "d/four", "the record used last is the one Return copies")

        // The arrow keys go through the list as it is shown.
        model.moveSelection(by: 2)
        XCTAssertEqual(model.selection?.path, "a/one")
    }

    func testASearchListsItsMatchesAndNothingElseFirst() throws {
        let all = try ["a/one", "b/two", "c/three", "d/four", "e/five", "f/six"].map { try record($0) }
        let model = QuickAccessModel(
            search: { query in query.isEmpty ? all : all.filter { $0.ref.path.contains(query) } },
            recent: { ["f/six"] })
        model.opened()
        XCTAssertEqual(model.recentCount, 1)

        model.query = "o"

        XCTAssertEqual(model.results.map(\.ref.path), ["a/one", "b/two", "d/four"])
        XCTAssertEqual(model.recentCount, 0)
        XCTAssertTrue(model.recentResults.isEmpty)
        XCTAssertTrue(model.listsRecent, "the panel keeps the room it took: this is about the vault, not the search")

        model.query = ""
        XCTAssertEqual(model.results.first?.ref.path, "f/six")
        XCTAssertEqual(model.recentCount, 1)
    }

    func testWhatIsRecentIsSettledWhenThePanelComesUp() throws {
        let all = try ["a/one", "b/two", "c/three", "d/four", "e/five"].map { try record($0) }
        var used = ["b/two"]
        let model = QuickAccessModel(search: { _ in all }, recent: { used })
        model.opened()
        XCTAssertEqual(model.results.first?.ref.path, "b/two")

        // An agent uses another record while the panel is open. The rows
        // stay where they are, under the pointer.
        used = ["e/five", "b/two"]
        model.recordsChanged()
        XCTAssertEqual(model.results.map(\.ref.path), ["b/two", "a/one", "c/three", "d/four", "e/five"])

        model.opened()
        XCTAssertEqual(model.results.map(\.ref.path), ["e/five", "b/two", "a/one", "c/three", "d/four"])
        XCTAssertEqual(model.recentCount, 2)
    }

    func testWithNothingUsedTheListIsByName() throws {
        let all = try ["a/one", "b/two", "c/three", "d/four", "e/five"].map { try record($0) }
        let model = QuickAccessModel(search: { _ in all })

        model.opened()

        XCTAssertEqual(model.results, all)
        XCTAssertEqual(model.recentCount, 0)
        XCTAssertFalse(model.listsRecent)
        XCTAssertEqual(Array(model.otherResults), all)
    }

    func testTheStoreReadsTheLastUsesFromTheLog() async throws {
        let vault = try TestVault(approver: FixedApprover(.all))
        let store = AppStore(options: LaunchOptions(insecureFileKey: true, noPresence: true))
        defer {
            store.detach()
            vault.stop()
        }
        for name in ["a/one", "b/two", "c/three", "d/four", "e/five"] { try vault.add(name) }
        try vault.add("f/locked", level: .offLimits)
        store.attach(vault.daemon)
        XCTAssertEqual(store.recentlyUsed, [], "adding a record is not a use of it")

        for ref in ["c/three", "a/one"] {
            let status = try await inBackground { try vault.run(["/usr/bin/true"], binding: "KEY", to: ref) }.value
            XCTAssertEqual(status, 0)
        }
        // A record that is off limits is refused, and a refusal is no use.
        _ = try? await inBackground { try vault.run(["/usr/bin/true"], binding: "KEY", to: "f/locked") }.value

        await eventually("the uses are read from the log") { store.recentlyUsed == ["a/one", "c/three"] }

        let model = QuickAccessModel(search: store.search, recent: { store.recentlyUsed })
        model.opened()
        XCTAssertEqual(
            model.results.map(\.ref.path), ["a/one", "c/three", "b/two", "d/four", "e/five", "f/locked"])
        XCTAssertEqual(model.recentCount, 2)
    }
}
