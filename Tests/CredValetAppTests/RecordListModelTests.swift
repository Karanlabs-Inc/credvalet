import XCTest
import CredValetCore
import CredValetDaemon
@testable import CredValetApp

/// How records are arranged, searched and filtered, on records a real
/// daemon returns.
final class RecordListModelTests: XCTestCase {
    private var vault: TestVault!

    override func setUpWithError() throws {
        vault = try TestVault()
        try vault.add("myapp/stripe")
        try vault.add("myapp/github")
        try vault.add("blog/openai")
        try vault.add("blog/db", kind: .database, title: "Blog database")
        try vault.add("github")
        try vault.add("ops/prod/server", kind: .server, fields: ["host": "203.0.113.7", "user": "deploy"])
        try vault.add("ops/root-password", kind: .login, level: .offLimits)
    }

    override func tearDown() {
        vault.stop()
    }

    private var records: [RecordInfo] { vault.owner.records() }

    private func paths(_ records: [RecordInfo]) -> [String] { records.map(\.ref.path) }

    // MARK: Grouping

    func testAProjectIsTheFirstPartOfAName() throws {
        XCTAssertEqual(RecordListModel.project(of: try Ref("myapp/stripe")), "myapp")
        XCTAssertEqual(RecordListModel.project(of: try Ref("ops/prod/server")), "ops")
        XCTAssertNil(RecordListModel.project(of: try Ref("github")), "a name with one part has no project")

        XCTAssertEqual(RecordListModel.name(inGroup: try Ref("myapp/stripe")), "stripe")
        XCTAssertEqual(RecordListModel.name(inGroup: try Ref("ops/prod/server")), "prod/server")
        XCTAssertEqual(RecordListModel.name(inGroup: try Ref("github")), "github")
    }

    func testRecordsAreGroupedByProjectAndThoseWithoutOneComeLast() {
        let groups = RecordListModel.groups(records)

        XCTAssertEqual(groups.map(\.project), ["blog", "myapp", "ops", nil])
        XCTAssertEqual(groups.map(\.title), ["blog", "myapp", "ops", "No project"])
        XCTAssertEqual(groups.map { paths($0.records) }, [
            ["blog/db", "blog/openai"],
            ["myapp/github", "myapp/stripe"],
            ["ops/prod/server", "ops/root-password"],
            ["github"],
        ])
        XCTAssertEqual(Set(groups.map(\.id)).count, groups.count, "each group can be told apart")
    }

    func testGroupingDoesNotDependOnTheOrderRecordsArriveIn() {
        let shuffled = Array(records.reversed())
        XCTAssertEqual(RecordListModel.groups(shuffled), RecordListModel.groups(records))
        XCTAssertEqual(RecordListModel.groups([]), [])
    }

    // MARK: Searching

    func testWithoutASearchEveryRecordIsListedUnderItsProject() {
        for query in ["", "   ", "\n"] {
            let listing = RecordListModel.listing(all: records, query: query, kinds: [], search: vault.owner.search)
            guard case .grouped(let groups) = listing else { return XCTFail("expected groups for '\(query)'") }
            XCTAssertEqual(groups.count, 4)
            XCTAssertEqual(listing.records.count, 7)
            XCTAssertFalse(listing.isEmpty)
        }
    }

    func testASearchListsMatchesBestFirstAcrossProjects() {
        func search(_ query: String) -> [String] {
            let listing = RecordListModel.listing(all: records, query: query, kinds: [], search: vault.owner.search)
            guard case .ranked(let found) = listing else {
                XCTFail("expected a ranked list for '\(query)'")
                return []
            }
            return paths(found)
        }

        // By name.
        XCTAssertEqual(search("stripe"), ["myapp/stripe"])
        XCTAssertEqual(search("github"), ["github", "myapp/github"])
        XCTAssertEqual(search("  myapp git "), ["myapp/github"], "every word has to match")
        XCTAssertEqual(search("credvalet://blog/openai"), ["blog/openai"])
        // By service.
        XCTAssertEqual(search("openai"), ["blog/openai"])
        // By kind.
        XCTAssertEqual(search("database"), ["blog/db"])
        XCTAssertEqual(search("server").first, "ops/prod/server")
        // By what is written in it.
        XCTAssertEqual(search("deploy"), ["ops/prod/server"])
        XCTAssertEqual(search("203.0.113.7"), ["ops/prod/server"])

        XCTAssertEqual(search("no-such-thing-xyz"), [])
    }

    func testTheOwnerFindsRecordsThatAreHiddenFromAgents() throws {
        let listing = RecordListModel.listing(all: records, query: "root", kinds: [], search: vault.owner.search)
        XCTAssertEqual(paths(listing.records), ["ops/root-password"])

        // The same search by a client on the socket finds nothing.
        let found = try vault.call(Find(query: "root"))
        XCTAssertEqual(found.records.map(\.ref.path), [])
    }

    // MARK: Kinds

    func testTheKindsThatOccurAreOfferedInAFixedOrder() {
        XCTAssertEqual(RecordListModel.kinds(in: records), [.apiKey, .token, .login, .server, .database])
        XCTAssertEqual(RecordListModel.kinds(in: []), [])
    }

    func testAKindFilterKeepsOnlyThoseKinds() {
        XCTAssertEqual(paths(RecordListModel.filter(records, kinds: [])), paths(records), "no choice means every kind")
        XCTAssertEqual(paths(RecordListModel.filter(records, kinds: [.token])), ["github", "myapp/github"])
        XCTAssertEqual(
            paths(RecordListModel.filter(records, kinds: [.server, .database])), ["blog/db", "ops/prod/server"])
        XCTAssertEqual(paths(RecordListModel.filter(records, kinds: [.sshKey])), [])
    }

    func testFiltersApplyToGroupsAndToSearchResults() {
        let grouped = RecordListModel.listing(all: records, query: "", kinds: [.token], search: vault.owner.search)
        guard case .grouped(let groups) = grouped else { return XCTFail("expected groups") }
        XCTAssertEqual(groups.map(\.title), ["myapp", "No project"], "a project with nothing left is not listed")
        XCTAssertEqual(paths(grouped.records), ["myapp/github", "github"])

        let ranked = RecordListModel.listing(all: records, query: "myapp", kinds: [.apiKey], search: vault.owner.search)
        XCTAssertEqual(paths(ranked.records), ["myapp/stripe"])

        let nothing = RecordListModel.listing(all: records, query: "stripe", kinds: [.server], search: vault.owner.search)
        XCTAssertTrue(nothing.isEmpty)
    }

    // MARK: The selection

    func testTheSelectionStaysOnARecordOnlyWhileItIsListed() throws {
        let stripe = try Ref("myapp/stripe")
        let all = RecordListModel.listing(all: records, query: "", kinds: [], search: vault.owner.search)
        XCTAssertEqual(RecordListModel.selection(keeping: stripe, in: all), stripe)
        XCTAssertNil(RecordListModel.selection(keeping: nil, in: all))

        let tokens = RecordListModel.listing(all: records, query: "", kinds: [.token], search: vault.owner.search)
        XCTAssertNil(RecordListModel.selection(keeping: stripe, in: tokens), "filtered out, so not selected")

        try vault.settled { try await $0.remove(stripe) }
        let after = RecordListModel.listing(all: records, query: "", kinds: [], search: vault.owner.search)
        XCTAssertNil(RecordListModel.selection(keeping: stripe, in: after), "deleted, so not selected")
    }

    // MARK: What a row says

    func testARowNamesTheServiceAndTheKind() throws {
        func subtitle(_ ref: String) throws -> String {
            RecordListModel.subtitle(of: try vault.owner.record(try Ref(ref)))
        }
        XCTAssertEqual(try subtitle("myapp/stripe"), "Stripe · API key")
        XCTAssertEqual(try subtitle("myapp/github"), "GitHub · Token")
        XCTAssertEqual(try subtitle("blog/db"), "Database")
        XCTAssertEqual(try subtitle("ops/prod/server"), "Server")

        // A service the catalog does not know is shown as it was typed.
        try vault.add("blog/mailer", service: "Our Mail Relay", hosts: [])
        XCTAssertEqual(try subtitle("blog/mailer"), "Our Mail Relay · API key")
    }

    // MARK: Levels

    func testEveryLevelHasANameAndOneLineThatExplainsIt() {
        XCTAssertEqual(SecurityLevel.allCases.map(LevelInfo.title), ["Open", "Standard", "Strict", "Off limits to agents"])
        let explanations = SecurityLevel.allCases.map(LevelInfo.explanation)
        XCTAssertEqual(Set(explanations).count, 4)
        for explanation in explanations {
            XCTAssertFalse(explanation.contains("\n"), explanation)
            XCTAssertTrue(explanation.hasSuffix("."), explanation)
        }
        XCTAssertTrue(LevelInfo.explanation(.strict).contains("every single use"))
        XCTAssertTrue(LevelInfo.explanation(.offLimits).contains("No agent can use it"))
        XCTAssertTrue(LevelInfo.writeOnceExplanation.contains("never be shown or copied again"))
        XCTAssertTrue(LevelInfo.writeOnceConfirmation.contains("cannot be shown or copied again"))
        XCTAssertTrue(LevelInfo.handOverExplanation.contains("pass it on"))
    }

    // MARK: How to use a record

    func testCommandLinesForAKeyOfAKnownService() throws {
        // Not handed to programs, and a command can be run with it all
        // the same: the proxy puts it into the command's requests.
        let stripe = try vault.owner.record(try Ref("myapp/stripe"))
        XCTAssertFalse(stripe.allowEnvironment)
        XCTAssertEqual(UsageHints.hints(for: stripe).map(\.command), [
            "credvalet run --with myapp/stripe -- <command>",
            "credvalet http myapp/stripe GET https://api.stripe.com/...",
            "credvalet://myapp/stripe",
        ])
        XCTAssertEqual(UsageHints.reference(stripe.ref), "credvalet://myapp/stripe")
    }

    func testARecordWithoutAUsualVariableNameIsBoundByHand() throws {
        let database = try vault.owner.record(try Ref("blog/db"))
        XCTAssertNil(database.envName)
        XCTAssertEqual(UsageHints.hints(for: database).map(\.command), [
            "credvalet run -e NAME=credvalet://blog/db -- <command>",
            "credvalet://blog/db",
        ])
    }

    func testAServerIsReachedOverSSH() throws {
        let server = try vault.owner.record(try Ref("ops/prod/server"))
        let commands = UsageHints.hints(for: server).map(\.command)
        XCTAssertTrue(commands.contains("credvalet ssh ops/prod/server"), "\(commands)")
        XCTAssertEqual(commands.last, "credvalet://ops/prod/server")
    }

    func testNoRunLineForASecretThatNoProgramCanBeGiven() throws {
        // Not handed to programs, and nothing says where it is sent, so
        // the proxy has no request to put it into either.
        var changes = RecordChanges()
        changes.allowEnvironment = false
        let database = try vault.settled { [changes] in try await $0.edit(try Ref("blog/db"), changes) }
        XCTAssertEqual(UsageHints.hints(for: database).map(\.command), ["credvalet://blog/db"])

        // A key the proxy sends keeps its line when it is not handed over.
        let stripe = try vault.settled { [changes] in try await $0.edit(try Ref("myapp/stripe"), changes) }
        let commands = UsageHints.hints(for: stripe).map(\.command)
        XCTAssertTrue(commands.contains("credvalet run --with myapp/stripe -- <command>"), "\(commands)")
        XCTAssertTrue(commands.contains("credvalet http myapp/stripe GET https://api.stripe.com/..."))
    }

    func testExampleAddresses() {
        XCTAssertEqual(UsageHints.exampleURL(forHost: "api.stripe.com"), "https://api.stripe.com/...")
        XCTAssertEqual(UsageHints.exampleURL(forHost: "*.supabase.co"), "https://<name>.supabase.co/...")
        XCTAssertEqual(UsageHints.exampleURL(forHost: "http://localhost:3000"), "http://localhost:3000/...")
        XCTAssertEqual(UsageHints.exampleURL(forHost: "example.com:8443"), "https://example.com:8443/...")
    }
}
