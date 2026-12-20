import XCTest
import CredValetCore
@testable import CredValetDaemon

/// A value that can be found by trying, in a record whose secret is sent
/// in requests: the person who stores it is told, and nobody else is. To
/// an agent the length of a secret is unknown, and what it is told when
/// it stores, looks up or asks about a record must not change that.
final class WeakValueTests: XCTestCase {
    private var harness: Harness!
    private var tool: CommandLineTool!
    /// Ten characters.
    private let weak = "hunter2-pw"
    /// Fifteen digits.
    private let digits = "493817265093817"
    private let strong = "sk-test-FAKE-0123456789abcdef"
    private let host = "api.example.com"

    override func setUpWithError() throws {
        harness = try Harness()
        let scratch = harness.home.appendingPathComponent("scratch")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        tool = CommandLineTool(vault: harness.home, directory: scratch)
    }

    override func tearDown() {
        harness?.stop()
    }

    /// The line of a prompt that says the value can be guessed.
    private func note(in request: ApprovalRequest?) -> String? {
        request?.details.first { $0.contains("short enough to be guessed") }
    }

    // MARK: The person is told

    func testThePromptForANewRecordSaysItsValueCanBeGuessed() throws {
        try harness.add("demo/weak", secret: weak, hosts: [host], auth: .bearer)
        let line = try XCTUnwrap(note(in: harness.approver.requests.last), "\(harness.approver.requests.last?.details ?? [])")
        // What it is, why it matters, and what does not have the problem.
        XCTAssertTrue(line.contains("short enough to be guessed"), line)
        XCTAssertTrue(line.contains("test guesses"), line)
        XCTAssertTrue(line.contains("long random key"), line)
        XCTAssertFalse(line.contains(weak), line)
        XCTAssertFalse(line.contains("10"), "the line gives the length away: \(line)")

        // Digits only are few to try through, also when there are more of them.
        try harness.add("demo/digits", secret: digits, hosts: [host], auth: .bearer)
        XCTAssertNotNil(note(in: harness.approver.requests.last))

        // A key as services hand them out is not mentioned.
        try harness.add("demo/strong", secret: strong, hosts: [host], auth: .bearer)
        XCTAssertNil(note(in: harness.approver.requests.last))
    }

    func testAValueThatIsNotSentInRequestsIsNotMentioned() throws {
        // No hosts: the value is handed to programs, which hold it then.
        // There is nothing to guess through.
        try harness.add("demo/handed", secret: weak)
        XCTAssertNil(note(in: harness.approver.requests.last))
    }

    func testThePromptForANewValueSaysItToo() throws {
        try harness.add("demo/key", secret: strong, hosts: [host], auth: .bearer)
        _ = try harness.call(SetSecret(ref: try Ref("demo/key"), secret: SecretInput(value: Data(weak.utf8))))
        let prompt = try XCTUnwrap(harness.approver.requests.last)
        XCTAssertEqual(prompt.action, "set 'key' of demo/key")
        XCTAssertNotNil(note(in: prompt), "\(prompt.details)")

        _ = try harness.call(SetSecret(ref: try Ref("demo/key"), secret: SecretInput(value: Data(strong.utf8))))
        XCTAssertNil(note(in: harness.approver.requests.last))

        try harness.add("demo/handed", secret: strong)
        _ = try harness.call(SetSecret(ref: try Ref("demo/handed"), secret: SecretInput(value: Data(weak.utf8))))
        XCTAssertNil(note(in: harness.approver.requests.last))
    }

    /// With `--ask` the value is typed after the prompt has come up, so
    /// the daemon has nothing to say about it in the prompt's lines. It
    /// says that the value will be sent, and whoever shows the prompt
    /// looks at what is typed.
    func testAValueThePersonTypesIsLookedAtWhereItIsTyped() throws {
        let (weak, strong, host) = (self.weak, self.strong, self.host)
        harness.approver.type { _ in Data(weak.utf8) }
        _ = try harness.call(Add(
            record: RecordDraft(ref: try Ref("demo/typed"), hosts: [host], auth: .bearer),
            secrets: [SecretInput(source: .prompt)]))
        var prompt = try XCTUnwrap(harness.approver.prompts.last)
        XCTAssertTrue(prompt.sentInRequests)
        XCTAssertEqual(prompt.note(about: Data(weak.utf8)), GuessableValue.note)
        XCTAssertEqual(prompt.note(about: Data(digits.utf8)), GuessableValue.note)
        XCTAssertNil(prompt.note(about: Data(strong.utf8)))
        XCTAssertFalse(prompt.details.contains { $0.contains("guessed") })

        // Replacing a value the same way.
        _ = try harness.call(SetSecret(ref: try Ref("demo/typed"), secret: SecretInput(source: .prompt)))
        prompt = try XCTUnwrap(harness.approver.prompts.last)
        XCTAssertTrue(prompt.sentInRequests)

        // A value that is not sent anywhere is not looked at.
        _ = try harness.call(Add(record: RecordDraft(ref: try Ref("demo/kept")), secrets: [SecretInput(source: .prompt)]))
        prompt = try XCTUnwrap(harness.approver.prompts.last)
        XCTAssertFalse(prompt.sentInRequests)
        XCTAssertNil(prompt.note(about: Data(weak.utf8)))

        // Nobody but the person at the prompt heard of it: the log has
        // the changes and nothing about the values.
        let entries = try harness.call(ReadAudit(limit: 50)).entries
        XCTAssertFalse(entries.contains { ($0.detail ?? "").contains("guess") || ($0.target ?? "").contains("guess") })
    }

    func testAnImportNamesTheValuesThatCanBeGuessed() throws {
        func item(_ ref: String, _ value: String, hosts: [String]?) throws -> Add {
            Add(
                record: RecordDraft(ref: try Ref(ref), hosts: hosts, auth: hosts == nil ? nil : .bearer),
                secrets: [SecretInput(value: Data(value.utf8))])
        }
        _ = try harness.call(ImportRecords(items: [
            try item("demo/a", weak, hosts: [host]),
            try item("demo/b", strong, hosts: [host]),
            try item("demo/c", digits, hosts: [host]),
            try item("demo/d", weak, hosts: nil),
        ]))
        let line = try XCTUnwrap(note(in: harness.approver.requests.last), "\(harness.approver.requests.last?.details ?? [])")
        XCTAssertTrue(line.contains("demo/a"), line)
        XCTAssertTrue(line.contains("demo/c"), line)
        XCTAssertFalse(line.contains("demo/b"), line)
        XCTAssertFalse(line.contains("demo/d"), line)
    }

    func testGivingAHostToAWeakValueSaysItToo() throws {
        // Stored without hosts, where nothing is said. The day it gets a
        // host is the day it starts being sent.
        try harness.add("demo/later", secret: weak)
        var changes = RecordChanges()
        changes.hosts = [host]
        changes.auth = .some(.bearer)
        _ = try harness.call(Edit(ref: try Ref("demo/later"), changes: changes))
        XCTAssertNotNil(note(in: harness.approver.requests.last), "\(harness.approver.requests.last?.details ?? [])")

        try harness.add("demo/fine", secret: strong)
        _ = try harness.call(Edit(ref: try Ref("demo/fine"), changes: changes))
        XCTAssertNil(note(in: harness.approver.requests.last))
    }

    func testTheOwnerAtATerminalIsToldThere() throws {
        func add(_ ref: String, _ value: String, _ more: [String]) throws -> String {
            let terminal = try PseudoTerminal()
            let pid = try terminal.start(
                [CommandLineTool.path, "add", ref] + more,
                environment: tool.environment.merging(["TERM": "xterm-256color"]) { $1 })
            XCTAssertTrue(terminal.wait(for: "(hidden"), terminal.screen)
            let end = Date().addingTimeInterval(10)
            while terminal.showsWhatIsTyped, Date() < end { Thread.sleep(forTimeInterval: 0.01) }
            terminal.send(value + "\r")
            XCTAssertEqual(terminal.end(of: pid), .exited(0), terminal.screen)
            return terminal.screen
        }
        let sent = ["--host", host, "--auth", "bearer"]
        let told = try add("demo/weak", weak, sent)
        XCTAssertTrue(told.contains("short enough to be guessed"), told)
        XCTAssertTrue(told.contains("long random key"), told)
        XCTAssertFalse(told.contains(weak), told)

        XCTAssertFalse(try add("demo/strong", strong, sent).contains("guessed"))
        XCTAssertFalse(try add("demo/handed", weak, []).contains("guessed"))

        // Replacing a value, the same.
        let terminal = try PseudoTerminal()
        let pid = try terminal.start(
            [CommandLineTool.path, "set", "demo/strong"],
            environment: tool.environment.merging(["TERM": "xterm-256color"]) { $1 })
        XCTAssertTrue(terminal.wait(for: "(hidden"), terminal.screen)
        let end = Date().addingTimeInterval(10)
        while terminal.showsWhatIsTyped, Date() < end { Thread.sleep(forTimeInterval: 0.01) }
        terminal.send(digits + "\r")
        XCTAssertEqual(terminal.end(of: pid), .exited(0), terminal.screen)
        XCTAssertTrue(terminal.screen.contains("short enough to be guessed"), terminal.screen)
    }

    // MARK: An agent is not

    /// A reply as a client reads it, without what differs between any two
    /// vaults: times, the ids of records, and the marks of the log's chain.
    private func shape<T: Encodable>(_ value: T) throws -> String {
        func scrub(_ any: Any) -> Any {
            if let object = any as? [String: Any] {
                var result: [String: Any] = [:]
                for (key, value) in object {
                    result[key] = ["createdAt", "updatedAt", "time", "mac", "sequence", "ids"].contains(key) ? "-" : scrub(value)
                }
                return result
            }
            if let list = any as? [Any] { return list.map(scrub) }
            return any
        }
        let object = try JSONSerialization.jsonObject(with: try CredValetJSON.encode(value), options: [.fragmentsAllowed])
        return String(
            decoding: try JSONSerialization.data(withJSONObject: scrub(object), options: [.sortedKeys, .fragmentsAllowed]),
            as: UTF8.self)
    }

    /// What a client gets back, as text: the reply, or the error.
    private func answer<Op: Request>(_ operation: Op, from harness: Harness) -> String where Op.Reply: Encodable {
        do {
            return try shape(try harness.call(operation))
        } catch let error as CredValetError {
            return "error \(error.code): \(error.message)"
        } catch {
            return "error: \(error)"
        }
    }

    func testAnAgentsAnswersAreTheSameForAWeakAndAStrongValue() throws {
        let other = try Harness()
        defer { other.stop() }
        let ref = try Ref("demo/key")
        // The same requests to two vaults. In one every value is weak, in
        // the other none is.
        var answers: [[String]] = []
        for (harness, value, next) in [(self.harness!, weak, digits), (other, strong, strong + "-2")] {
            var seen: [String] = []
            func say<Op: Request>(_ operation: Op) where Op.Reply: Encodable { seen.append(answer(operation, from: harness)) }
            let draft = RecordDraft(ref: ref, hosts: [host], auth: .bearer)

            say(Add(record: draft, secrets: [SecretInput(value: Data(value.utf8))]))
            // The same again is refused, in the same words.
            say(Add(record: draft, secrets: [SecretInput(value: Data(value.utf8))]))
            say(SetSecret(ref: ref, secret: SecretInput(value: Data(next.utf8))))
            say(Describe(ref: ref))
            say(Find(query: "demo"))
            say(Check(ref: ref, use: .http, method: "GET", url: "https://\(host)/v1/x"))
            say(Check(ref: ref, use: .proxy))
            say(ImportRecords(items: [
                Add(record: RecordDraft(ref: try Ref("demo/imported"), hosts: [host], auth: .bearer),
                    secrets: [SecretInput(value: Data(value.utf8))]),
            ]))
            var changes = RecordChanges()
            changes.hosts = [host, "other.example.com"]
            say(Edit(ref: ref, changes: changes))
            // A person who says no: what the requester hears does not
            // depend on what the prompt said.
            harness.approver.denyAll()
            say(Add(record: RecordDraft(ref: try Ref("demo/refused"), hosts: [host], auth: .bearer),
                    secrets: [SecretInput(value: Data(value.utf8))]))
            say(SetSecret(ref: ref, secret: SecretInput(value: Data(value.utf8))))
            harness.approver.approveAll()
            // The log, which every client can read.
            say(ReadAudit(limit: 500))
            answers.append(seen)
        }
        XCTAssertEqual(answers[0].count, answers[1].count)
        for (weak, strong) in zip(answers[0], answers[1]) {
            XCTAssertEqual(weak, strong)
            XCTAssertFalse(weak.contains("guess"), weak)
        }
    }

    /// A record with as many lines in its prompt as a client likes: every
    /// field is one.
    private func draft(_ ref: String, fields count: Int) throws -> RecordDraft {
        var fields: [String: String] = [:]
        for number in 0..<count { fields[String(format: "f%02d", number)] = "v" }
        return RecordDraft(ref: try Ref(ref), fields: fields, hosts: [host], auth: .bearer)
    }

    func testWhetherAPromptFitsDoesNotDependOnTheValue() throws {
        // A prompt that cannot be shown in full is refused, and the
        // requester is told. With a line that is there for a weak value
        // only, the refusal would say which kind it was.
        var fits: [Int: [Bool]] = [:]
        for count in 20...30 {
            for (index, value) in [weak, strong].enumerated() {
                let add = Add(
                    record: try draft("demo/n\(count)-\(index)", fields: count),
                    secrets: [SecretInput(value: Data(value.utf8))])
                let reply = answer(add, from: harness)
                fits[count, default: []].append(!reply.hasPrefix("error"))
            }
        }
        for (count, outcomes) in fits.sorted(by: { $0.key < $1.key }) {
            XCTAssertEqual(outcomes[0], outcomes[1], "\(count) fields: weak \(outcomes[0]), strong \(outcomes[1])")
        }
        // The test is about the edge: some of these fit and some do not.
        XCTAssertTrue(fits.values.contains { $0[0] } && fits.values.contains { !$0[0] })
        // And a weak value that fits was shown with its line.
        XCTAssertTrue(harness.approver.requests.contains { note(in: $0) != nil })
        // Whatever was asked about was shown whole.
        for request in harness.approver.requests {
            XCTAssertLessThanOrEqual(request.details.count, Daemon.maximumPromptDetails)
        }
    }

    func testTheCommandLineSaysTheSameForAWeakAndAStrongValue() throws {
        let other = try Harness()
        defer { other.stop() }
        let scratch = other.home.appendingPathComponent("scratch")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        let otherTool = CommandLineTool(vault: other.home, directory: scratch)

        /// Times differ between any two runs. Nothing else is taken out:
        /// a count of characters would show here.
        func scrub(_ text: String) -> String {
            text.replacingOccurrences(
                of: #"\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?Z?)?"#, with: "<time>", options: .regularExpression)
                // Every run of the command is a process of its own.
                .replacingOccurrences(of: #"\(pid \d+\)"#, with: "(pid)", options: .regularExpression)
        }
        var outputs: [[String]] = []
        for (tool, value, next) in [(self.tool!, weak, digits), (otherTool, strong, strong + "-2")] {
            var seen: [String] = []
            func say(_ arguments: [String], input: String? = nil) throws {
                let result = try tool.run(arguments, input: input)
                seen.append("\(arguments.joined(separator: " ")) -> \(result.status)\n\(scrub(result.output))\n\(scrub(result.error))")
            }
            // Not at a terminal, as an agent runs it.
            try say(["add", "demo/key", "--host", host, "--auth", "bearer", "--stdin"], input: value)
            try say(["add", "demo/json", "--host", host, "--auth", "bearer", "--stdin", "--json"], input: value)
            try say(["add", "demo/key", "--host", host, "--auth", "bearer", "--stdin"], input: value)
            try say(["set", "demo/key", "--stdin"], input: next)
            try say(["set", "demo/json", "--stdin", "--json"], input: next)
            try say(["show", "demo/key"])
            try say(["show", "demo/key", "--json"])
            try say(["find", "demo"])
            try say(["find", "demo", "--json"])
            try say(["check", "demo/key", "--url", "https://\(host)/v1/x"])
            try say(["review"])
            try say(["review", "--json"])
            try say(["audit", "show"])
            outputs.append(seen)
        }
        XCTAssertEqual(outputs[0].count, outputs[1].count)
        for (weak, strong) in zip(outputs[0], outputs[1]) {
            XCTAssertEqual(weak, strong)
            XCTAssertFalse(weak.contains("guess"), weak)
        }
    }
}
