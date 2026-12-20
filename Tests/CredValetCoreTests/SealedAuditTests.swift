import XCTest
@testable import CredValetCore

/// An entry about a record that is closed to agents, as the log keeps it.
///
/// The log is a file any program running as the person can read. So the
/// name of such a record, and what was done to it, are sealed in the file,
/// and what is left readable says only that something was logged: when, what
/// kind of thing, how it ended and who did it. The chain goes over the
/// sealed entry as it goes over any other.
final class SealedAuditTests: XCTestCase {
    private let closedName = "vault/root-password"
    private let target = "change the record vault/root-password"
    private let detail = "title: (none) → The one that opens everything"

    private func makeLog(_ directory: URL, key: MasterKey) throws -> AuditLog {
        try AuditLog(
            file: directory.appendingPathComponent("audit.jsonl"),
            headFile: directory.appendingPathComponent("audit.head"), masterKey: key)
    }

    private func open(_ operation: String, _ ref: String = "demo/anthropic") -> AuditEntry {
        AuditEntry(
            requester: "test-agent (pid 42)", processID: 42, operation: operation, records: [ref],
            target: "GET https://api.example.com/v1", outcome: .allowed)
    }

    private func closed(
        _ operation: String, _ outcome: AuditEntry.Outcome = .changed, time: String? = nil
    ) -> AuditEntry {
        AuditEntry(
            time: time ?? Timestamp.string(from: Date()), requester: "credvalet-app (pid 7)", processID: 7,
            operation: operation, records: [closedName], target: target, outcome: outcome, detail: detail,
            ids: [UUID(uuidString: "5F0C2B9E-58A6-4C54-9B1D-0A8C0E6F3D11")!])
    }

    private func lines(_ directory: URL) throws -> [String] {
        try String(contentsOf: directory.appendingPathComponent("audit.jsonl"), encoding: .utf8)
            .split(separator: "\n").map(String.init)
    }

    private func write(_ lines: [String], to directory: URL) throws {
        try (lines.joined(separator: "\n") + "\n")
            .write(to: directory.appendingPathComponent("audit.jsonl"), atomically: true, encoding: .utf8)
    }

    // MARK: What is in the file

    func testTheFileHoldsNoNameTargetOrDetailOfAClosedEntry() throws {
        let directory = makeScratchDirectory(self)
        let log = try makeLog(directory, key: .generate())
        try log.append(open("http"))
        let written = try log.append(closed("edit"), closed: true)
        try log.append(open("run"))

        // What comes back from writing is the entry as it reads.
        XCTAssertEqual(written.records, [closedName])
        XCTAssertEqual(written.detail, detail)
        XCTAssertNotNil(written.sealed)

        for file in ["audit.jsonl", "audit.head"] {
            let bytes = try Data(contentsOf: directory.appendingPathComponent(file))
            for needle in [
                closedName, "root-password", target, detail, "opens everything", "5F0C2B9E", "5f0c2b9e",
                Data(closedName.utf8).base64EncodedString(), Data(closedName.utf8).hexString,
            ] {
                XCTAssertNil(bytes.range(of: Data(needle.utf8)), "\(file) holds '\(needle)'")
            }
        }
        // The entries that are nobody's secret are as they always were.
        XCTAssertTrue(try lines(directory)[0].contains("\"records\":[\"demo/anthropic\"]"))
        XCTAssertFalse(try lines(directory)[0].contains("sealed"))
    }

    func testWhenWhatHowAndWhoStayReadable() throws {
        let directory = makeScratchDirectory(self)
        let log = try makeLog(directory, key: .generate())
        let written = try log.append(closed("reveal", .approved, time: "2026-12-20T09:30:00.000Z"), closed: true)

        let line = try XCTUnwrap(try lines(directory).first)
        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any])
        XCTAssertEqual(object["time"] as? String, "2026-12-20T09:30:00.000Z")
        XCTAssertEqual(object["operation"] as? String, "reveal")
        XCTAssertEqual(object["outcome"] as? String, "approved")
        XCTAssertEqual(object["requester"] as? String, "credvalet-app (pid 7)")
        XCTAssertEqual(object["processID"] as? Int, 7)
        XCTAssertEqual(object["sequence"] as? Int, 1)
        XCTAssertEqual(object["mac"] as? String, written.mac)
        // And nothing else is there but the sealed part.
        XCTAssertEqual(object["records"] as? [String], [])
        XCTAssertEqual(
            Set(object.keys), ["time", "operation", "outcome", "requester", "processID", "sequence", "mac", "records", "sealed"])
    }

    /// A name of four characters and one of a hundred seal to the same
    /// length, so the file does not say how long a closed record's name is.
    func testTheLengthOfWhatIsSealedDoesNotShow() throws {
        let directory = makeScratchDirectory(self)
        let log = try makeLog(directory, key: .generate())
        var short = closed("reveal", .approved, time: "2026-12-20T09:30:00.000Z")
        short.records = ["a/b"]
        short.target = nil
        short.detail = nil
        var long = short
        long.records = ["vault/" + String(repeating: "a-long-name/", count: 9) + "end"]
        long.detail = "field password"
        try log.append(short, closed: true)
        try log.append(long, closed: true)

        let written = try lines(directory)
        XCTAssertEqual(written[0].utf8.count, written[1].utf8.count)
        // The same entry sealed twice does not read the same either.
        try log.append(short, closed: true)
        func sealed(_ line: String) throws -> String {
            try XCTUnwrap(try CredValetJSON.decode(AuditEntry.self, from: Data(line.utf8)).sealed)
        }
        XCTAssertNotEqual(try sealed(try lines(directory)[0]), try sealed(try lines(directory)[2]))
    }

    // MARK: Reading

    func testEverythingThatReadsEntriesReadsSealedOnes() throws {
        let directory = makeScratchDirectory(self)
        let key = MasterKey.generate()
        let log = try makeLog(directory, key: key)
        try log.append(open("http"))
        try log.append(closed("add"), closed: true)
        try log.append(closed("reveal", .approved, time: "2026-10-09T08:00:00.000Z"), closed: true)
        try log.append(closed("copy", .denied, time: "2026-11-09T08:00:00.000Z"), closed: true)
        try log.append(open("run", "demo/openai"))

        // A daemon that starts later reads them as well as the one that
        // wrote them.
        for reader in [log, try makeLog(directory, key: key)] {
            let entries = try reader.entries()
            XCTAssertEqual(entries.map(\.operation), ["http", "add", "reveal", "copy", "run"])
            XCTAssertEqual(entries.map(\.sequence), [1, 2, 3, 4, 5])
            XCTAssertEqual(entries.map(\.records), [["demo/anthropic"], [closedName], [closedName], [closedName], ["demo/openai"]])
            XCTAssertEqual(entries[1].target, target)
            XCTAssertEqual(entries[1].detail, detail)
            XCTAssertEqual(entries[1].ids, closed("add").ids)
            XCTAssertEqual(entries.map { $0.sealed != nil }, [false, true, true, true, false])

            XCTAssertEqual(try reader.entries(matching: closedName).map(\.operation), ["add", "reveal", "copy"])
            XCTAssertEqual(try reader.entries(limit: 2, matching: closedName).map(\.operation), ["reveal", "copy"])
            XCTAssertEqual(try reader.entries(matching: "demo/openai").map(\.operation), ["run"])
            // The use that was let through counts, the one that was refused
            // does not.
            XCTAssertEqual(reader.lastUses()[closedName], Timestamp.date(from: "2026-10-09T08:00:00.000Z"))
        }
    }

    func testAnotherKeyOpensNothing() throws {
        let directory = makeScratchDirectory(self)
        try makeLog(directory, key: .generate()).append(closed("add"), closed: true)
        let other = try makeLog(directory, key: .generate())
        let entries = try other.entries()
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(entries[0].records, [])
        XCTAssertNil(entries[0].target)
        XCTAssertNotNil(entries[0].sealed, "an entry that cannot be opened still counts as a closed one")
        XCTAssertEqual(entries[0].detail, AuditLog.cannotBeOpened)
        XCTAssertTrue(try other.entries(matching: closedName).isEmpty)
        XCTAssertEqual(other.lastUses(), [:])
    }

    // MARK: The chain

    func testPlainAndSealedEntriesVerifyTogether() throws {
        let directory = makeScratchDirectory(self)
        let key = MasterKey.generate()
        let log = try makeLog(directory, key: key)
        try log.append(open("http"))
        try log.append(closed("add"), closed: true)
        try log.append(open("run"))
        try log.append(closed("reveal", .approved), closed: true)
        XCTAssertEqual(log.verify(), AuditVerification(intact: true, entries: 4))

        // A daemon that starts on a log whose last entry is sealed goes on
        // from it.
        let reopened = try makeLog(directory, key: key)
        XCTAssertNil(reopened.damageFound)
        XCTAssertEqual(try reopened.append(open("http")).sequence, 5)
        XCTAssertEqual(try reopened.append(closed("copy", .approved), closed: true).sequence, 6)
        XCTAssertEqual(reopened.verify(), AuditVerification(intact: true, entries: 6))
        XCTAssertEqual(try makeLog(directory, key: key).verify(), AuditVerification(intact: true, entries: 6))
    }

    /// The entry is written before its head. That holds for a sealed one
    /// as for any other: a daemon that stopped between the two finds an
    /// entry of its own.
    func testASealedEntryWhoseHeadWasNotWrittenIsStillTheLogsOwn() throws {
        let directory = makeScratchDirectory(self)
        let key = MasterKey.generate()
        let head = directory.appendingPathComponent("audit.head")
        let log = try makeLog(directory, key: key)
        try log.append(open("http"))
        let headOfOne = try Data(contentsOf: head)
        try log.append(closed("add"), closed: true)
        try headOfOne.write(to: head)

        let reopened = try makeLog(directory, key: key)
        XCTAssertNil(reopened.damageFound)
        XCTAssertEqual(reopened.verify(), AuditVerification(intact: true, entries: 2))
    }

    func testASealedEntryThatWasAlteredIsFound() throws {
        let key = MasterKey.generate()
        func damaged(_ change: (inout [String]) throws -> Void) throws -> (AuditLog, URL) {
            let directory = makeScratchDirectory(self)
            let log = try makeLog(directory, key: key)
            try log.append(open("http"))
            try log.append(closed("add"), closed: true)
            try log.append(closed("reveal", .approved), closed: true)
            try log.append(open("run"))
            XCTAssertTrue(log.verify().intact)
            var written = try lines(directory)
            try change(&written)
            try write(written, to: directory)
            return (log, directory)
        }
        func sealedPart(_ line: String) throws -> String {
            try XCTUnwrap(try CredValetJSON.decode(AuditEntry.self, from: Data(line.utf8)).sealed)
        }

        // One character of what is sealed.
        var (log, _) = try damaged { lines in
            let part = try sealedPart(lines[1])
            let other = part.hasPrefix("A") ? "B" + part.dropFirst() : "A" + part.dropFirst()
            lines[1] = lines[1].replacingOccurrences(of: part, with: other)
        }
        var result = log.verify()
        XCTAssertFalse(result.intact)
        XCTAssertEqual(result.firstBadLine, 2)
        XCTAssertEqual(result.entries, 1)
        // It is still listed, as an entry that says nothing.
        var entries = try log.entries()
        XCTAssertEqual(entries.map(\.operation), ["http", "add", "reveal", "run"])
        XCTAssertEqual(entries[1].records, [])
        XCTAssertEqual(entries[1].detail, AuditLog.cannotBeOpened)
        XCTAssertEqual(entries[2].records, [closedName])

        // What stands in the open next to it.
        (log, _) = try damaged { lines in
            lines[2] = lines[2].replacingOccurrences(of: "\"approved\"", with: "\"denied\"")
        }
        result = log.verify()
        XCTAssertFalse(result.intact)
        XCTAssertEqual(result.firstBadLine, 3)

        // The sealed part of one entry in the place of another's. Each is
        // sealed for its own entry, so it does not open there, whatever
        // the chain says.
        (log, _) = try damaged { lines in
            let (second, third) = (try sealedPart(lines[1]), try sealedPart(lines[2]))
            lines[2] = lines[2].replacingOccurrences(of: third, with: second)
        }
        XCTAssertEqual(log.verify().firstBadLine, 3)
        entries = try log.entries()
        XCTAssertEqual(entries[1].records, [closedName])
        XCTAssertEqual(entries[2].records, [])
        XCTAssertEqual(entries[2].detail, AuditLog.cannotBeOpened)

        // The sealed part taken away, to make the entry look like one
        // that names nothing.
        (log, _) = try damaged { lines in
            lines[1] = lines[1].replacingOccurrences(of: ",\"sealed\":\"\(try sealedPart(lines[1]))\"", with: "")
            XCTAssertFalse(lines[1].contains("sealed"))
        }
        XCTAssertEqual(log.verify().firstBadLine, 2)

        // A sealed entry removed.
        (log, _) = try damaged { lines in lines.remove(at: 1) }
        XCTAssertEqual(log.verify().firstBadLine, 2)
    }

    /// A line somebody added is not taken at its word for a last use, and
    /// neither is what follows a sealed entry that was changed.
    func testLastUsesStopAtASealedEntryThatDoesNotCheckOut() throws {
        let directory = makeScratchDirectory(self)
        let log = try makeLog(directory, key: .generate())
        var first = open("http", "a/one")
        first.time = "2026-10-01T08:00:00.000Z"
        try log.append(first)
        try log.append(closed("reveal", .approved, time: "2026-10-02T08:00:00.000Z"), closed: true)
        var last = open("http", "a/two")
        last.time = "2026-10-03T08:00:00.000Z"
        try log.append(last)
        XCTAssertEqual(Set(log.lastUses().keys), ["a/one", closedName, "a/two"])

        var written = try lines(directory)
        written[1] = written[1].replacingOccurrences(of: "\"approved\"", with: "\"allowed\"")
        try write(written, to: directory)
        XCTAssertEqual(Set(log.lastUses().keys), ["a/one"])
    }

    // MARK: A log from before

    /// What the build before this one wrote, with the key it was written
    /// under: two records added, one of them closed to agents, a change,
    /// a command and a removal. Nothing in it is sealed.
    private func logFromBefore() throws -> (directory: URL, key: MasterKey) {
        let directory = makeScratchDirectory(self)
        try Data(OldLog.lines.utf8).write(to: directory.appendingPathComponent("audit.jsonl"))
        try Data(OldLog.head.utf8).write(to: directory.appendingPathComponent("audit.head"))
        let key = try MasterKey(rawRepresentation: try XCTUnwrap(Data(hexString: OldLog.key)))
        return (directory, key)
    }

    func testALogWrittenBeforeVerifiesAsBefore() throws {
        let (directory, key) = try logFromBefore()
        let log = try makeLog(directory, key: key)
        XCTAssertNil(log.damageFound)
        XCTAssertEqual(log.verify(), AuditVerification(intact: true, entries: OldLog.count))
        let entries = try log.entries()
        XCTAssertEqual(entries.map(\.operation), OldLog.operations)
        XCTAssertTrue(entries.allSatisfy { $0.sealed == nil && $0.ids == nil })
        XCTAssertEqual(try log.entries(matching: OldLog.closedName).map(\.operation), ["add", "edit"])
        // Opening it and reading it did not change a byte of it.
        XCTAssertEqual(try String(contentsOf: directory.appendingPathComponent("audit.jsonl"), encoding: .utf8), OldLog.lines)
    }

    func testOldNewAndSealedEntriesVerifyTogether() throws {
        let (directory, key) = try logFromBefore()
        let log = try makeLog(directory, key: key)
        var known = open("http")
        known.ids = [UUID()]
        try log.append(known)
        try log.append(closed("reveal", .approved), closed: true)
        try log.append(open("run"))
        XCTAssertEqual(log.verify(), AuditVerification(intact: true, entries: OldLog.count + 3))

        // What was there is still there, byte for byte, in front of what
        // was added.
        let text = try String(contentsOf: directory.appendingPathComponent("audit.jsonl"), encoding: .utf8)
        XCTAssertTrue(text.hasPrefix(OldLog.lines))
        let reopened = try makeLog(directory, key: key)
        XCTAssertNil(reopened.damageFound)
        XCTAssertEqual(reopened.verify(), AuditVerification(intact: true, entries: OldLog.count + 3))
        XCTAssertEqual(try reopened.entries().suffix(3).map(\.records), [["demo/anthropic"], [closedName], ["demo/anthropic"]])

        // And a change to any of the three kinds is found where it is.
        var written = try lines(directory)
        written[1] = written[1].replacingOccurrences(of: "\"changed\"", with: "\"denied\"")
        try write(written, to: directory)
        XCTAssertEqual(reopened.verify().firstBadLine, 2)
    }

    // MARK: An older build

    /// An entry as the build before this one knows it.
    private struct EarlierEntry: Codable {
        var sequence: Int
        var time: String
        var requester: String
        var processID: Int32?
        var operation: String
        var records: [String]
        var target: String?
        var outcome: AuditEntry.Outcome
        var detail: String?
        var mac: String?
    }

    /// An older build reads a sealed entry as one that names nothing, and
    /// does not vouch for it: what it would check the MAC against leaves
    /// out the part it does not know. The same goes for a new entry that
    /// is not sealed, which carries the ids of its records.
    func testWhatAnOlderBuildMakesOfTheNewEntries() throws {
        let directory = makeScratchDirectory(self)
        let log = try makeLog(directory, key: .generate())
        var known = open("http")
        known.ids = [UUID()]
        try log.append(known)
        try log.append(closed("reveal", .approved), closed: true)
        try log.append(open("run"))

        let written = try lines(directory)
        let earlier = try written.map { try CredValetJSON.decode(EarlierEntry.self, from: Data($0.utf8)) }
        XCTAssertEqual(earlier.map(\.operation), ["http", "reveal", "run"])
        XCTAssertEqual(earlier.map(\.records), [["demo/anthropic"], [], ["demo/anthropic"]])
        XCTAssertNil(earlier[1].target)
        XCTAssertNil(earlier[1].detail)
        // It writes each back without what it does not know, which is not
        // what was authenticated. An entry with nothing new in it is.
        let again = try earlier.map { String(decoding: try CredValetJSON.encode($0), as: UTF8.self) }
        XCTAssertNotEqual(again[0], written[0])
        XCTAssertNotEqual(again[1], written[1])
        XCTAssertEqual(again[2], written[2])
    }

    // MARK: What someone is shown who may not see all of it

    func testAViewLeavesOutAndCountsAsIfNothingWereThere() throws {
        let directory = makeScratchDirectory(self)
        let log = try makeLog(directory, key: .generate())
        let secondID = UUID()
        try log.append(open("op1"))
        try log.append(closed("add"), closed: true)
        var second = open("op2", "demo/openai")
        second.ids = [secondID]
        try log.append(second)
        try log.append(closed("reveal", .approved), closed: true)
        try log.append(open("op3"))
        try log.append(closed("copy", .approved), closed: true)

        var view = log.view(limit: 100, matching: nil) { _ in false }
        XCTAssertEqual(view.entries.map(\.operation), ["op1", "op2", "op3"])
        XCTAssertEqual(view.entries.map(\.sequence), [1, 2, 3])
        XCTAssertTrue(view.entries.allSatisfy { $0.mac == nil && $0.sealed == nil })
        XCTAssertEqual(view.count, 3)

        // The newest, and they keep the numbers they have in the whole.
        view = log.view(limit: 2, matching: nil) { _ in false }
        XCTAssertEqual(view.entries.map(\.operation), ["op2", "op3"])
        XCTAssertEqual(view.entries.map(\.sequence), [2, 3])
        XCTAssertEqual(view.count, 3)

        view = log.view(limit: 100, matching: "demo/anthropic") { _ in false }
        XCTAssertEqual(view.entries.map(\.sequence), [1, 3])
        XCTAssertTrue(log.view(limit: 100, matching: closedName) { _ in false }.entries.isEmpty)

        // Whoever asks can have more left out, and is never handed a
        // sealed entry to decide about.
        view = log.view(limit: 100, matching: nil) { entry in
            XCTAssertNil(entry.sealed)
            return entry.ids?.contains(secondID) == true
        }
        XCTAssertEqual(view.entries.map(\.operation), ["op1", "op3"])
        XCTAssertEqual(view.entries.map(\.sequence), [1, 2])

        // Counted over the first lines only, for a log that checks out no
        // further than that.
        XCTAssertEqual(log.view(limit: 100, matching: nil, upTo: 3) { _ in false }.count, 2)
        XCTAssertEqual(log.view(limit: 100, matching: nil, upTo: 0) { _ in false }.count, 0)
    }

    func testWhatIsWrongIsSaidWithoutTheNumbersOfTheFile() throws {
        let directory = makeScratchDirectory(self)
        let log = try makeLog(directory, key: .generate())
        try log.append(open("op1"))
        try log.append(closed("add"), closed: true)
        try log.append(open("op2"))
        XCTAssertNil(log.examine().damage)
        XCTAssertEqual(log.examine().checked, 3)

        var written = try lines(directory)
        written[2] = written[2].replacingOccurrences(of: "\"op2\"", with: "\"xx2\"")
        try write(written, to: directory)
        let found = log.examine()
        XCTAssertEqual(found.checked, 2)
        let damage = try XCTUnwrap(found.damage)
        XCTAssertEqual(damage.line, 3)
        XCTAssertEqual(damage.description, "line 3 was changed, or the log was written with a different key")
        XCTAssertEqual(damage.withoutNumbers, "an entry was changed, or the log was written with a different key")
        XCTAssertEqual(log.verify().problem, damage.description)

        try write(Array(try lines(directory).prefix(1)), to: directory)
        let cut = try XCTUnwrap(log.examine().damage)
        XCTAssertNil(cut.line)
        XCTAssertEqual(cut.description, "the log has 1 entries but 3 were written: entries were removed from the end")
        XCTAssertEqual(cut.withoutNumbers, "entries were removed from the end of the log")
    }
}

/// A log written by the build before entries could be sealed, taken from a
/// throwaway vault with made-up secrets: `credvaletd --insecure-file-key
/// --approve all` in a temporary folder, and seven commands of `credvalet`.
/// The key is that folder's, and opens nothing else.
private enum OldLog {
    static let key = "ebb86bc097c531079dc3db2e58e0a1222634d7a18142edee88beeea2158adfe2"
    static let closedName = "vault/root-password"
    static let count = 7
    static let operations = ["add", "add", "edit", "run", "http", "add", "remove"]
    static let head = #"{"entries":7,"mac":"6eccc7226179ca138ede59272417a2a80c9ca2b7328348162b744afcda270686","tag":"70e1590b5528547aa7943a5d45bc9124a752504fc4d0c54798b88fcc7d21c412"}"#
    static let lines = [
        #"{"mac":"03538a6c895a322955a946eb36309e305ff3b8495fd182323cf333f2ccb99ee3","operation":"add","outcome":"changed","processID":38053,"records":["demo/anthropic"],"requester":"claude-code (pid 2282)","sequence":1,"time":"2026-12-20T09:07:03.337Z"}"#,
        #"{"mac":"4865af84bf17cd5df79ffef460b1c73429da2e37919b342bacbeac595b3efd7d","operation":"add","outcome":"changed","processID":38057,"records":["vault/root-password"],"requester":"claude-code (pid 2282)","sequence":2,"time":"2026-12-20T09:07:03.386Z"}"#,
        #"{"detail":"level: standard → offLimits","mac":"1ea087166daf7d37a15a3870ec0f84dff3c2188ea2605960fb9c514593f8562d","operation":"edit","outcome":"changed","processID":38058,"records":["vault/root-password"],"requester":"claude-code (pid 2282)","sequence":3,"time":"2026-12-20T09:07:03.419Z"}"#,
        #"{"mac":"c6d300f7d03a90ffc1f0ba2c7d2acc96e9ad2c07f06d6468222f337c8aafd9eb","operation":"run","outcome":"approved","processID":38060,"records":["demo/anthropic"],"requester":"claude-code (pid 2282)","sequence":4,"target":"/usr/bin/true","time":"2026-12-20T09:07:03.442Z"}"#,
        #"{"detail":"demo/anthropic may only be sent to api.anthropic.com, not to https://elsewhere.invalid","mac":"6e46084833dcc4f38b50044f011e14e75ce43cc6eca61f3fd9c98aac21a7f50f","operation":"http","outcome":"denied","processID":38063,"records":["demo/anthropic"],"requester":"claude-code (pid 2282)","sequence":5,"target":"GET https://elsewhere.invalid/x","time":"2026-12-20T09:07:03.475Z"}"#,
        #"{"mac":"6c2db33cb218f478381a09bc9bba2a040c5bf3eeddd9ebad90ffff7ee96aa12a","operation":"add","outcome":"changed","processID":38065,"records":["demo/old"],"requester":"claude-code (pid 2282)","sequence":6,"time":"2026-12-20T09:07:03.510Z"}"#,
        #"{"mac":"6eccc7226179ca138ede59272417a2a80c9ca2b7328348162b744afcda270686","operation":"remove","outcome":"changed","processID":38066,"records":["demo/old"],"requester":"claude-code (pid 2282)","sequence":7,"time":"2026-12-20T09:07:03.531Z"}"#,
    ].joined(separator: "\n") + "\n"
}
