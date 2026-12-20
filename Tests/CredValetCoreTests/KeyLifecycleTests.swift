import XCTest
@testable import CredValetCore

// The dates of a record: when its secret ends, when it was last put to
// work, and what there is to say about that.

private let utc = TimeZone(secondsFromGMT: 0) ?? .current

/// A moment given as `2026-12-20` or `2026-12-20T15:30:00Z`.
private func moment(_ text: String, file: StaticString = #filePath, line: UInt = #line) -> Date {
    guard let date = Timestamp.lenient(text, timeZone: utc) else {
        XCTFail("'\(text)' is not a date", file: file, line: line)
        return Date(timeIntervalSince1970: 0)
    }
    return date
}

private func info(
    _ ref: String = "app/key", kind: RecordKind = .apiKey, secret: Bool = true, created: String = "2026-12-01",
    expires: String? = nil, used: String? = nil
) throws -> RecordInfo {
    var fields: [Field] = []
    if secret {
        fields.append(Field(name: kind.primarySecretName, value: .secret(SealedSecret(salt: Data(), box: Data(), updatedAt: Date()))))
    }
    return RecordInfo(Record(
        ref: try Ref(ref), kind: kind, fields: fields, createdAt: moment(created), updatedAt: moment(created),
        expiresAt: expires.map { moment($0) }, lastUsedAt: used.map { moment($0) }))
}

final class KeyLifecycleTests: XCTestCase {
    private let now = moment("2026-12-20T12:00:00Z")
    private let lifecycle = Lifecycle.standard

    // MARK: What is worth saying

    func testMostRecordsHaveNothingSaidAboutThem() throws {
        XCTAssertEqual(lifecycle.notes(for: try info(), now: now), [])
        XCTAssertEqual(lifecycle.notes(for: try info(expires: "2027-06-01", used: "2026-12-19"), now: now), [])
    }

    func testADateThatHasPassedOrIsNear() throws {
        XCTAssertEqual(lifecycle.notes(for: try info(expires: "2026-12-10"), now: now), [.expired(moment("2026-12-10"))])
        // The moment itself counts as past.
        XCTAssertEqual(lifecycle.notes(for: try info(expires: "2026-12-20T12:00:00Z"), now: now), [.expired(now)])
        XCTAssertEqual(lifecycle.notes(for: try info(expires: "2027-01-01"), now: now), [.expiresSoon(moment("2027-01-01"))])
        // Thirty days is still soon, thirty-one is not.
        XCTAssertEqual(lifecycle.notes(for: try info(expires: "2027-01-19T12:00:00Z"), now: now).map(\.title), ["expires soon"])
        XCTAssertEqual(lifecycle.notes(for: try info(expires: "2027-01-20T12:00:00Z"), now: now), [])
        // How near "near" is can be chosen.
        let week = Lifecycle(soon: 7 * Lifecycle.day)
        XCTAssertEqual(week.notes(for: try info(expires: "2027-01-01"), now: now), [])
        XCTAssertEqual(week.notes(for: try info(expires: "2026-12-25"), now: now).map(\.title), ["expires soon"])
    }

    func testASecretNobodyUses() throws {
        XCTAssertEqual(
            lifecycle.notes(for: try info(created: "2026-01-01", used: "2026-09-01"), now: now), [.unused(since: moment("2026-09-01"))])
        // Used lately: nothing to say.
        XCTAssertEqual(lifecycle.notes(for: try info(created: "2026-01-01", used: "2026-11-01"), now: now), [])
        // Never used, and old enough for that to mean something.
        XCTAssertEqual(lifecycle.notes(for: try info(created: "2026-01-01"), now: now), [.neverUsed(added: moment("2026-01-01"))])
        // A new record has had no time to be used.
        XCTAssertEqual(lifecycle.notes(for: try info(created: "2026-12-01"), now: now), [])
        XCTAssertEqual(
            Lifecycle(idle: 10 * Lifecycle.day).notes(for: try info(created: "2026-12-01"), now: now).map(\.title), ["never used"])
    }

    func testOnlyWhatIsMeantForProgramsIsCalledUnused() throws {
        for kind in [RecordKind.apiKey, .token, .database, .sshKey, .privateKey] {
            XCTAssertEqual(lifecycle.notes(for: try info(kind: kind, created: "2026-01-01"), now: now).map(\.title), ["never used"], "\(kind)")
        }
        // Recovery codes nobody needed are good news.
        for kind in RecordKind.allCases where !Lifecycle.kindsMeantForUse.contains(kind) {
            XCTAssertEqual(lifecycle.notes(for: try info(kind: kind, created: "2026-01-01"), now: now), [], "\(kind)")
        }
        // A record with no secret in it has nothing to use.
        XCTAssertEqual(lifecycle.notes(for: try info(secret: false, created: "2026-01-01"), now: now), [])
        // Its date still counts.
        XCTAssertEqual(lifecycle.notes(for: try info(kind: .login, expires: "2026-12-01"), now: now).map(\.title), ["expired"])
    }

    func testBothThingsCanBeSaidTheDateFirst() throws {
        let record = try info(created: "2026-01-01", expires: "2026-12-25", used: "2026-02-01")
        XCTAssertEqual(lifecycle.notes(for: record, now: now).map(\.title), ["expires soon", "unused"])
    }

    func testAReviewPutsTheMostUrgentFirst() throws {
        let records = [
            try info("z/fine", expires: "2028-01-01", used: "2026-12-19"),
            try info("d/never", created: "2026-01-01"),
            try info("c/idle", created: "2026-01-01", used: "2026-03-01"),
            try info("b/soon-late", expires: "2027-01-10"),
            try info("b/soon-early", expires: "2026-12-22"),
            try info("a/long-gone", expires: "2026-06-01"),
            try info("a/just-gone", expires: "2026-12-19"),
            try info("e/idle-longer", created: "2025-01-01", used: "2026-01-15"),
        ]
        let review = lifecycle.review(records, now: now)
        XCTAssertEqual(review.map(\.record.ref.path), [
            "a/long-gone", "a/just-gone", "b/soon-early", "b/soon-late", "e/idle-longer", "c/idle", "d/never",
        ])
        XCTAssertEqual(lifecycle.review([], now: now).count, 0)
    }

    // MARK: Words

    func testNotesReadAsAPersonWouldSayThem() throws {
        func summary(_ note: LifecycleNote) -> String { note.summary(now: now, timeZone: utc) }
        XCTAssertEqual(summary(.expired(moment("2026-12-10"))), "expired 10 days ago (2026-12-10)")
        XCTAssertEqual(summary(.expired(moment("2026-12-20T03:00:00Z"))), "expired today (2026-12-20)")
        XCTAssertEqual(summary(.expiresSoon(moment("2027-01-01"))), "expires in 12 days (2027-01-01)")
        XCTAssertEqual(summary(.expiresSoon(moment("2026-12-21"))), "expires in 1 day (2026-12-21)")
        XCTAssertEqual(summary(.unused(since: moment("2026-09-01"))), "last used 3 months ago (2026-09-01)")
        XCTAssertEqual(summary(.neverUsed(added: moment("2024-11-01"))), "never used, added 2 years ago (2024-11-01)")
    }

    func testDaysAreCountedAsACalendarCountsThem() {
        // From late on one day to early on the next is a day, not none.
        XCTAssertEqual(Lifecycle.days(to: moment("2026-12-21T00:05:00Z"), from: moment("2026-12-20T23:55:00Z"), timeZone: utc), 1)
        XCTAssertEqual(Lifecycle.days(to: moment("2026-12-20T23:59:00Z"), from: moment("2026-12-20T00:01:00Z"), timeZone: utc), 0)
        XCTAssertEqual(Lifecycle.days(to: moment("2026-12-18"), from: now, timeZone: utc), -2)
        // The day is the one where the person is.
        let istanbul = TimeZone(identifier: "Europe/Istanbul") ?? utc
        XCTAssertEqual(Lifecycle.days(to: moment("2026-12-20T22:00:00Z"), from: moment("2026-12-20T20:00:00Z"), timeZone: istanbul), 1)

        XCTAssertNil(Lifecycle.span(days: 0))
        XCTAssertEqual(Lifecycle.span(days: 1), "1 day")
        XCTAssertEqual(Lifecycle.span(days: -59), "59 days")
        XCTAssertEqual(Lifecycle.span(days: 60), "2 months")
        XCTAssertEqual(Lifecycle.span(days: 729), "24 months")
        XCTAssertEqual(Lifecycle.span(days: 730), "2 years")
        XCTAssertEqual(Lifecycle.relative(moment("2026-12-25"), now: now, timeZone: utc), "in 5 days")
        XCTAssertEqual(Lifecycle.relative(moment("2026-12-15"), now: now, timeZone: utc), "5 days ago")
    }

    // MARK: What a person types

    func testAnExpiryDateAsAPersonWritesIt() throws {
        func parse(_ text: String) throws -> String {
            Timestamp.string(from: try Lifecycle.parseExpiry(text, now: now, timeZone: utc))
        }
        XCTAssertEqual(try parse("2027-01-31"), "2027-01-31T00:00:00.000Z")
        XCTAssertEqual(try parse(" 2027-01-31 "), "2027-01-31T00:00:00.000Z")
        XCTAssertEqual(try parse("2027-01-31T08:30:00Z"), "2027-01-31T08:30:00.000Z")
        XCTAssertEqual(try parse("90d"), "2027-03-20T12:00:00.000Z")
        XCTAssertEqual(try parse("2w"), "2027-01-03T12:00:00.000Z")
        XCTAssertEqual(try parse("6m"), "2027-06-20T12:00:00.000Z")
        XCTAssertEqual(try parse("1Y"), "2027-12-20T12:00:00.000Z")
        // A day is the day where the person is.
        let istanbul = TimeZone(identifier: "Europe/Istanbul") ?? utc
        XCTAssertEqual(
            Timestamp.string(from: try Lifecycle.parseExpiry("2027-01-31", now: now, timeZone: istanbul)), "2027-01-30T21:00:00.000Z")

        for bad in ["", "soon", "0d", "-3d", "3", "d", "12x", "2027-1-5", "2027-13-01", "2027-02-30", "31.01.2027", "999999999d"] {
            XCTAssertThrowsError(try parse(bad), bad) { error in
                XCTAssertEqual((error as? CredValetError)?.code, .invalid)
            }
        }
    }

    func testDatesAsServicesWriteThem() {
        func read(_ text: String) -> String? { Timestamp.lenient(text, timeZone: utc).map(Timestamp.string(from:)) }
        XCTAssertEqual(read("2027-01-31T08:00:00Z"), "2027-01-31T08:00:00.000Z")
        XCTAssertEqual(read("2027-01-31T08:00:00.250Z"), "2027-01-31T08:00:00.250Z")
        XCTAssertEqual(read("2027-01-31T10:00:00+02:00"), "2027-01-31T08:00:00.000Z")
        // GitHub's header.
        XCTAssertEqual(read("2027-01-31 08:00:00 UTC"), "2027-01-31T08:00:00.000Z")
        XCTAssertEqual(read("2027-01-31 08:00:00 +0000"), "2027-01-31T08:00:00.000Z")
        // GitLab gives a day.
        XCTAssertEqual(read("2027-01-31"), "2027-01-31T00:00:00.000Z")
        for bad in ["", "never", "null", "1798675200", "2027-01-31 08:00", String(repeating: "2", count: 80)] {
            XCTAssertNil(read(bad), bad)
        }
        XCTAssertEqual(Timestamp.day(moment("2027-01-31T23:30:00Z"), timeZone: utc), "2027-01-31")
        XCTAssertEqual(Timestamp.day(moment("2027-01-31T23:30:00Z"), timeZone: TimeZone(identifier: "Europe/Istanbul") ?? utc), "2027-02-01")
    }
}

// MARK: - The last use

final class LastUseTests: XCTestCase {
    private func vault(_ refs: [String]) throws -> (Vault, URL, MasterKey) {
        let file = makeScratchDirectory(self).appendingPathComponent("v.credvalet-vault")
        let key = MasterKey.generate()
        let vault = try Vault(file: file, masterKey: key)
        for ref in refs { try vault.insert(Record(ref: try Ref(ref), kind: .apiKey)) }
        return (vault, file, key)
    }

    func testAUseIsNotedAndSavedOnlyWhenItIsWorthIt() throws {
        let (vault, _, _) = try vault(["a/one", "a/two"])
        let one = try XCTUnwrap(vault.record(try Ref("a/one"))).id
        let start = moment("2026-12-20T10:00:00Z")

        // The first use is always worth writing down.
        XCTAssertTrue(vault.noteUse(of: [one], at: start))
        XCTAssertEqual(vault.record(id: one)?.lastUsedAt, start)
        XCTAssertNil(vault.record(try Ref("a/two"))?.lastUsedAt)

        // A use minutes later is kept in memory and not worth a write.
        let later = start.addingTimeInterval(20 * 60)
        XCTAssertFalse(vault.noteUse(of: [one], at: later))
        XCTAssertEqual(vault.record(id: one)?.lastUsedAt, later)
        // One an hour after what is stored is.
        XCTAssertTrue(vault.noteUse(of: [one], at: later.addingTimeInterval(Record.lastUsePrecision)))
        // A clock that went back does not take the time back.
        XCTAssertFalse(vault.noteUse(of: [one], at: start))
        XCTAssertEqual(vault.record(id: one)?.lastUsedAt, later.addingTimeInterval(Record.lastUsePrecision))
        // A record that is gone is nothing to note.
        XCTAssertFalse(vault.noteUse(of: [UUID()], at: later))
        XCTAssertFalse(vault.noteUse(of: [], at: later))
    }

    func testTheDatesAreKeptInTheVaultFile() throws {
        let (vault, file, key) = try vault(["a/one"])
        var record = try XCTUnwrap(vault.record(try Ref("a/one")))
        record.expiresAt = moment("2027-01-31")
        try vault.update(record)
        vault.noteUse(of: [record.id], at: moment("2026-12-20T10:00:00Z"))
        try vault.save()

        let loaded = try XCTUnwrap(try Vault(file: file, masterKey: key).record(try Ref("a/one")))
        XCTAssertEqual(loaded.expiresAt, moment("2027-01-31"))
        XCTAssertEqual(loaded.lastUsedAt, moment("2026-12-20T10:00:00Z"))
        let shown = RecordInfo(loaded)
        XCTAssertEqual(shown.expiresAt, loaded.expiresAt)
        XCTAssertEqual(shown.lastUsedAt, loaded.lastUsedAt)
    }

    func testEarlierUsesAreFilledInOnce() throws {
        let (vault, file, key) = try vault(["a/used", "a/unused", "a/known"])
        let known = try XCTUnwrap(vault.record(try Ref("a/known"))).id
        vault.noteUse(of: [known], at: moment("2026-12-01"))

        XCTAssertFalse(vault.contents.settings.lastUsesFilledIn)
        XCTAssertTrue(vault.fillInLastUses(["a/used": moment("2026-11-11"), "a/known": moment("2026-01-01"), "gone/record": moment("2026-01-01")]))
        XCTAssertEqual(vault.record(try Ref("a/used"))?.lastUsedAt, moment("2026-11-11"))
        XCTAssertNil(vault.record(try Ref("a/unused"))?.lastUsedAt)
        // What a record already says is not overruled.
        XCTAssertEqual(vault.record(id: known)?.lastUsedAt, moment("2026-12-01"))
        XCTAssertTrue(vault.contents.settings.lastUsesFilledIn)

        // Not a second time: by then the records keep their own times.
        XCTAssertFalse(vault.fillInLastUses(["a/unused": moment("2026-10-10")]))
        XCTAssertNil(vault.record(try Ref("a/unused"))?.lastUsedAt)
        try vault.save()
        let reopened = try Vault(file: file, masterKey: key)
        XCTAssertTrue(reopened.contents.settings.lastUsesFilledIn)
        XCTAssertFalse(reopened.fillInLastUses(["a/unused": moment("2026-10-10")]))
    }

    func testTheLogSaysWhenEachRecordWasLastUsed() throws {
        let directory = makeScratchDirectory(self)
        let log = try AuditLog(
            file: directory.appendingPathComponent("audit.jsonl"), headFile: directory.appendingPathComponent("audit.head"),
            masterKey: .generate())
        func entry(_ time: String, _ operation: String, _ records: [String], _ outcome: AuditEntry.Outcome = .allowed) -> AuditEntry {
            AuditEntry(time: Timestamp.string(from: moment(time)), requester: "agent", processID: 1, operation: operation,
                       records: records, target: nil, outcome: outcome)
        }
        XCTAssertEqual(log.lastUses(), [:])
        try log.append(entry("2026-10-01T08:00:00Z", "http", ["a/one"]))
        try log.append(entry("2026-10-05T08:00:00Z", "run", ["a/one", "a/two"], .approved))
        try log.append(entry("2026-10-03T08:00:00Z", "ssh", ["a/two"]))
        // Asking, changing and being refused are not uses.
        try log.append(entry("2026-11-01T08:00:00Z", "describe", ["a/one"]))
        try log.append(entry("2026-11-02T08:00:00Z", "edit", ["a/one"], .changed))
        try log.append(entry("2026-11-03T08:00:00Z", "http", ["a/one"], .denied))
        try log.append(entry("2026-11-04T08:00:00Z", "run", ["a/one"], .failed))
        try log.append(entry("2026-10-02T08:00:00Z", "reveal", ["a/three"], .approved))
        try log.append(entry("2026-10-09T08:00:00Z", "copy", ["a/three"], .approved))
        try log.append(entry("2026-10-08T08:00:00Z", "proxy", ["a/four"]))

        XCTAssertEqual(log.lastUses(), [
            "a/one": moment("2026-10-05T08:00:00Z"), "a/two": moment("2026-10-05T08:00:00Z"),
            "a/three": moment("2026-10-09T08:00:00Z"), "a/four": moment("2026-10-08T08:00:00Z"),
        ])
    }

    /// Anyone who can write the log's file can add a line to it. Only
    /// what the log wrote itself says when a key was used.
    func testALineSomebodyAddedToTheLogIsNotALastUse() throws {
        let directory = makeScratchDirectory(self)
        let file = directory.appendingPathComponent("audit.jsonl")
        let log = try AuditLog(file: file, headFile: directory.appendingPathComponent("audit.head"), masterKey: .generate())
        func entry(_ time: String, _ records: [String]) -> AuditEntry {
            AuditEntry(time: Timestamp.string(from: moment(time)), requester: "agent", processID: 1, operation: "http",
                       records: records, target: nil, outcome: .allowed)
        }
        try log.append(entry("2026-10-01T08:00:00Z", ["a/one"]))
        // A use that is dated in the future is nobody's last use.
        try log.append(entry("2999-01-01T00:00:00Z", ["a/two"]))
        let now = moment("2026-12-01T00:00:00Z")
        XCTAssertEqual(log.lastUses(now: now), ["a/one": moment("2026-10-01T08:00:00Z")])

        // A line written by somebody else, made to look like the others.
        var forged = entry("2026-11-30T08:00:00Z", ["a/one", "a/old"])
        forged.sequence = 3
        forged.mac = String(repeating: "ab", count: 32)
        var text = try String(contentsOf: file, encoding: .utf8)
        text += String(decoding: try CredValetJSON.encode(forged), as: UTF8.self) + "\n"
        try text.write(to: file, atomically: true, encoding: .utf8)
        XCTAssertEqual(log.lastUses(now: now), ["a/one": moment("2026-10-01T08:00:00Z")])
    }

    func testWhatWasWrittenBeforeTheDatesExistedStillReads() throws {
        // A record, a vault's settings and a reply as an earlier version
        // wrote them: without the new members.
        func without(_ keys: [String], _ value: some Encodable) throws -> Data {
            var object = try XCTUnwrap(try JSONSerialization.jsonObject(with: try CredValetJSON.encoder().encode(value)) as? [String: Any])
            for key in keys {
                XCTAssertNotNil(object.removeValue(forKey: key), "\(key) is not written at all")
            }
            return try JSONSerialization.data(withJSONObject: object)
        }
        var record = Record(ref: try Ref("a/old"), kind: .apiKey, expiresAt: moment("2027-01-31"), lastUsedAt: moment("2026-12-01"))
        let old = try CredValetJSON.decoder().decode(Record.self, from: try without(["expiresAt", "lastUsedAt"], record))
        XCTAssertNil(old.expiresAt)
        XCTAssertNil(old.lastUsedAt)
        XCTAssertEqual(old.ref, record.ref)

        let reply = try CredValetJSON.decoder().decode(RecordInfo.self, from: try without(["expiresAt", "lastUsedAt"], RecordInfo(record)))
        XCTAssertNil(reply.expiresAt)
        XCTAssertNil(reply.lastUsedAt)

        var settings = VaultSettings()
        settings.lastUsesFilledIn = true
        let earlier = try CredValetJSON.decoder().decode(VaultSettings.self, from: try without(["lastUsesFilledIn"], settings))
        XCTAssertFalse(earlier.lastUsesFilledIn)

        // And a record without dates writes none.
        record.expiresAt = nil
        record.lastUsedAt = nil
        let written = String(decoding: try CredValetJSON.encoder().encode(record), as: UTF8.self)
        XCTAssertFalse(written.contains("expiresAt"))
        XCTAssertFalse(written.contains("lastUsedAt"))
    }
}

// MARK: - Asking a service about a key

final class ServiceProbeTests: XCTestCase {
    func testWhatAStatusSaysAboutAKey() {
        XCTAssertEqual(ServiceProbe.verdict(status: 200), .works)
        XCTAssertEqual(ServiceProbe.verdict(status: 204), .works)
        XCTAssertEqual(ServiceProbe.verdict(status: 401), .refused)
        // The service knew the key and said no to the request.
        XCTAssertEqual(ServiceProbe.verdict(status: 403), .limited)
        // Nothing about the key: busy, broken, or no such endpoint.
        for status in [301, 400, 404, 429, 500, 503] {
            XCTAssertEqual(ServiceProbe.verdict(status: status), .unclear, "\(status)")
        }
        // Some services turn a key away in their own way.
        XCTAssertEqual(ServiceProbe.verdict(status: 400, refused: [400, 401]), .refused)
        XCTAssertEqual(ServiceProbe.verdict(status: 403, refused: [401, 403]), .refused)
    }

    func testEveryCheckBelongsToAServiceAndStaysOnItsHosts() throws {
        XCTAssertGreaterThan(ServiceCatalog.probes.count, 30)
        XCTAssertEqual(ServiceCatalog.servicesWithProbe, ServiceCatalog.probes.keys.sorted())
        for (id, probe) in ServiceCatalog.probes {
            let definition = try XCTUnwrap(ServiceCatalog.definition(id: id), "\(id) is not in the catalog")
            XCTAssertEqual(id, id.lowercased())
            // Reading only, over TLS, on a host the service's key goes to
            // anyway: the check sends the key nowhere new.
            XCTAssertEqual(probe.method, "GET", id)
            let url = try XCTUnwrap(URLComponents(string: probe.url), id)
            XCTAssertEqual(url.scheme, "https", id)
            let host = try XCTUnwrap(url.host, id)
            XCTAssertTrue(definition.hostPatterns.contains { $0.matches(host: host) }, "\(id): \(host) is not one of its hosts")
            XCTAssertNil(url.user, id)
            XCTAssertNil(url.password, id)
            // A status that says "it works" cannot also say "refused".
            XCTAssertFalse(probe.refused.isEmpty, id)
            XCTAssertTrue(probe.refused.allSatisfy { (400..<500).contains($0) }, id)
            // The credential is the recipe's to add, not the check's.
            for name in probe.headers.keys {
                XCTAssertFalse(["authorization", "cookie", "x-api-key"].contains(name.lowercased()), "\(id): \(name)")
            }
        }
        XCTAssertNotNil(ServiceCatalog.probe(forService: "GitHub"))
        XCTAssertNil(ServiceCatalog.probe(forService: "no-such-service"))
        // A service whose endpoint answers 200 whatever the key is has no check.
        XCTAssertNil(ServiceCatalog.probe(forService: "slack"))
    }

    func testWhatGitHubSaysAboutAToken() throws {
        let probe = try XCTUnwrap(ServiceCatalog.probe(forService: "github"))
        let check = probe.read(status: 200, headers: [
            HeaderField(name: "Content-Type", value: "application/json"),
            HeaderField(name: "X-OAuth-Scopes", value: "repo, read:org,workflow"),
            HeaderField(name: "GitHub-Authentication-Token-Expiration", value: "2027-01-31 08:00:00 UTC"),
        ], body: Data("{}".utf8), timeZone: utc)
        XCTAssertEqual(check, KeyCheck(verdict: .works, status: 200, scopes: ["repo", "read:org", "workflow"], expiresAt: moment("2027-01-31T08:00:00Z")))

        // A token with no scopes and no end says neither.
        let bare = probe.read(status: 200, headers: [HeaderField(name: "x-oauth-scopes", value: "")], body: Data(), timeZone: utc)
        XCTAssertEqual(bare, KeyCheck(verdict: .works, status: 200))
    }

    func testWhatIsSaidInABody() throws {
        let gitlab = try XCTUnwrap(ServiceCatalog.probe(forService: "gitlab"))
        let body = Data(#"{"id": 7, "name": "ci", "scopes": ["read_api", "read_repository"], "expires_at": "2027-03-01", "revoked": false}"#.utf8)
        XCTAssertEqual(
            gitlab.read(status: 200, headers: [], body: body, timeZone: utc),
            KeyCheck(verdict: .works, status: 200, scopes: ["read_api", "read_repository"], expiresAt: moment("2027-03-01")))

        // Deeper down, and one word instead of a list.
        let huggingFace = try XCTUnwrap(ServiceCatalog.probe(forService: "huggingface"))
        let who = Data(#"{"name": "someone", "auth": {"accessToken": {"displayName": "ci", "role": "read"}}}"#.utf8)
        XCTAssertEqual(huggingFace.read(status: 200, headers: [], body: who, timeZone: utc).scopes, ["read"])

        // A key with no end has `null` there.
        let openRouter = try XCTUnwrap(ServiceCatalog.probe(forService: "openrouter"))
        let key = Data(#"{"data": {"label": "x", "expires_at": null, "limit": null}}"#.utf8)
        XCTAssertEqual(openRouter.read(status: 200, headers: [], body: key, timeZone: utc), KeyCheck(verdict: .works, status: 200))
    }

    func testAnAnswerThatIsNotWhatWasExpectedSaysOnlyWhatItCan() throws {
        let gitlab = try XCTUnwrap(ServiceCatalog.probe(forService: "gitlab"))
        for body in ["", "<html>busy</html>", "[1, 2]", #"{"scopes": 7, "expires_at": 20270301}"#, #"{"scopes": {"a": 1}, "expires_at": "soon"}"#] {
            XCTAssertEqual(gitlab.read(status: 200, headers: [], body: Data(body.utf8), timeZone: utc), KeyCheck(verdict: .works, status: 200), body)
        }
        // What a service that refused says about scopes is not the key's.
        let refused = gitlab.read(status: 401, headers: [], body: Data(#"{"scopes": ["api"], "expires_at": "2027-03-01"}"#.utf8), timeZone: utc)
        XCTAssertEqual(refused, KeyCheck(verdict: .refused, status: 401))
    }

    func testScopesCannotDriveATerminalOrGoOnForever() throws {
        let gitlab = try XCTUnwrap(ServiceCatalog.probe(forService: "gitlab"))
        let many = (0..<500).map { "\"scope-\($0)\"" }.joined(separator: ",")
        let body = Data("{\"scopes\": [\"ok\", \"\\u001b[2Jwipe\", \"\(String(repeating: "x", count: 300))\", \"  \", \(many)]}".utf8)
        let scopes = try XCTUnwrap(gitlab.read(status: 200, headers: [], body: body, timeZone: utc).scopes)
        XCTAssertEqual(scopes.count, 100)
        XCTAssertEqual(scopes.first, "ok")
        XCTAssertFalse(scopes.joined().unicodeScalars.contains { $0.value == 0x1B })
        // Eighty characters of a scope, and a word on how many more there were.
        XCTAssertEqual(scopes[2], String(repeating: "x", count: 80) + "… (220 more characters)")
    }

    func testAVerdictGoesOverTheWire() throws {
        let check = KeyCheck(verdict: .limited, status: 403, scopes: ["read"], expiresAt: moment("2027-01-31"))
        XCTAssertEqual(try CredValetJSON.decoder().decode(KeyCheck.self, from: try CredValetJSON.encoder().encode(check)), check)
    }
}
