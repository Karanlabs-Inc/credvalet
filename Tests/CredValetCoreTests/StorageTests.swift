import XCTest
@testable import CredValetCore

/// A scratch directory with a short path, removed when the test ends.
func makeScratchDirectory(_ test: XCTestCase) -> URL {
    let name = "credvalet-t-" + UUID().uuidString.prefix(8).lowercased()
    let url = URL(fileURLWithPath: "/tmp").appendingPathComponent(name)
    try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    test.addTeardownBlock { try? FileManager.default.removeItem(at: url) }
    return url
}

final class VaultTests: XCTestCase {
    private let secret = Data("sk-test-MADEUP-0123456789abcdef".utf8)

    func testRoundTripThroughDisk() throws {
        let file = makeScratchDirectory(self).appendingPathComponent("v.credvalet-vault")
        let key = MasterKey.generate()
        let vault = try Vault(file: file, masterKey: key)
        var record = Record(ref: try Ref("app/service"), kind: .apiKey, service: "service")
        record.setField(Field(name: "key", value: .secret(try vault.seal(secret, recordID: record.id, field: "key"))))
        record.setField(Field(name: "account", value: .plain("acct_1")))
        try vault.insert(record)
        try vault.save()

        let reopened = try Vault(file: file, masterKey: key)
        let loaded = try XCTUnwrap(reopened.record(try Ref("app/service")))
        XCTAssertEqual(loaded.field("account")?.plainValue, "acct_1")
        XCTAssertEqual(try reopened.revealValue(of: loaded, field: nil), secret)
        XCTAssertEqual(try reopened.revealValue(of: loaded, field: "account"), Data("acct_1".utf8))
    }

    func testFileContainsNoPlaintext() throws {
        let file = makeScratchDirectory(self).appendingPathComponent("v.credvalet-vault")
        let vault = try Vault(file: file, masterKey: .generate())
        var record = Record(ref: try Ref("visible-ref-name/service"), kind: .apiKey)
        record.setField(Field(name: "key", value: .secret(try vault.seal(secret, recordID: record.id, field: "key"))))
        try vault.insert(record)
        try vault.save()

        let bytes = try Data(contentsOf: file)
        XCTAssertTrue(bytes.starts(with: Data("CREDVLT1".utf8)))
        XCTAssertNil(bytes.range(of: secret))
        // Metadata is encrypted too.
        XCTAssertNil(bytes.range(of: Data("visible-ref-name".utf8)))
        let mode = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)
    }

    func testWrongKeyAndDamageAreRejected() throws {
        let file = makeScratchDirectory(self).appendingPathComponent("v.credvalet-vault")
        let vault = try Vault(file: file, masterKey: .generate())
        try vault.insert(Record(ref: try Ref("a/b"), kind: .custom))
        try vault.save()

        XCTAssertThrowsError(try Vault(file: file, masterKey: .generate()))

        var bytes = try Data(contentsOf: file)
        bytes[bytes.count - 5] ^= 0x01
        try bytes.write(to: file)
        XCTAssertThrowsError(try Vault(file: file, masterKey: .generate()))

        try Data("not a vault".utf8).write(to: file)
        XCTAssertThrowsError(try Vault(file: file, masterKey: .generate()))
    }

    func testSealedValueIsBoundToRecordAndField() throws {
        let file = makeScratchDirectory(self).appendingPathComponent("v.credvalet-vault")
        let vault = try Vault(file: file, masterKey: .generate())
        let id = UUID()
        let sealed = try vault.seal(secret, recordID: id, field: "key")
        XCTAssertEqual(try vault.reveal(sealed, recordID: id, field: "key"), secret)
        // Moving ciphertext to another record or field must not decrypt.
        XCTAssertThrowsError(try vault.reveal(sealed, recordID: UUID(), field: "key"))
        XCTAssertThrowsError(try vault.reveal(sealed, recordID: id, field: "other"))
        // Sealing twice gives different ciphertext.
        XCTAssertNotEqual(try vault.seal(secret, recordID: id, field: "key").box, sealed.box)
    }

    func testAnotherVaultsKeyCannotOpenAField() throws {
        let directory = makeScratchDirectory(self)
        let first = try Vault(file: directory.appendingPathComponent("a"), masterKey: .generate())
        let second = try Vault(file: directory.appendingPathComponent("b"), masterKey: .generate())
        let id = UUID()
        let sealed = try first.seal(secret, recordID: id, field: "key")
        XCTAssertThrowsError(try second.reveal(sealed, recordID: id, field: "key"))
    }

    func testInsertUpdateRemove() throws {
        let file = makeScratchDirectory(self).appendingPathComponent("v.credvalet-vault")
        let vault = try Vault(file: file, masterKey: .generate())
        var first = Record(ref: try Ref("b/one"), kind: .custom)
        try vault.insert(first)
        try vault.insert(Record(ref: try Ref("a/two"), kind: .custom))
        XCTAssertEqual(vault.records.map(\.ref.path), ["a/two", "b/one"])
        XCTAssertThrowsError(try vault.insert(Record(ref: try Ref("b/one"), kind: .custom))) { error in
            XCTAssertEqual((error as? CredValetError)?.code, .exists)
        }

        // Renaming keeps the identity, and so the sealed values.
        first.ref = try Ref("b/renamed")
        try vault.update(first)
        XCTAssertNil(vault.record(try Ref("b/one")))
        XCTAssertEqual(vault.record(try Ref("b/renamed"))?.id, first.id)

        first.ref = try Ref("a/two")
        XCTAssertThrowsError(try vault.update(first))

        try vault.remove(try Ref("a/two"))
        XCTAssertThrowsError(try vault.remove(try Ref("a/two")))
        XCTAssertEqual(vault.records.count, 1)
    }

    func testSetSecretAndLimits() throws {
        let file = makeScratchDirectory(self).appendingPathComponent("v.credvalet-vault")
        let vault = try Vault(file: file, masterKey: .generate())
        let ref = try Ref("a/b")
        try vault.insert(Record(ref: ref, kind: .apiKey))
        try vault.setSecret(secret, ref: ref, field: "key")
        let record = try XCTUnwrap(vault.record(ref))
        XCTAssertEqual(try vault.revealValue(of: record, field: "key"), secret)
        XCTAssertThrowsError(try vault.setSecret(Data(), ref: ref, field: "key"))
        XCTAssertThrowsError(try vault.setSecret(Data(count: Vault.maximumSecretSize + 1), ref: ref, field: "key"))
        XCTAssertThrowsError(try vault.setSecret(secret, ref: try Ref("no/such"), field: "key"))
    }

    func testMasterKeyDerivationsAreSeparate() throws {
        let key = MasterKey.generate()
        let other = try MasterKey(rawRepresentation: key.rawRepresentation)
        XCTAssertEqual(key.derive(.audit), other.derive(.audit))
        XCTAssertNotEqual(key.derive(.audit), key.derive(.vaultFile))
        XCTAssertNotEqual(key.derive(.field, salt: Data([1])), key.derive(.field, salt: Data([2])))
        XCTAssertThrowsError(try MasterKey(rawRepresentation: Data(count: 16)))
    }

    func testSealedFile() throws {
        let key = MasterKey.generate()
        let sealer = SealedFile(masterKey: key, purpose: .proxyAuthority)
        let box = try sealer.seal(Data("certificate key".utf8))
        XCTAssertEqual(try sealer.open(box), Data("certificate key".utf8))
        XCTAssertThrowsError(try SealedFile(masterKey: .generate(), purpose: .proxyAuthority).open(box))
    }
}

/// Telling the vault's own file from anything put in its place, and
/// writing the vault back there.
final class VaultFileTests: XCTestCase {
    private func makeVault(_ records: [String] = ["a/b"]) throws -> (vault: Vault, file: URL, key: MasterKey) {
        let file = makeScratchDirectory(self).appendingPathComponent("v.credvalet-vault")
        let key = MasterKey.generate()
        let vault = try Vault(file: file, masterKey: key)
        for name in records { try vault.insert(Record(ref: try Ref(name), kind: .custom)) }
        try vault.save()
        return (vault, file, key)
    }

    private func keptAside(_ file: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: file.deletingLastPathComponent().path)
            .filter { $0.hasPrefix(file.lastPathComponent + Vault.keptAsideMark) }.sorted()
    }

    func testAFingerprintTellsAFileFromAnythingElseInItsPlace() throws {
        let file = makeScratchDirectory(self).appendingPathComponent("f")
        let bytes = Data("the file as it was written".utf8)
        let fingerprint = FileFingerprint(of: bytes)
        XCTAssertEqual(fingerprint.size, bytes.count)
        XCTAssertEqual(fingerprint.digest.count, 32)

        XCTAssertEqual(fingerprint.compare(with: file), .missing)
        try bytes.write(to: file)
        XCTAssertEqual(fingerprint.compare(with: file), .same)
        // Written again with the same bytes, it is the same file to
        // anyone who reads it.
        try bytes.write(to: file)
        XCTAssertEqual(fingerprint.compare(with: file), .same)

        // The same length and another byte, as an older copy can be. The
        // times of the file say nothing: put back as they were.
        let times = try FileManager.default.attributesOfItem(atPath: file.path)[.modificationDate] as? Date
        var other = bytes
        other[3] ^= 0x01
        try other.write(to: file)
        try FileManager.default.setAttributes([.modificationDate: try XCTUnwrap(times)], ofItemAtPath: file.path)
        XCTAssertEqual(fingerprint.compare(with: file), .different)
        try (bytes + Data([0x0a])).write(to: file)
        XCTAssertEqual(fingerprint.compare(with: file), .different)
        try Data().write(to: file)
        XCTAssertEqual(fingerprint.compare(with: file), .different)
        XCTAssertEqual(FileFingerprint(of: Data()).compare(with: file), .same)
    }

    func testWhatIsNotAFileIsNotReadAsOne() throws {
        let folder = makeScratchDirectory(self)
        let file = folder.appendingPathComponent("f")
        let bytes = Data("the file as it was written".utf8)
        let fingerprint = FileFingerprint(of: bytes)

        // A link to a file with the very same bytes is still not the
        // file: whoever made the link decides tomorrow where it leads.
        let elsewhere = folder.appendingPathComponent("elsewhere")
        try bytes.write(to: elsewhere)
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: elsewhere)
        XCTAssertEqual(fingerprint.compare(with: file), .different)
        try FileManager.default.removeItem(at: file)

        // A pipe nobody writes to. Reading it would never return.
        XCTAssertEqual(mkfifo(file.path, 0o600), 0)
        XCTAssertEqual(fingerprint.compare(with: file), .different)
        try FileManager.default.removeItem(at: file)

        try FileManager.default.createDirectory(at: file, withIntermediateDirectories: false)
        XCTAssertEqual(fingerprint.compare(with: file), .different)
        // And a path that leads through a file is a place with nothing.
        XCTAssertEqual(fingerprint.compare(with: elsewhere.appendingPathComponent("f")), .missing)
    }

    func testAVaultKnowsItsOwnFile() throws {
        let (vault, file, key) = try makeVault()
        XCTAssertEqual(vault.fileFinding(), .same)
        // The fingerprint is of the file as a whole.
        XCTAssertEqual(vault.fingerprint, FileFingerprint(of: try Data(contentsOf: file)))

        // An older copy opens with the vault's key. It is not the file
        // this vault wrote last.
        let older = try Data(contentsOf: file)
        try vault.insert(Record(ref: try Ref("a/c"), kind: .custom))
        try vault.save()
        XCTAssertEqual(vault.fileFinding(), .same)
        try older.write(to: file)
        XCTAssertNoThrow(try Vault(file: file, masterKey: key))
        XCTAssertEqual(vault.fileFinding(), .different)

        try FileManager.default.removeItem(at: file)
        XCTAssertEqual(vault.fileFinding(), .missing)

        // A vault that is opened knows the file it was read from, and a
        // new one that was never written knows none.
        try older.write(to: file)
        let opened = try Vault(file: file, masterKey: key)
        XCTAssertEqual(opened.fileFinding(), .same)
        XCTAssertEqual(vault.fileFinding(), .different)
        let fresh = try Vault(file: file.deletingLastPathComponent().appendingPathComponent("new"), masterKey: key)
        XCTAssertNil(fresh.fingerprint)
        XCTAssertEqual(fresh.fileFinding(), .missing)
    }

    func testPuttingTheVaultBackKeepsWhatWasFound() throws {
        let (vault, file, key) = try makeVault()
        // Nothing there: nothing to keep.
        try FileManager.default.removeItem(at: file)
        XCTAssertNil(try vault.putBack())
        XCTAssertEqual(vault.fileFinding(), .same)
        XCTAssertEqual(try keptAside(file), [])

        let theirs = Data("somebody's backup, and the only copy of it".utf8)
        try theirs.write(to: file)
        let at = try XCTUnwrap(Timestamp.date(from: "2026-12-20T09:08:07.123Z"))
        let kept = try XCTUnwrap(try vault.putBack(at: at))
        XCTAssertEqual(kept, "v.credvalet-vault.found-2026-12-20T090807123Z")
        XCTAssertEqual(try Data(contentsOf: file.deletingLastPathComponent().appendingPathComponent(kept)), theirs)
        XCTAssertEqual(vault.fileFinding(), .same)
        XCTAssertEqual(try Vault(file: file, masterKey: key).records.map(\.ref.path), ["a/b"])
        let mode = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)

        // The same moment again does not write over what was kept then.
        try Data("another".utf8).write(to: file)
        XCTAssertEqual(try vault.putBack(at: at), kept + "-2")
        XCTAssertEqual(try keptAside(file).count, 2)
    }

    func testWhatIsKeptHasALimitAndNothingKeptIsEverRemoved() throws {
        let (vault, file, _) = try makeVault()
        let start = try XCTUnwrap(Timestamp.date(from: "2026-12-20T09:00:00.000Z"))
        for round in 0..<(Vault.maximumKeptAside + 3) {
            try Data("found \(round)".utf8).write(to: file)
            let kept = try vault.putBack(at: start.addingTimeInterval(Double(round)))
            XCTAssertEqual(kept != nil, round < Vault.maximumKeptAside, "round \(round)")
            XCTAssertEqual(vault.fileFinding(), .same)
        }
        let kept = try keptAside(file)
        XCTAssertEqual(kept.count, Vault.maximumKeptAside)
        // The first ones, as they were found.
        let first = file.deletingLastPathComponent().appendingPathComponent(kept[0])
        XCTAssertEqual(try Data(contentsOf: first), Data("found 0".utf8))
    }

    func testAFolderOrALinkInTheVaultsPlaceIsMovedOutOfTheWay() throws {
        let (vault, file, key) = try makeVault()
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createDirectory(at: file, withIntermediateDirectories: false)
        try Data("inside".utf8).write(to: file.appendingPathComponent("x"))

        let kept = try XCTUnwrap(try vault.putBack())
        let aside = file.deletingLastPathComponent().appendingPathComponent(kept)
        XCTAssertEqual(try Data(contentsOf: aside.appendingPathComponent("x")), Data("inside".utf8))
        XCTAssertEqual(try Vault(file: file, masterKey: key).records.count, 1)

        // A link is replaced itself. What it points at is not written to.
        let target = file.deletingLastPathComponent().appendingPathComponent("target")
        try Data("a file of the person's".utf8).write(to: target)
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: target)
        XCTAssertEqual(vault.fileFinding(), .different)
        XCTAssertNotNil(try vault.putBack())
        XCTAssertEqual(try Data(contentsOf: target), Data("a file of the person's".utf8))
        XCTAssertEqual(vault.fileFinding(), .same)
        XCTAssertEqual(try Vault(file: file, masterKey: key).records.count, 1)
    }

    func testTheVaultComesBackWithItsFolder() throws {
        let (vault, file, key) = try makeVault()
        let folder = file.deletingLastPathComponent()
        try FileManager.default.removeItem(at: folder)
        XCTAssertEqual(vault.fileFinding(), .missing)

        XCTAssertNil(try vault.putBack())
        XCTAssertEqual(try Vault(file: file, masterKey: key).records.count, 1)
        let mode = try FileManager.default.attributesOfItem(atPath: folder.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o700)
    }
}

final class AuditLogTests: XCTestCase {
    private func makeLog(_ directory: URL, key: MasterKey) throws -> AuditLog {
        try AuditLog(
            file: directory.appendingPathComponent("audit.jsonl"),
            headFile: directory.appendingPathComponent("audit.head"), masterKey: key)
    }

    private func entry(_ operation: String, _ ref: String = "a/b") -> AuditEntry {
        AuditEntry(requester: "test-agent", processID: 42, operation: operation, records: [ref],
                   target: "GET https://api.example.com/v1", outcome: .allowed)
    }

    func testEmptyLogIsIntact() throws {
        let log = try makeLog(makeScratchDirectory(self), key: .generate())
        XCTAssertEqual(log.verify(), AuditVerification(intact: true, entries: 0))
        XCTAssertTrue(try log.entries().isEmpty)
    }

    func testAppendReadAndVerify() throws {
        let directory = makeScratchDirectory(self)
        let key = MasterKey.generate()
        let log = try makeLog(directory, key: key)
        for index in 1...5 { try log.append(entry("op\(index)", index.isMultiple(of: 2) ? "x/y" : "a/b")) }

        XCTAssertEqual(log.verify(), AuditVerification(intact: true, entries: 5))
        XCTAssertEqual(try log.entries().map(\.sequence), [1, 2, 3, 4, 5])
        XCTAssertEqual(try log.entries(limit: 2).map(\.operation), ["op4", "op5"])
        XCTAssertEqual(try log.entries(matching: "x/y").map(\.operation), ["op2", "op4"])

        // A new instance continues the same chain.
        let reopened = try makeLog(directory, key: key)
        try reopened.append(entry("op6"))
        XCTAssertEqual(reopened.verify(), AuditVerification(intact: true, entries: 6))
    }

    /// An entry goes in whole, with its head, or not at all.
    func testAnEntryThatCannotBeWrittenWholeLeavesTheLogAsItWas() throws {
        let directory = makeScratchDirectory(self)
        let key = MasterKey.generate()
        let log = try makeLog(directory, key: key)
        try log.append(entry("op1"))
        let file = directory.appendingPathComponent("audit.jsonl")
        let head = directory.appendingPathComponent("audit.head")
        let before = try Data(contentsOf: file)

        // The head cannot be replaced while a folder is in its place.
        let aside = directory.appendingPathComponent("head.aside")
        try FileManager.default.moveItem(at: head, to: aside)
        try FileManager.default.createDirectory(at: head, withIntermediateDirectories: false)
        XCTAssertThrowsError(try log.append(entry("op2"))) { error in
            XCTAssertEqual((error as? CredValetError)?.code, .storage)
        }
        XCTAssertEqual(try Data(contentsOf: file), before, "an entry without its head was left in the log")

        // With the head back, the log goes on from where it was.
        try FileManager.default.removeItem(at: head)
        try FileManager.default.moveItem(at: aside, to: head)
        XCTAssertEqual(log.verify(), AuditVerification(intact: true, entries: 1))
        XCTAssertEqual(try log.append(entry("op3")).sequence, 2)
        XCTAssertEqual(log.verify(), AuditVerification(intact: true, entries: 2))
        XCTAssertEqual(try makeLog(directory, key: key).verify(), AuditVerification(intact: true, entries: 2))

        // The same when it is the log that cannot be written.
        try FileManager.default.moveItem(at: file, to: aside)
        try FileManager.default.createDirectory(at: file, withIntermediateDirectories: false)
        let headBefore = try Data(contentsOf: head)
        XCTAssertThrowsError(try log.append(entry("op4")))
        XCTAssertEqual(try Data(contentsOf: head), headBefore)
        try FileManager.default.removeItem(at: file)
        try FileManager.default.moveItem(at: aside, to: file)
        XCTAssertEqual(try log.append(entry("op5")).sequence, 3)
        XCTAssertEqual(log.verify(), AuditVerification(intact: true, entries: 3))
    }

    func testEditingALineIsDetected() throws {
        let directory = makeScratchDirectory(self)
        let log = try makeLog(directory, key: .generate())
        for index in 1...4 { try log.append(entry("op\(index)")) }

        let file = directory.appendingPathComponent("audit.jsonl")
        let text = try String(contentsOf: file, encoding: .utf8)
        try text.replacingOccurrences(of: "\"op2\"", with: "\"xx2\"").write(to: file, atomically: true, encoding: .utf8)

        let result = log.verify()
        XCTAssertFalse(result.intact)
        XCTAssertEqual(result.firstBadLine, 2)
    }

    func testRemovingLinesIsDetected() throws {
        let directory = makeScratchDirectory(self)
        let log = try makeLog(directory, key: .generate())
        for index in 1...4 { try log.append(entry("op\(index)")) }
        let file = directory.appendingPathComponent("audit.jsonl")
        let lines = try String(contentsOf: file, encoding: .utf8).split(separator: "\n").map(String.init)

        // From the middle.
        try ([lines[0], lines[2], lines[3]].joined(separator: "\n") + "\n").write(to: file, atomically: true, encoding: .utf8)
        XCTAssertEqual(log.verify().firstBadLine, 2)

        // From the end: every remaining line is valid, only the head knows.
        try (lines.prefix(3).joined(separator: "\n") + "\n").write(to: file, atomically: true, encoding: .utf8)
        let truncated = log.verify()
        XCTAssertFalse(truncated.intact)
        XCTAssertNil(truncated.firstBadLine)

        // The whole file.
        try FileManager.default.removeItem(at: file)
        XCTAssertFalse(log.verify().intact)
    }

    /// Cutting the end off is noticed by the head. Starting the daemon
    /// again must not make the shorter log the one that checks out.
    func testCuttingTheEndOffStaysVisibleAfterAStart() throws {
        let directory = makeScratchDirectory(self)
        let key = MasterKey.generate()
        let file = directory.appendingPathComponent("audit.jsonl")
        let head = directory.appendingPathComponent("audit.head")
        let log = try makeLog(directory, key: key)
        for index in 1...5 { try log.append(entry("op\(index)")) }
        let lines = try String(contentsOf: file, encoding: .utf8).split(separator: "\n").map(String.init)
        try (lines.prefix(3).joined(separator: "\n") + "\n").write(to: file, atomically: true, encoding: .utf8)

        // A new daemon finds three entries and a head that counts five.
        var reopened = try makeLog(directory, key: key)
        XCTAssertNotNil(reopened.damageFound)
        XCTAssertFalse(reopened.verify().intact)
        // Whatever is written from here on, the break stays.
        try reopened.append(entry("after"))
        XCTAssertNil(reopened.damageFound)
        var result = reopened.verify()
        XCTAssertFalse(result.intact)
        XCTAssertEqual(result.firstBadLine, 4)
        XCTAssertEqual(result.entries, 3)
        // The log says what was found, once, before the entry that came next.
        let written = try reopened.entries()
        XCTAssertEqual(written.map(\.operation), ["op1", "op2", "op3", "audit", "after"])
        XCTAssertEqual(written[3].outcome, .failed)
        XCTAssertTrue(written[3].detail?.contains("entries were removed from the end") == true, written[3].detail ?? "")
        XCTAssertEqual(written.map(\.sequence), [1, 2, 3, 6, 7])
        // And another start changes nothing about that.
        reopened = try makeLog(directory, key: key)
        try reopened.append(entry("later"))
        result = reopened.verify()
        XCTAssertFalse(result.intact)
        XCTAssertEqual(result.firstBadLine, 4)
        XCTAssertEqual(try reopened.entries().filter { $0.operation == "audit" }.count, 1)

        // Taking the head away as well does not help: a log without one is
        // not taken at its word.
        for kept in [3, 1] {
            let other = makeScratchDirectory(self).appendingPathComponent("kept-\(kept)")
            try FileManager.default.createDirectory(at: other, withIntermediateDirectories: true)
            let second = try makeLog(other, key: key)
            for index in 1...5 { try second.append(entry("op\(index)")) }
            let otherFile = other.appendingPathComponent("audit.jsonl")
            let all = try String(contentsOf: otherFile, encoding: .utf8).split(separator: "\n").map(String.init)
            try (all.prefix(kept).joined(separator: "\n") + "\n").write(to: otherFile, atomically: true, encoding: .utf8)
            try FileManager.default.removeItem(at: other.appendingPathComponent("audit.head"))

            let started = try makeLog(other, key: key)
            XCTAssertFalse(started.verify().intact)
            try started.append(entry("after"))
            let checked = started.verify()
            XCTAssertFalse(checked.intact, "a log cut to \(kept) with its head removed checks out")
            XCTAssertEqual(checked.firstBadLine, kept + 1)
            XCTAssertTrue(try started.entries().contains {
                $0.operation == "audit" && $0.detail?.contains("head record of the log was missing") == true
            })
            XCTAssertFalse(try makeLog(other, key: key).verify().intact)
        }
        _ = head
    }

    /// The entry is written before its head. A daemon that stops between
    /// the two has lost nothing, and its log is whole.
    func testAnEntryWhoseHeadWasNotWrittenIsStillTheLogsOwn() throws {
        let directory = makeScratchDirectory(self)
        let key = MasterKey.generate()
        let file = directory.appendingPathComponent("audit.jsonl")
        let head = directory.appendingPathComponent("audit.head")
        let log = try makeLog(directory, key: key)
        try log.append(entry("op1"))
        try log.append(entry("op2"))
        let headOfTwo = try Data(contentsOf: head)
        try log.append(entry("op3"))
        try headOfTwo.write(to: head)

        let reopened = try makeLog(directory, key: key)
        XCTAssertNil(reopened.damageFound)
        XCTAssertEqual(reopened.verify(), AuditVerification(intact: true, entries: 3))
        XCTAssertEqual(try reopened.append(entry("op4")).sequence, 4)
        XCTAssertEqual(reopened.verify(), AuditVerification(intact: true, entries: 4))

        // That is so for one entry of the log's own, and for nothing else.
        try headOfTwo.write(to: head)
        var text = try String(contentsOf: file, encoding: .utf8)
        text += text.split(separator: "\n").last.map { $0.replacingOccurrences(of: "\"sequence\":4", with: "\"sequence\":3") + "\n" } ?? ""
        try text.write(to: file, atomically: true, encoding: .utf8)
        XCTAssertNotNil(try makeLog(directory, key: key).damageFound)
    }

    /// A log that was never written to has a head from the start, so one
    /// that is found without a head later is one somebody took it from.
    func testANewLogHasAHeadBeforeItsFirstEntry() throws {
        let directory = makeScratchDirectory(self)
        let key = MasterKey.generate()
        let log = try makeLog(directory, key: key)
        XCTAssertTrue(FileManager.default.fileExists(atPath: directory.appendingPathComponent("audit.head").path))
        XCTAssertEqual(log.verify(), AuditVerification(intact: true, entries: 0))
        XCTAssertEqual(try makeLog(directory, key: key).verify(), AuditVerification(intact: true, entries: 0))
        XCTAssertNil(try makeLog(directory, key: key).damageFound)
        try log.append(entry("op1"))
        XCTAssertEqual(try makeLog(directory, key: key).verify(), AuditVerification(intact: true, entries: 1))
    }

    func testForgedHeadIsDetected() throws {
        let directory = makeScratchDirectory(self)
        let log = try makeLog(directory, key: .generate())
        for index in 1...3 { try log.append(entry("op\(index)")) }
        let file = directory.appendingPathComponent("audit.jsonl")
        let head = directory.appendingPathComponent("audit.head")
        let lines = try String(contentsOf: file, encoding: .utf8).split(separator: "\n").map(String.init)
        try (lines.prefix(2).joined(separator: "\n") + "\n").write(to: file, atomically: true, encoding: .utf8)

        // Rewrite the head to claim two entries. Without the key its tag
        // cannot be recomputed.
        let headText = try String(contentsOf: head, encoding: .utf8).replacingOccurrences(of: "\"entries\":3", with: "\"entries\":2")
        try headText.write(to: head, atomically: true, encoding: .utf8)
        XCTAssertFalse(log.verify().intact)
    }

    func testAnotherKeyDoesNotVerify() throws {
        let directory = makeScratchDirectory(self)
        try makeLog(directory, key: .generate()).append(entry("op"))
        XCTAssertFalse(try makeLog(directory, key: .generate()).verify().intact)
    }
}
