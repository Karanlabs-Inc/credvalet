import CryptoKit
import Foundation

/// One line of the audit log.
public struct AuditEntry: Codable, Sendable, Equatable {
    /// Position in the log, starting at 1.
    public var sequence: Int
    /// ISO 8601 with milliseconds. Kept as text so an entry re-encodes to
    /// exactly the bytes that were authenticated.
    public var time: String
    public var requester: String
    public var processID: Int32?
    /// `run`, `http`, `proxy`, `ssh`, `add`, `edit`, `remove`, ...
    public var operation: String
    public var records: [String]
    /// The command, or the method and URL without its query.
    public var target: String?
    public var outcome: Outcome
    public var detail: String?
    /// HMAC over the previous entry's MAC and this entry. Hex.
    public var mac: String?
    /// The ids of the records the entry is about, as the vault had them
    /// when it was written. A name can be given to another record later,
    /// and a record can get another name; the id says which record it was.
    /// Entries written before ids were kept have none, and an entry about
    /// no record has an empty list.
    public var ids: [UUID]?
    /// Set on an entry about a record that is closed to agents. In the
    /// file, such an entry has its `records`, `ids`, `target` and `detail`
    /// in here, sealed, and none of them in the open: the file can be read
    /// by any program running as the person. An entry read through
    /// `AuditLog` has them filled in again and keeps this set, so that
    /// whoever shows it can tell it is not for everyone.
    public var sealed: String?

    public enum Outcome: String, Codable, Sendable {
        /// Policy let it through without asking.
        case allowed
        /// A person approved it.
        case approved
        /// Policy or a person refused.
        case denied
        /// It was permitted and then did not work.
        case failed
        /// A change to the vault.
        case changed
        /// The answer to a request held the secret the request was sent
        /// with, and it was taken out before the requester saw it. The
        /// request has an entry of its own. This one is about its answer:
        /// a service that sends a secret back tells whoever chose what
        /// else it sent whether a guess at the secret was right.
        case masked
    }

    public init(
        sequence: Int = 0, time: String = Timestamp.string(from: Date()), requester: String,
        processID: Int32? = nil, operation: String, records: [String] = [], target: String? = nil,
        outcome: Outcome, detail: String? = nil, mac: String? = nil, ids: [UUID]? = nil
    ) {
        self.sequence = sequence
        self.time = time
        self.requester = requester
        self.processID = processID
        self.operation = operation
        self.records = records
        self.target = target
        self.outcome = outcome
        self.detail = detail
        self.mac = mac
        self.ids = ids
    }

    public var date: Date? { Timestamp.date(from: time) }
}

/// The result of checking the log's chain.
public struct AuditVerification: Codable, Sendable, Equatable {
    public var intact: Bool
    public var entries: Int
    /// The first line that does not check out, counted from 1.
    public var firstBadLine: Int?
    public var problem: String?

    public init(intact: Bool, entries: Int, firstBadLine: Int? = nil, problem: String? = nil) {
        self.intact = intact
        self.entries = entries
        self.firstBadLine = firstBadLine
        self.problem = problem
    }
}

/// What is wrong with the log, where its chain stops checking out.
public struct AuditDamage: Sendable, Equatable {
    /// The first line that does not check out, counted from 1 in the file.
    /// Nil if every line does and the log is still not whole.
    public var line: Int?
    /// What is wrong, with the numbers of the file in it.
    public var description: String
    /// The same without them, for someone who is not shown every entry:
    /// a line number counts the entries they are not shown as well.
    public var withoutNumbers: String

    public init(line: Int? = nil, description: String, withoutNumbers: String? = nil) {
        self.line = line
        self.description = description
        self.withoutNumbers = withoutNumbers ?? description
    }
}

/// An append-only log of every use, change and refusal.
///
/// Each entry carries an HMAC over the previous entry's MAC and its own
/// content, keyed from the master key. Editing or removing a line breaks the
/// chain from that point on. A separate head file records the latest MAC and
/// the entry count, so cutting lines off the end is noticed too.
///
/// That has to hold across a restart as well. A log that is opened is
/// compared with its head, and one that does not end where the head says
/// is never taken as it is found: the entries that follow are numbered so
/// that the break stays in the log for good, and the first of them says
/// what was found. Otherwise cutting the end off and restarting the daemon
/// would leave a shorter log that checks out.
///
/// What this does not catch: replacing both files with an older, consistent
/// pair, or removing both. Nothing kept on the same disk can.
///
/// An entry about a record that is closed to agents is sealed before it is
/// written: see `AuditEntry.sealed`. The chain goes over the entry as it
/// stands in the file, so checking the log opens nothing, and a sealed
/// entry is vouched for like any other.
///
/// Not thread-safe. The daemon serializes access.
public final class AuditLog {
    public let file: URL
    public let headFile: URL
    private let key: SymmetricKey
    /// Seals what entries say about records that are closed to agents.
    private let closedKey: SymmetricKey
    private var lastMAC: Data
    private var count: Int

    private struct Head: Codable {
        var entries: Int
        var mac: String
        var tag: String
    }

    private static let genesis = Data(repeating: 0, count: 32)

    /// What was wrong with the log when it was opened, if anything. It
    /// goes into the log with the next entry.
    public private(set) var damageFound: String?

    public init(file: URL, headFile: URL, masterKey: MasterKey) throws {
        self.file = file
        self.headFile = headFile
        self.key = masterKey.derive(.audit)
        self.closedKey = masterKey.derive(.auditClosed)
        self.lastMAC = Self.genesis
        self.count = 0

        // Pick up where the existing log ends. A damaged log is not a
        // reason to refuse to start, and `verify` reports the damage. But
        // where the log ends is not for the file alone to say: whoever can
        // write the file can cut entries off its end. The head says where
        // it ended when the last entry was written.
        let lines = (try? Self.readLines(file)) ?? []
        var tail: (entry: AuditEntry, mac: Data, line: Int)?
        for (index, line) in lines.enumerated().reversed() {
            if let entry = try? CredValetJSON.decode(AuditEntry.self, from: line),
               let mac = entry.mac.flatMap({ Data(hexString: $0) }) {
                tail = (entry, mac, index + 1)
                break
            }
        }
        let headExists = FileManager.default.fileExists(atPath: headFile.path)

        if let head = readHead(), let headMAC = Data(hexString: head.mac) {
            if let tail, tail.line == lines.count, tail.entry.sequence == head.entries,
               Self.constantTimeEqual(tail.mac, headMAC) {
                // The log ends where its head says.
                lastMAC = tail.mac
                count = tail.entry.sequence
            } else if lines.isEmpty, head.entries == 0, Self.constantTimeEqual(headMAC, Self.genesis) {
                // A log nothing was written to yet.
            } else if let tail, tail.line == lines.count, tail.entry.sequence == head.entries + 1,
                      authentic(tail.entry, after: headMAC) {
                // The daemon stopped between writing an entry and writing
                // its head. The entry is its own, so the head catches up.
                lastMAC = tail.mac
                count = tail.entry.sequence
                try? writeHead()
            } else {
                // Entries were removed from the end, or the end was
                // changed. Go on from the head, not from what is left: the
                // numbers of the entries that follow then show the break.
                lastMAC = headMAC
                count = head.entries
                // Without the number the head has: this note is an entry
                // anyone may read, and the number counts the entries that
                // not everyone may.
                damageFound = "when the daemon started, the log did not end where its head record says: "
                    + "entries were removed from the end, or the end was changed"
            }
        } else if lines.isEmpty, !headExists {
            // No log yet. The head is written now, so that from here on a
            // log without one is a log somebody took it from.
            try? writeHead()
        } else {
            // There is a log and nothing that vouches for its end. Skip a
            // number, so that the break shows in what follows.
            lastMAC = tail?.mac ?? Self.genesis
            count = (tail?.entry.sequence ?? 0) + 1
            damageFound = "when the daemon started, the head record of the log was missing or had been changed: "
                + "entries may have been removed from the end of the log"
        }
    }

    /// Whether an entry is one this log wrote right after the entry with
    /// the given MAC.
    private func authentic(_ entry: AuditEntry, after previous: Data) -> Bool {
        var bare = entry
        bare.mac = nil
        guard let stored = entry.mac.flatMap({ Data(hexString: $0) }),
              let expected = try? Self.mac(for: bare, previous: previous, key: key) else { return false }
        return Self.constantTimeEqual(expected, stored)
    }

    /// Appends an entry and returns it as written.
    ///
    /// An entry is written whole, with the head that goes with it, or not
    /// at all: if either cannot be written, the log is left as it was and
    /// the error is thrown. Half an entry would damage the line after it,
    /// and an entry without its head reads as a log that was tampered with.
    ///
    /// - Parameter closed: true for an entry about a record that is closed
    ///   to agents. Its records, target and detail are sealed in the file.
    ///   What comes back is the entry as it reads, with them in it.
    @discardableResult
    public func append(_ entry: AuditEntry, closed: Bool = false) throws -> AuditEntry {
        if let damage = damageFound {
            // Said once, in the log itself, before anything else is.
            try put(AuditEntry(
                requester: Brand.name, processID: getpid(), operation: "audit", outcome: .failed, detail: damage))
            damageFound = nil
        }
        return try put(entry, closed: closed)
    }

    @discardableResult
    private func put(_ entry: AuditEntry, closed: Bool = false) throws -> AuditEntry {
        var entry = entry
        entry.sequence = count + 1
        entry.mac = nil
        entry.sealed = nil
        // The chain goes over what is in the file.
        var stored = closed ? try seal(entry) : entry
        let mac = try Self.mac(for: stored, previous: lastMAC, key: key)
        stored.mac = mac.hexString
        entry.mac = stored.mac
        entry.sealed = stored.sealed
        var line = try CredValetJSON.encode(stored)
        line.append(0x0a)

        let descriptor = open(file.path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else {
            throw CredValetError.storage("cannot write the audit log: \(String(cString: strerror(errno)))")
        }
        defer { close(descriptor) }
        let end = lseek(descriptor, 0, SEEK_END)
        func takeBack() {
            if end >= 0 { _ = ftruncate(descriptor, end) }
        }
        let written = line.withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) }
        guard written == line.count else {
            let reason = written < 0 ? String(cString: strerror(errno)) : "only part of the entry could be written"
            takeBack()
            throw CredValetError.storage("cannot write the audit log: \(reason)")
        }

        let before = (mac: lastMAC, count: count)
        lastMAC = mac
        count = entry.sequence
        do {
            try writeHead()
        } catch {
            (lastMAC, count) = (before.mac, before.count)
            takeBack()
            throw CredValetError.storage("cannot write the audit log: \(CredValetError.wrap(error).message)")
        }
        return entry
    }

    /// The most recent entries, newest last, with the sealed ones opened.
    /// This is the log as its owner reads it. For anyone else, see `view`.
    public func entries(limit: Int = 100, matching ref: String? = nil) throws -> [AuditEntry] {
        let lines = (try? Self.readLines(file)) ?? []
        var result: [AuditEntry] = []
        for line in lines.reversed() {
            guard let stored = try? CredValetJSON.decode(AuditEntry.self, from: line) else { continue }
            let entry = opened(stored)
            if let ref, !entry.records.contains(ref) { continue }
            result.append(entry)
            if result.count >= limit { break }
        }
        return result.reversed()
    }

    /// The log for someone who may not see all of it: without the sealed
    /// entries, and without the ones `hiding` says to leave out.
    ///
    /// What is left reads as a log of its own. Each entry is numbered by
    /// its place among the entries that are shown, counted from the start
    /// of the log, and carries no MAC. With the numbers of the file, a gap
    /// would say that something was left out there, and how much; and a
    /// reader can write entries of its own whenever it likes, so the gap
    /// would also say when. A MAC is of no use without the key, and it was
    /// made for the number the entry has in the file.
    ///
    /// Sealed entries are not opened here, and `hiding` is not asked about
    /// them.
    ///
    /// - Parameters:
    ///   - limit: how many entries to return at most: the newest.
    ///   - ref: return only entries that name this record.
    ///   - lines: read no further than this many lines of the file.
    /// - Returns: the entries, newest last, and how many entries are shown
    ///   in all: what the log's length is for this reader.
    public func view(
        limit: Int, matching ref: String? = nil, upTo lines: Int? = nil, hiding: (AuditEntry) -> Bool
    ) -> (entries: [AuditEntry], count: Int) {
        var all = (try? Self.readLines(file)) ?? []
        if let lines { all = Array(all.prefix(max(lines, 0))) }
        var shown: [AuditEntry] = []
        var count = 0
        for line in all {
            guard var entry = try? CredValetJSON.decode(AuditEntry.self, from: line),
                  entry.sealed == nil, !hiding(entry) else { continue }
            count += 1
            entry.sequence = count
            entry.mac = nil
            if let ref, !entry.records.contains(ref) { continue }
            shown.append(entry)
        }
        return (Array(shown.suffix(max(limit, 0))), count)
    }

    /// The operations that put a secret to work, as against the ones that
    /// change the vault or only ask.
    public static let useOperations: Set<String> = ["http", "run", "proxy", "ssh", "reveal", "copy"]

    /// When each record was last used, by its ref, as far as the log goes.
    ///
    /// Only entries the log itself wrote count: each has to follow from the
    /// one before it, and the first that does not ends the reading. Anyone
    /// who can write the file can add a line to it, and a line taken at
    /// its word would let them say when a key was last used. A time that
    /// has not come yet is nobody's last use either.
    public func lastUses(now: Date = Date()) -> [String: Date] {
        var result: [String: Date] = [:]
        var previous = Self.genesis
        for (index, line) in ((try? Self.readLines(file)) ?? []).enumerated() {
            guard let entry = try? CredValetJSON.decode(AuditEntry.self, from: line),
                  entry.sequence == index + 1, authentic(entry, after: previous),
                  let mac = entry.mac.flatMap({ Data(hexString: $0) })
            else { break }
            previous = mac
            guard Self.useOperations.contains(entry.operation),
                  entry.outcome == .allowed || entry.outcome == .approved,
                  let date = entry.date, date <= now
            else { continue }
            // The names of a sealed entry are read only now, after the
            // entry as it stands in the file was found to be the log's own.
            for ref in opened(entry).records where result[ref].map({ $0 < date }) ?? true { result[ref] = date }
        }
        return result
    }

    /// Walks the whole log and checks every link of the chain.
    public func verify() -> AuditVerification {
        let (checked, damage) = examine()
        return AuditVerification(
            intact: damage == nil, entries: checked, firstBadLine: damage?.line, problem: damage?.description)
    }

    /// Walks the whole log and checks every link of the chain. Nothing is
    /// opened for this: the chain goes over the entries as they stand in
    /// the file.
    ///
    /// - Returns: how many lines check out, counted from the first, and
    ///   what is wrong after them, if anything is.
    public func examine() -> (checked: Int, damage: AuditDamage?) {
        let lines: [Data]
        do {
            lines = try Self.readLines(file)
        } catch {
            if !FileManager.default.fileExists(atPath: file.path) {
                // No log yet. That is only fine if nothing was ever logged.
                if !FileManager.default.fileExists(atPath: headFile.path) { return (0, nil) }
                if let head = readHead(), head.entries == 0, Data(hexString: head.mac) == Self.genesis { return (0, nil) }
                return (0, AuditDamage(description: "the log file is missing"))
            }
            return (0, AuditDamage(description: "the log cannot be read"))
        }

        var previous = Self.genesis
        var checked = 0
        for (index, line) in lines.enumerated() {
            let number = index + 1
            guard var entry = try? CredValetJSON.decode(AuditEntry.self, from: line) else {
                return (checked, AuditDamage(
                    line: number, description: "line \(number) is not a valid entry",
                    withoutNumbers: "a line is not a valid entry"))
            }
            guard entry.sequence == number else {
                return (checked, AuditDamage(
                    line: number,
                    description: "line \(number) has sequence \(entry.sequence): entries were removed or reordered",
                    withoutNumbers: "entries were removed or reordered"))
            }
            guard let stored = entry.mac.flatMap({ Data(hexString: $0) }) else {
                return (checked, AuditDamage(
                    line: number, description: "line \(number) has no MAC", withoutNumbers: "an entry has no MAC"))
            }
            entry.mac = nil
            guard let expected = try? Self.mac(for: entry, previous: previous, key: key),
                  Self.constantTimeEqual(expected, stored) else {
                return (checked, AuditDamage(
                    line: number,
                    description: "line \(number) was changed, or the log was written with a different key",
                    withoutNumbers: "an entry was changed, or the log was written with a different key"))
            }
            previous = stored
            checked += 1
        }

        guard let head = readHead() else {
            if checked == 0, !FileManager.default.fileExists(atPath: headFile.path) { return (0, nil) }
            return (checked, AuditDamage(description: "the head record is missing or was changed"))
        }
        guard head.entries == checked, Data(hexString: head.mac) == previous else {
            return (checked, AuditDamage(
                description: "the log has \(checked) entries but \(head.entries) were written: "
                    + "entries were removed from the end",
                withoutNumbers: "entries were removed from the end of the log"))
        }
        return (checked, nil)
    }

    // MARK: Entries about records closed to agents

    /// What an opened entry says in place of what it was about, when the
    /// sealed part does not open.
    public static let cannotBeOpened =
        "about a record that is closed to agents. What it says cannot be opened: "
        + "it was sealed with a different key, or it was changed."

    /// What is sealed of an entry: everything that says which record it
    /// was about and what was done to it.
    private struct Closed: Codable {
        var records: [String]
        var ids: [UUID]?
        var target: String?
        var detail: String?
    }

    /// What is sealed is filled up to a multiple of this many bytes, so
    /// that the length of a line does not say how long a name is.
    private static let block = 256

    /// The entry as it goes into the file: what it is about sealed, and
    /// when, what kind of thing, how it ended and who did it left to read.
    private func seal(_ entry: AuditEntry) throws -> AuditEntry {
        let body = try CredValetJSON.encode(
            Closed(records: entry.records, ids: entry.ids, target: entry.target, detail: entry.detail))
        // The length first, then the text, then zeros.
        var plain = withUnsafeBytes(of: UInt32(body.count).bigEndian) { Data($0) }
        plain.append(body)
        plain.append(Data(count: (Self.block - plain.count % Self.block) % Self.block))

        var stored = entry
        stored.records = []
        stored.ids = nil
        stored.target = nil
        stored.detail = nil
        stored.mac = nil
        stored.sealed = nil
        stored.sealed = try Sealing.seal(plain, key: closedKey, authenticating: try Self.context(of: stored))
            .base64EncodedString()
        return stored
    }

    /// An entry from the file as it reads: a sealed one with what it is
    /// about filled in. One that does not open says so, and names nothing.
    private func opened(_ stored: AuditEntry) -> AuditEntry {
        guard let sealed = stored.sealed else { return stored }
        // Whatever stands in the open on a sealed entry was not put there
        // by the log.
        var entry = stored
        entry.records = []
        entry.ids = nil
        entry.target = nil
        entry.detail = Self.cannotBeOpened
        var bare = entry
        bare.detail = nil
        bare.mac = nil
        bare.sealed = nil
        guard let box = Data(base64Encoded: sealed), let context = try? Self.context(of: bare),
              let plain = try? Sealing.open(box, key: closedKey, authenticating: context), plain.count >= 4
        else { return entry }
        let length = plain.prefix(4).reduce(0) { $0 << 8 | Int($1) }
        guard length <= plain.count - 4,
              let closed = try? CredValetJSON.decode(Closed.self, from: plain.dropFirst(4).prefix(length))
        else { return entry }
        entry.records = closed.records
        entry.ids = closed.ids
        entry.target = closed.target
        entry.detail = closed.detail
        return entry
    }

    /// What a sealed part is bound to: the rest of its entry, number and
    /// time included. Put into another entry, it does not open.
    private static func context(of bare: AuditEntry) throws -> Data {
        var context = Data("credvalet/v1/audit-closed|".utf8)
        context.append(try CredValetJSON.encode(bare))
        return context
    }

    // MARK: Internals

    private static func mac(for entry: AuditEntry, previous: Data, key: SymmetricKey) throws -> Data {
        var message = previous
        message.append(try CredValetJSON.encode(entry))
        return Data(HMAC<SHA256>.authenticationCode(for: message, using: key))
    }

    private func headTag(entries: Int, mac: String) -> String {
        let message = Data("credvalet/v1/audit-head|\(entries)|\(mac)".utf8)
        return Data(HMAC<SHA256>.authenticationCode(for: message, using: key)).hexString
    }

    private func writeHead() throws {
        let mac = lastMAC.hexString
        let head = Head(entries: count, mac: mac, tag: headTag(entries: count, mac: mac))
        try Vault.writeAtomically(try CredValetJSON.encode(head), to: headFile)
    }

    private func readHead() -> Head? {
        guard let data = try? Data(contentsOf: headFile),
              let head = try? CredValetJSON.decode(Head.self, from: data),
              let stored = Data(hexString: head.tag),
              let expected = Data(hexString: headTag(entries: head.entries, mac: head.mac)),
              Self.constantTimeEqual(stored, expected)
        else { return nil }
        return head
    }

    private static func readLines(_ file: URL) throws -> [Data] {
        let data = try Data(contentsOf: file)
        return data.split(separator: 0x0a, omittingEmptySubsequences: true).map { Data($0) }
    }

    private static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var difference: UInt8 = 0
        for (left, right) in zip(lhs, rhs) { difference |= left ^ right }
        return difference == 0
    }
}
