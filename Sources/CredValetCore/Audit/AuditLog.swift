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
        outcome: Outcome, detail: String? = nil, mac: String? = nil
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
/// Not thread-safe. The daemon serializes access.
public final class AuditLog {
    public let file: URL
    public let headFile: URL
    private let key: SymmetricKey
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
                damageFound = "when the daemon started, the log did not end where its head record says "
                    + "(\(head.entries) \(head.entries == 1 ? "entry" : "entries")): "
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
    @discardableResult
    public func append(_ entry: AuditEntry) throws -> AuditEntry {
        if let damage = damageFound {
            // Said once, in the log itself, before anything else is.
            try put(AuditEntry(
                requester: Brand.name, processID: getpid(), operation: "audit", outcome: .failed, detail: damage))
            damageFound = nil
        }
        return try put(entry)
    }

    @discardableResult
    private func put(_ entry: AuditEntry) throws -> AuditEntry {
        var entry = entry
        entry.sequence = count + 1
        entry.mac = nil
        let mac = try Self.mac(for: entry, previous: lastMAC, key: key)
        entry.mac = mac.hexString
        var line = try CredValetJSON.encode(entry)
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

    /// The most recent entries, newest last.
    public func entries(limit: Int = 100, matching ref: String? = nil) throws -> [AuditEntry] {
        let lines = (try? Self.readLines(file)) ?? []
        var result: [AuditEntry] = []
        for line in lines.reversed() {
            guard let entry = try? CredValetJSON.decode(AuditEntry.self, from: line) else { continue }
            if let ref, !entry.records.contains(ref) { continue }
            result.append(entry)
            if result.count >= limit { break }
        }
        return result.reversed()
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
            for ref in entry.records where result[ref].map({ $0 < date }) ?? true { result[ref] = date }
        }
        return result
    }

    /// Walks the whole log and checks every link of the chain.
    public func verify() -> AuditVerification {
        let lines: [Data]
        do {
            lines = try Self.readLines(file)
        } catch {
            if !FileManager.default.fileExists(atPath: file.path) {
                // No log yet. That is only fine if nothing was ever logged.
                if !FileManager.default.fileExists(atPath: headFile.path) {
                    return AuditVerification(intact: true, entries: 0)
                }
                if let head = readHead(), head.entries == 0, Data(hexString: head.mac) == Self.genesis {
                    return AuditVerification(intact: true, entries: 0)
                }
                return AuditVerification(intact: false, entries: 0, problem: "the log file is missing")
            }
            return AuditVerification(intact: false, entries: 0, problem: "the log cannot be read")
        }

        var previous = Self.genesis
        var checked = 0
        for (index, line) in lines.enumerated() {
            let number = index + 1
            guard var entry = try? CredValetJSON.decode(AuditEntry.self, from: line) else {
                return AuditVerification(intact: false, entries: checked, firstBadLine: number, problem: "line \(number) is not a valid entry")
            }
            guard entry.sequence == number else {
                return AuditVerification(
                    intact: false, entries: checked, firstBadLine: number,
                    problem: "line \(number) has sequence \(entry.sequence): entries were removed or reordered")
            }
            guard let stored = entry.mac.flatMap({ Data(hexString: $0) }) else {
                return AuditVerification(intact: false, entries: checked, firstBadLine: number, problem: "line \(number) has no MAC")
            }
            entry.mac = nil
            guard let expected = try? Self.mac(for: entry, previous: previous, key: key),
                  Self.constantTimeEqual(expected, stored) else {
                return AuditVerification(
                    intact: false, entries: checked, firstBadLine: number,
                    problem: "line \(number) was changed, or the log was written with a different key")
            }
            previous = stored
            checked += 1
        }

        guard let head = readHead() else {
            if checked == 0, !FileManager.default.fileExists(atPath: headFile.path) {
                return AuditVerification(intact: true, entries: 0)
            }
            return AuditVerification(intact: false, entries: checked, problem: "the head record is missing or was changed")
        }
        guard head.entries == checked, Data(hexString: head.mac) == previous else {
            return AuditVerification(
                intact: false, entries: checked,
                problem: "the log has \(checked) entries but \(head.entries) were written: entries were removed from the end")
        }
        return AuditVerification(intact: true, entries: checked)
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
