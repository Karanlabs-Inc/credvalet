import Foundation
import CredValetCore

/// Which records were used last, as the audit log tells it, and how the
/// search panel puts them ahead of the rest.
enum RecentRecords {
    /// The most records listed as recently used.
    static let limit = 4
    /// How far back in the log to look, in entries.
    static let window = 400

    /// The operations that use a record. The others change one.
    static let uses: Set<String> = ["run", "http", "proxy", "ssh", "copy", "reveal"]

    /// The names of the records used last, newest first, each once.
    ///
    /// A use that was refused is not one: a record an agent keeps asking
    /// for in vain is not a record the person reaches for. `entries` are
    /// oldest first, as the daemon returns them.
    static func names(in entries: [AuditEntry], limit: Int = limit) -> [String] {
        var names: [String] = []
        for entry in entries.reversed() where uses.contains(entry.operation) {
            guard entry.outcome == .allowed || entry.outcome == .approved else { continue }
            for name in entry.records where !names.contains(name) {
                names.append(name)
                if names.count >= limit { return names }
            }
        }
        return names
    }

    /// `records` with the recently used ones first, and how many of those
    /// there are.
    ///
    /// A list with no more records than would be called recent is left as
    /// it is: there is nothing to find in it, and its order would change
    /// with every use. Names of records that are gone are passed over.
    static func arrange(
        _ records: [RecordInfo], recent names: [String], limit: Int = limit
    ) -> (records: [RecordInfo], recentCount: Int) {
        guard records.count > limit else { return (records, 0) }
        var recent: [RecordInfo] = []
        for name in names {
            guard recent.count < limit else { break }
            guard !recent.contains(where: { $0.ref.path == name }),
                  let record = records.first(where: { $0.ref.path == name })
            else { continue }
            recent.append(record)
        }
        guard !recent.isEmpty else { return (records, 0) }
        let rest = records.filter { record in !recent.contains { $0.ref == record.ref } }
        return (recent + rest, recent.count)
    }
}
