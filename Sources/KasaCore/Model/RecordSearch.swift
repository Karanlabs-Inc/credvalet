import Foundation

/// Finds records from the few words a person remembers.
public enum RecordSearch {
    /// Records that match every word of `query`, best match first. Without a
    /// query, all records in ref order.
    public static func rank(_ records: [Record], query: String?) -> [Record] {
        let terms = Self.terms(of: query ?? "")
        guard !terms.isEmpty else { return records.sorted { $0.ref < $1.ref } }
        var scored: [(record: Record, score: Int)] = []
        for record in records {
            if let score = score(record, terms: terms) { scored.append((record, score)) }
        }
        return scored
            .sorted { $0.score != $1.score ? $0.score > $1.score : $0.record.ref < $1.record.ref }
            .map(\.record)
    }

    /// Splits a query into lowercase words, folding accented letters the
    /// same way refs do.
    static func terms(of query: String) -> [String] {
        var text = query.lowercased()
        let scheme = Brand.referenceScheme + "://"
        if text.hasPrefix(scheme) { text.removeFirst(scheme.count) }
        return text
            .split(whereSeparator: { $0 == " " || $0 == "/" || $0 == "\t" || $0 == "," })
            .map { Ref.slug(String($0)) }
            .filter { !$0.isEmpty }
    }

    /// The score of a record, or nil if some word matches nothing.
    static func score(_ record: Record, terms: [String]) -> Int? {
        var total = 0
        for term in terms {
            let best = bestMatch(record, term: term)
            guard best > 0 else { return nil }
            total += best
        }
        return total
    }

    private static func bestMatch(_ record: Record, term: String) -> Int {
        var best = 0
        func consider(_ text: String?, exact: Int, prefix: Int, contains: Int) {
            guard let text, !text.isEmpty else { return }
            let folded = Ref.slug(text)
            if folded == term {
                best = max(best, exact)
            } else if folded.hasPrefix(term) {
                best = max(best, prefix)
            } else if folded.contains(term) {
                best = max(best, contains)
            }
        }

        for segment in record.ref.segments {
            consider(segment, exact: 100, prefix: 70, contains: 45)
        }
        consider(record.service, exact: 90, prefix: 60, contains: 40)
        consider(record.environment, exact: 70, prefix: 45, contains: 25)
        for tag in record.tags { consider(tag, exact: 60, prefix: 40, contains: 25) }
        consider(record.title, exact: 60, prefix: 45, contains: 35)
        consider(record.envName, exact: 60, prefix: 40, contains: 30)
        consider(record.kind.rawValue, exact: 30, prefix: 20, contains: 10)
        for host in record.hosts { consider(host.host, exact: 50, prefix: 35, contains: 30) }
        for field in record.fields {
            consider(field.name, exact: 20, prefix: 12, contains: 8)
            // Plain values are searchable. Secret values are sealed and
            // cannot be.
            consider(field.plainValue, exact: 40, prefix: 25, contains: 15)
        }
        consider(record.notes, exact: 20, prefix: 12, contains: 10)

        if best == 0, term.count >= 3, isSubsequence(term, of: Ref.slug(record.ref.path)) {
            best = 5
        }
        return best
    }

    /// True if the characters of `needle` appear in `haystack` in order.
    static func isSubsequence(_ needle: String, of haystack: String) -> Bool {
        var remaining = Substring(needle)
        for character in haystack {
            guard let next = remaining.first else { return true }
            if character == next { remaining = remaining.dropFirst() }
        }
        return remaining.isEmpty
    }
}
