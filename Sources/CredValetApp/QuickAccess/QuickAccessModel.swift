import Foundation
import CredValetCore
import Observation

/// The search behind the menu bar panel: what was typed, what matches, and
/// which match the keyboard is on.
@MainActor
@Observable
final class QuickAccessModel {
    /// What the person typed.
    var query = "" {
        didSet {
            guard query != oldValue else { return }
            // A new search starts at its best match.
            load()
            selection = results.first?.ref
        }
    }

    /// The matches in the order they are listed: best first for a search.
    /// For an empty search, the records used last and then the rest by
    /// name.
    private(set) var results: [RecordInfo] = []
    /// How many of `results`, from the top, are listed first because they
    /// were used recently. None of them for a search.
    private(set) var recentCount = 0
    /// True if an empty search lists recently used records first. A panel
    /// that keeps its size through a search asks this, and not what is
    /// listed at the moment.
    private(set) var listsRecent = false
    /// The record the arrow keys are on.
    private(set) var selection: Ref?

    /// The most records listed. More than a person reads in a menu.
    static let limit = 60

    @ObservationIgnored private let search: (String) -> [RecordInfo]
    @ObservationIgnored private let recent: () -> [String]
    /// The recently used records as they were when the panel came up.
    @ObservationIgnored private var recentNames: [String] = []

    /// - Parameters:
    ///   - search: finds the records that match a query, best first, and
    ///     returns all of them for an empty one.
    ///   - recent: the names of the records used last, newest first.
    init(search: @escaping (String) -> [RecordInfo], recent: @escaping () -> [String] = { [] }) {
        self.search = search
        self.recent = recent
    }

    var selected: RecordInfo? {
        guard let selection else { return nil }
        return results.first { $0.ref == selection }
    }

    /// The records listed as recently used.
    var recentResults: ArraySlice<RecordInfo> { results.prefix(recentCount) }
    /// The records listed after them.
    var otherResults: ArraySlice<RecordInfo> { results.dropFirst(recentCount) }

    /// The panel was opened: start from an empty search, at the top.
    ///
    /// Which records count as recent is settled here and stays so until
    /// the panel comes up again. An agent that uses a record while the
    /// panel is open must not move the rows under the pointer.
    func opened() {
        recentNames = recent()
        if query.isEmpty {
            load()
            selection = results.first?.ref
        } else {
            query = ""
        }
    }

    /// The vault changed while the panel is open. The selection stays on
    /// its record if that is still listed.
    func recordsChanged() {
        load()
        if selected == nil { selection = results.first?.ref }
    }

    /// Moves the selection down (positive) or up, stopping at the ends.
    func moveSelection(by delta: Int) {
        guard !results.isEmpty else {
            selection = nil
            return
        }
        guard let index = results.firstIndex(where: { $0.ref == selection }) else {
            selection = results.first?.ref
            return
        }
        selection = results[min(max(index + delta, 0), results.count - 1)].ref
    }

    func select(_ ref: Ref) {
        guard results.contains(where: { $0.ref == ref }) else { return }
        selection = ref
    }

    private func load() {
        let all = RecentRecords.arrange(search(""), recent: recentNames)
        listsRecent = all.recentCount > 0
        guard query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            results = Array(search(query).prefix(Self.limit))
            recentCount = 0
            return
        }
        results = Array(all.records.prefix(Self.limit))
        recentCount = min(all.recentCount, results.count)
    }
}
