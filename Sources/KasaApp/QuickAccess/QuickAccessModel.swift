import Foundation
import KasaCore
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

    /// The matches, best first. All records, by name, for an empty search.
    private(set) var results: [RecordInfo] = []
    /// The record the arrow keys are on.
    private(set) var selection: Ref?

    /// The most records listed. More than a person reads in a menu.
    static let limit = 60

    @ObservationIgnored private let search: (String) -> [RecordInfo]

    /// - Parameter search: finds the records that match a query, best
    ///   first, and returns all of them for an empty one.
    init(search: @escaping (String) -> [RecordInfo]) {
        self.search = search
    }

    var selected: RecordInfo? {
        guard let selection else { return nil }
        return results.first { $0.ref == selection }
    }

    /// The panel was opened: start from an empty search, at the top.
    func opened() {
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
        results = Array(search(query).prefix(Self.limit))
    }
}
