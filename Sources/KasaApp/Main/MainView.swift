import KasaCore
import SwiftUI

/// The main window: the pages in a sidebar, one of them at a time beside it.
struct MainView: View {
    let store: AppStore
    @Bindable var navigation: MainNavigation
    let hotkeys: HotkeyController

    var body: some View {
        NavigationSplitView {
            List(selection: $navigation.section) {
                ForEach(MainSection.allCases) { section in
                    Label(section.title, systemImage: section.symbol)
                        .badge(badge(for: section))
                        .tag(section)
                }
            }
            .navigationSplitViewColumnWidth(min: 170, ideal: 190, max: 240)
        } detail: {
            VStack(spacing: 0) {
                DevelopmentBanner(options: store.options)
                page
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                if let flash = store.flash {
                    Divider()
                    FlashLine(flash: flash)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 7)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.bar)
                }
            }
        }
        .environment(store)
        .frame(minWidth: 860, minHeight: 520)
    }

    @ViewBuilder
    private var page: some View {
        switch store.phase {
        case .starting:
            ProgressView("Opening the vault…")
        case .failed(let message):
            ContentUnavailableView {
                Label("\(Brand.displayName) could not start", systemImage: "exclamationmark.triangle")
            } description: {
                Text(verbatim: message)
            }
        case .running:
            switch navigation.section ?? .records {
            case .records: RecordsPage(navigation: navigation)
            case .approvals: ApprovalsPage()
            case .activity: ActivityPage()
            case .rules: RulesPage()
            case .settings: SettingsPage(hotkeys: hotkeys)
            }
        }
    }

    private func badge(for section: MainSection) -> Int {
        switch section {
        case .records: return store.records.count
        case .approvals: return store.grants.count
        case .rules: return store.rules.count
        case .activity, .settings: return 0
        }
    }
}

/// The list of records and the details of the selected one.
struct RecordsPage: View {
    @Environment(AppStore.self) private var store
    @Bindable var navigation: MainNavigation

    var body: some View {
        let listing = RecordListModel.listing(
            all: store.records, query: navigation.query, kinds: navigation.kinds,
            search: { store.search($0) })

        HSplitView {
            RecordListView(listing: listing, selection: $navigation.selection, hasRecords: !store.records.isEmpty) {
                navigation.isAdding = true
            }
            .frame(minWidth: 250, idealWidth: 300, maxWidth: 420, maxHeight: .infinity)

            detail
                .frame(minWidth: 460, maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle("Records")
        .searchable(text: $navigation.query, placement: .toolbar, prompt: "Search records")
        .toolbar {
            ToolbarItem {
                kindMenu
            }
            ToolbarItem {
                Button {
                    navigation.isAdding = true
                } label: {
                    Label("Add Record", systemImage: "plus")
                }
                .help("Add a record")
            }
        }
        .sheet(isPresented: $navigation.isAdding) {
            AddRecordSheet { added in
                navigation.show(added.ref)
            }
            .environment(store)
        }
    }

    @ViewBuilder
    private var detail: some View {
        if let record = store.record(navigation.selection) {
            RecordDetailView(record: record) { renamed in
                navigation.selection = renamed
            }
            // A new record starts clean: nothing revealed, nothing half
            // edited carries over from the one shown before.
            .id(record.ref)
        } else {
            ContentUnavailableView(
                "No Record Selected", systemImage: "key",
                description: Text("Pick a record to see what it is for and how it may be used."))
        }
    }

    private var kindMenu: some View {
        Menu {
            Button {
                navigation.kinds = []
            } label: {
                if navigation.kinds.isEmpty {
                    Label("All Kinds", systemImage: "checkmark")
                } else {
                    Text("All Kinds")
                }
            }
            Divider()
            ForEach(RecordListModel.kinds(in: store.records), id: \.self) { kind in
                Toggle(kind.displayName, isOn: Binding(
                    get: { navigation.kinds.contains(kind) },
                    set: { isOn in
                        if isOn {
                            navigation.kinds.insert(kind)
                        } else {
                            navigation.kinds.remove(kind)
                        }
                    }))
            }
        } label: {
            Label(
                "Kinds",
                systemImage: navigation.kinds.isEmpty
                    ? "line.3.horizontal.decrease.circle" : "line.3.horizontal.decrease.circle.fill")
        }
        .help("Show only some kinds of record")
    }
}

/// The records, under their projects or in the order they match a search.
struct RecordListView: View {
    let listing: RecordListModel.Listing
    @Binding var selection: Ref?
    let hasRecords: Bool
    var onAdd: () -> Void

    var body: some View {
        List(selection: $selection) {
            switch listing {
            case .grouped(let groups):
                ForEach(groups) { group in
                    Section {
                        ForEach(group.records) { record in
                            RecordRow(record: record, name: RecordListModel.name(inGroup: record.ref))
                                .tag(record.ref)
                        }
                    } header: {
                        Text(verbatim: group.title)
                    }
                }
            case .ranked(let records):
                ForEach(records) { record in
                    RecordRow(record: record, name: record.ref.path)
                        .tag(record.ref)
                }
            }
        }
        .overlay {
            if listing.isEmpty {
                if hasRecords {
                    ContentUnavailableView(
                        "No Matches", systemImage: "magnifyingglass",
                        description: Text("No record matches the search and the chosen kinds."))
                } else {
                    ContentUnavailableView {
                        Label("No Records Yet", systemImage: "key")
                    } description: {
                        Text("Add a key, a token or a login. Agents can then use it without ever reading it.")
                    } actions: {
                        Button("Add a Record…", action: onAdd)
                    }
                }
            }
        }
    }
}

private struct RecordRow: View {
    let record: RecordInfo
    let name: String

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: record.kind.symbol)
                .frame(width: 20)
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: name)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(verbatim: RecordListModel.subtitle(of: record))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
            if record.level != .standard {
                Image(systemName: LevelInfo.symbol(record.level))
                    .foregroundStyle(.secondary)
                    .help(LevelInfo.title(record.level))
                    .accessibilityLabel(LevelInfo.title(record.level))
            }
        }
        .padding(.vertical, 2)
    }
}

/// The pages of the main window.
enum MainSection: String, CaseIterable, Identifiable {
    case records
    case approvals
    case activity
    case rules
    case settings

    var id: String { rawValue }

    var title: String {
        switch self {
        case .records: return "Records"
        case .approvals: return "Approvals"
        case .activity: return "Activity"
        case .rules: return "Rules"
        case .settings: return "Settings"
        }
    }

    var symbol: String {
        switch self {
        case .records: return "key"
        case .approvals: return "checkmark.shield"
        case .activity: return "list.bullet.rectangle"
        case .rules: return "hand.raised"
        case .settings: return "gearshape"
        }
    }
}

/// Where the main window is: which page, which record, which search.
@MainActor
@Observable
final class MainNavigation {
    var section: MainSection? = .records
    /// The record whose details are shown.
    var selection: Ref?
    var query = ""
    /// The kinds to list. Empty means all.
    var kinds: Set<RecordKind> = []
    /// True while the form for a new record is up.
    var isAdding = false

    /// Goes to a record, whatever was being looked at.
    func show(_ ref: Ref) {
        section = .records
        query = ""
        kinds = []
        selection = ref
    }
}
