import KasaCore
import SwiftUI

/// The main window: a calm navigation rail beside the active page.
struct MainView: View {
    let store: AppStore
    @Bindable var navigation: MainNavigation
    let hotkeys: HotkeyController

    var body: some View {
        HStack(spacing: 0) {
            sidebar
            VerticalHairline()
            workspace
        }
        .background(Theme.canvasBg)
        .ignoresSafeArea(.all, edges: .top)
        .environment(store)
        .frame(minWidth: 880, minHeight: 540)
    }

    // MARK: Sidebar

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Room for the macOS window buttons in the transparent title bar.
            Color.clear.frame(height: 36)

            // Brand header
            HStack(spacing: 9) {
                KasaBrandMark(size: 24)
                VStack(alignment: .leading, spacing: 1) {
                    Text(verbatim: Brand.displayName)
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(Theme.textPrimary)
                    HStack(spacing: 5) {
                        Circle()
                            .fill(vaultStatusColor)
                            .frame(width: 6, height: 6)
                        Text(verbatim: vaultStatusLabel)
                            .font(.system(size: 10.5, weight: .medium))
                            .foregroundStyle(Theme.textTertiary)
                    }
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 14)
            .padding(.bottom, 16)

            // Primary sections
            VStack(spacing: 2) {
                ForEach([MainSection.records, .approvals, .activity, .rules]) { section in
                    SidebarNavRow(
                        section: section,
                        selected: (navigation.section ?? .records) == section,
                        badge: badge(for: section),
                        highlightBadge: section == .approvals && !store.grants.isEmpty
                    ) {
                        navigation.section = section
                    }
                }
            }
            .padding(.horizontal, 8)

            Spacer(minLength: 12)

            // Bottom utility section
            VStack(spacing: 2) {
                SidebarNavRow(
                    section: .settings,
                    selected: navigation.section == .settings,
                    badge: 0,
                    highlightBadge: false
                ) {
                    navigation.section = .settings
                }
            }
            .padding(.horizontal, 8)
            .padding(.bottom, 10)

            Hairline(color: Theme.subtleDivider, inset: 12)

            HStack(spacing: 6) {
                Text("Quick Search")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(Theme.textTertiary)
                Spacer(minLength: 4)
                if let hotkey = hotkeys.setting.hotkey {
                    Keycap(text: hotkey.display, fontSize: 10)
                } else {
                    Text("Off")
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundStyle(Theme.textTertiary)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 11)
        }
        .frame(width: 204)
        .frame(maxHeight: .infinity)
        .background(Theme.sidebarBg)
    }

    private var vaultStatusColor: Color {
        switch store.phase {
        case .starting: return Theme.amber
        case .failed: return Theme.crimson
        case .running: return store.options.isDevelopment ? Theme.amber : Theme.emerald
        }
    }

    private var vaultStatusLabel: String {
        switch store.phase {
        case .starting: return "Opening…"
        case .failed: return "Unavailable"
        case .running: return store.options.isDevelopment ? "Dev vault" : "Vault active"
        }
    }

    // MARK: Workspace

    private var workspace: some View {
        VStack(spacing: 0) {
            DevelopmentBanner(options: store.options)
            ZStack(alignment: .bottomTrailing) {
                page
                    .frame(maxWidth: .infinity, maxHeight: .infinity)

                if let flash = store.flash {
                    FlashLine(flash: flash)
                        .padding(.horizontal, 13)
                        .padding(.vertical, 9)
                        .background(Theme.cardElevatedBg, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .strokeBorder(Theme.cardBorder, lineWidth: 1)
                        )
                        .shadow(color: Color.black.opacity(0.12), radius: 12, x: 0, y: 4)
                        .padding(16)
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
            .animation(.easeOut(duration: 0.18), value: store.flash?.id)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Theme.canvasBg)
    }

    @ViewBuilder
    private var page: some View {
        switch store.phase {
        case .starting:
            VStack(spacing: 12) {
                ProgressView()
                    .controlSize(.regular)
                Text("Opening the vault…")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(Theme.textSecondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .failed(let message):
            KasaEmptyState(
                symbol: "exclamationmark.triangle",
                title: "\(Brand.displayName) could not start",
                message: message
            )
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

/// One item in the left navigation rail.
private struct SidebarNavRow: View {
    let section: MainSection
    let selected: Bool
    let badge: Int
    let highlightBadge: Bool
    var action: () -> Void

    @State private var hovered = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 9) {
                Image(systemName: selected ? section.filledSymbol : section.symbol)
                    .font(.system(size: 13, weight: selected ? .semibold : .medium))
                    .foregroundStyle(selected ? Theme.accent : Theme.textSecondary)
                    .frame(width: 18)
                Text(verbatim: section.title)
                    .font(.system(size: 13, weight: selected ? .semibold : .medium))
                    .foregroundStyle(selected ? Theme.textPrimary : Theme.textSecondary)
                Spacer(minLength: 4)
                if badge > 0 {
                    Text(verbatim: "\(badge)")
                        .font(.system(size: 11, weight: .semibold).monospacedDigit())
                        .foregroundStyle(highlightBadge ? Theme.emerald : (selected ? Theme.textPrimary : Theme.textTertiary))
                        .padding(.horizontal, 6.5)
                        .padding(.vertical, 1.5)
                        .background(
                            highlightBadge
                                ? Theme.emeraldSoft
                                : (selected ? Theme.cardElevatedBg : Theme.searchWellBg),
                            in: Capsule()
                        )
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(
                selected
                    ? Theme.navSelectedBg
                    : (hovered ? Theme.hoverBg : .clear),
                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
            )
            .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
        .buttonStyle(.plain)
        .onHover { hovered = $0 }
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

// MARK: - Records Page

/// The list of records and the details of the selected one.
struct RecordsPage: View {
    @Environment(AppStore.self) private var store
    @Bindable var navigation: MainNavigation

    var body: some View {
        let listing = RecordListModel.listing(
            all: store.records, query: navigation.query, kinds: navigation.kinds,
            search: { store.search($0) })

        HStack(spacing: 0) {
            listColumn(listing: listing)
                .frame(width: 288)
            VerticalHairline()
            detail
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .sheet(isPresented: $navigation.isAdding) {
            AddRecordSheet { added in
                navigation.show(added.ref)
            }
            .environment(store)
        }
    }

    private func listColumn(listing: RecordListModel.Listing) -> some View {
        VStack(spacing: 0) {
            // Top bar: search well, filter menu, add button
            HStack(spacing: 7) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(Theme.textTertiary)
                        .accessibilityHidden(true)
                    TextField("Search…", text: $navigation.query)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12.5))
                        .foregroundStyle(Theme.textPrimary)
                    if !navigation.query.isEmpty {
                        Button {
                            navigation.query = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.system(size: 11.5))
                                .foregroundStyle(Theme.textTertiary)
                        }
                        .buttonStyle(.plain)
                        .help("Clear search")
                    }
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 6)
                .background(Theme.searchWellBg, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(Theme.subtleDivider, lineWidth: 1)
                )

                kindMenu

                Button {
                    navigation.isAdding = true
                } label: {
                    Image(systemName: "plus")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(.white)
                        .frame(width: 28, height: 28)
                        .background(Theme.accent, in: RoundedRectangle(cornerRadius: 7.5, style: .continuous))
                }
                .buttonStyle(.plain)
                .keyboardShortcut("n", modifiers: .command)
                .help("Add a record (⌘N)")
                .accessibilityLabel("Add Record")
            }
            .padding(.horizontal, 11)
            .frame(height: Theme.headerHeight)

            Hairline()

            if !navigation.kinds.isEmpty {
                activeFilterStrip
                Hairline(color: Theme.subtleDivider)
            }

            RecordListView(listing: listing, selection: $navigation.selection, hasRecords: !store.records.isEmpty) {
                navigation.isAdding = true
            }
        }
        .background(Theme.listBg)
    }

    private var activeFilterStrip: some View {
        HStack(spacing: 6) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 5) {
                    ForEach(Array(navigation.kinds).sorted(by: { $0.rawValue < $1.rawValue }), id: \.self) { kind in
                        Chip(text: kind.displayName, symbol: kind.symbol, tint: kind.tint)
                    }
                }
            }
            Button("Clear") {
                navigation.kinds = []
            }
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(Theme.textSecondary)
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 7)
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
            VStack(spacing: 0) {
                HStack {
                    Spacer()
                }
                .frame(height: Theme.headerHeight)
                Hairline()
                KasaEmptyState(
                    symbol: "key.viewfinder",
                    title: "No Record Selected",
                    message: "Pick a record from the list to inspect its fields, routing, and agent permissions."
                )
            }
            .background(Theme.canvasBg)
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
            Image(systemName: "line.3.horizontal.decrease")
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(navigation.kinds.isEmpty ? Theme.textSecondary : Theme.accent)
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .frame(width: 28, height: 28)
        .background(
            navigation.kinds.isEmpty ? Theme.searchWellBg : Theme.accentSoft,
            in: RoundedRectangle(cornerRadius: 7.5, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 7.5, style: .continuous)
                .strokeBorder(
                    navigation.kinds.isEmpty ? Theme.subtleDivider : Theme.accent.opacity(0.3),
                    lineWidth: 1
                )
        )
        .help("Filter by record kind")
        .accessibilityLabel("Kinds")
    }
}

/// The records, under their projects or in the order they match a search.
struct RecordListView: View {
    let listing: RecordListModel.Listing
    @Binding var selection: Ref?
    let hasRecords: Bool
    var onAdd: () -> Void

    var body: some View {
        if listing.isEmpty {
            if hasRecords {
                KasaEmptyState(
                    symbol: "magnifyingglass",
                    title: "No Matches",
                    message: "No record matches your search and active kind filter."
                )
            } else {
                KasaEmptyState(
                    symbol: "key.fill",
                    title: "No Records Yet",
                    message: "Add an API key, token, SSH key, or server so agents can use it safely.",
                    actionTitle: "Add a Record…",
                    action: onAdd
                )
            }
        } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    switch listing {
                    case .grouped(let groups):
                        ForEach(Array(groups.enumerated()), id: \.element.id) { index, group in
                            HStack {
                                Text(verbatim: group.title.uppercased())
                                    .font(.system(size: 10.5, weight: .semibold))
                                    .tracking(0.65)
                                    .foregroundStyle(Theme.textTertiary)
                                Spacer(minLength: 4)
                                Text(verbatim: "\(group.records.count)")
                                    .font(.system(size: 10.5, weight: .medium).monospacedDigit())
                                    .foregroundStyle(Theme.textTertiary.opacity(0.75))
                            }
                            .padding(.horizontal, 12)
                            .padding(.top, index == 0 ? 10 : 14)
                            .padding(.bottom, 4)

                            ForEach(group.records) { record in
                                RecordRow(
                                    record: record,
                                    name: RecordListModel.name(inGroup: record.ref),
                                    selected: selection == record.ref
                                ) {
                                    selection = record.ref
                                }
                            }
                        }
                    case .ranked(let records):
                        Color.clear.frame(height: 6)
                        ForEach(records) { record in
                            RecordRow(
                                record: record,
                                name: record.ref.path,
                                selected: selection == record.ref
                            ) {
                                selection = record.ref
                            }
                        }
                    }
                }
                .padding(.horizontal, 8)
                .padding(.bottom, 14)
            }
        }
    }
}

private struct RecordRow: View {
    let record: RecordInfo
    let name: String
    let selected: Bool
    var onSelect: () -> Void

    @State private var hovered = false

    var body: some View {
        Button(action: onSelect) {
            HStack(spacing: 10) {
                IconBadge(
                    symbol: record.kind.filledSymbol,
                    tint: record.kind.tint,
                    size: 28,
                    iconSize: 12.5
                )

                VStack(alignment: .leading, spacing: 1.5) {
                    Text(verbatim: name)
                        .font(.system(size: 13, weight: selected ? .semibold : .medium))
                        .foregroundStyle(Theme.textPrimary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Text(verbatim: RecordListModel.subtitle(of: record))
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.textSecondary)
                        .lineLimit(1)
                }

                Spacer(minLength: 4)

                if record.level != .standard {
                    Image(systemName: LevelInfo.symbol(record.level))
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(record.level.tint)
                        .help(LevelInfo.title(record.level))
                        .accessibilityLabel(LevelInfo.title(record.level))
                }
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 7)
            .background(
                selected
                    ? Theme.rowSelectedBg
                    : (hovered ? Theme.hoverBg : .clear),
                in: RoundedRectangle(cornerRadius: 8.5, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8.5, style: .continuous)
                    .strokeBorder(selected ? Theme.rowSelectedBorder : .clear, lineWidth: 1)
            )
            .contentShape(RoundedRectangle(cornerRadius: 8.5, style: .continuous))
        }
        .buttonStyle(.plain)
        .onHover { hovered = $0 }
        .accessibilityAddTraits(selected ? .isSelected : [])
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
        case .activity: return "clock.arrow.circlepath"
        case .rules: return "hand.raised"
        case .settings: return "gearshape"
        }
    }

    var filledSymbol: String {
        switch self {
        case .records: return "key.fill"
        case .approvals: return "checkmark.shield.fill"
        case .activity: return "clock.arrow.circlepath"
        case .rules: return "hand.raised.fill"
        case .settings: return "gearshape.fill"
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
