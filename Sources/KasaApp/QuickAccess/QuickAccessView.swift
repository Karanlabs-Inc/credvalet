import AppKit
import KasaCore
import SwiftUI

/// Search and copy, without opening a window: the content of the menu bar
/// panel and of the panel the global shortcut opens.
///
/// It is driven from the keyboard. The search field has the focus from the
/// start; the arrow keys move through the matches, Return copies the
/// selected record's value, and Escape closes the panel.
struct QuickAccessView: View {
    let store: AppStore
    @Bindable var model: QuickAccessModel
    /// Closes the window this view is in.
    var onClose: () -> Void
    /// Opens the main window, at a record if one is given.
    var onOpenMain: (Ref?) -> Void

    @FocusState private var searchFocused: Bool
    @State private var window: NSWindow?

    static let width: CGFloat = 468
    static let listHeight: CGFloat = 296

    var body: some View {
        VStack(spacing: 0) {
            DevelopmentBanner(options: store.options)
            searchField
            Hairline()
            results
                .frame(minHeight: Self.listHeight, maxHeight: .infinity)
            Hairline()
            bottomBar
        }
        .frame(width: Self.width)
        .background(Theme.panelBg)
        .background(KeyDownMonitor(handler: handleKey))
        .background(WindowReader { window = $0 })
        .onAppear(perform: begin)
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { notification in
            // The panel is reused. Each time it comes up it starts over.
            guard let window, (notification.object as? NSWindow) === window else { return }
            begin()
        }
        .onChange(of: store.revision) { model.recordsChanged() }
    }

    private func begin() {
        model.opened()
        searchFocused = true
    }

    // MARK: Parts

    private var searchField: some View {
        HStack(spacing: 10) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 14.5, weight: .medium))
                .foregroundStyle(searchFocused ? Theme.accent : Theme.textTertiary)
                .accessibilityHidden(true)

            TextField(
                "",
                text: $model.query,
                prompt: Text("Search records…").foregroundStyle(Theme.textTertiary)
            )
            .textFieldStyle(.plain)
            .font(.system(size: 15.5, weight: .regular))
            .foregroundStyle(Theme.textPrimary)
            .focused($searchFocused)
            .accessibilityLabel("Search records")

            if !model.query.isEmpty {
                Button {
                    model.query = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 13))
                        .foregroundStyle(Theme.textTertiary)
                }
                .buttonStyle(.plain)
                .help("Clear search")
            }

            Keycap(text: "ESC", fontSize: 9.5)
        }
        .padding(.horizontal, 16)
        .frame(height: 50)
    }

    @ViewBuilder
    private var results: some View {
        if model.results.isEmpty {
            emptyState
        } else {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(spacing: 3) {
                        ForEach(model.results) { record in
                            QuickAccessRow(record: record, selected: record.ref == model.selection)
                                .id(record.ref)
                                .onTapGesture { model.select(record.ref) }
                        }
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 8)
                }
                .onChange(of: model.selection) { _, selection in
                    if let selection { proxy.scrollTo(selection) }
                }
            }
        }
    }

    private var emptyState: some View {
        KasaEmptyState(
            symbol: store.records.isEmpty ? "key.fill" : "magnifyingglass",
            title: store.records.isEmpty ? "No Records Yet" : "No Matches",
            message: store.records.isEmpty
                ? "Add a key, token, or server to start using Kasa."
                : "No record matches “\(Shown.line(model.query, limit: 40))”.",
            actionTitle: store.records.isEmpty ? "Add a Record…" : nil,
            action: store.records.isEmpty ? { onOpenMain(nil) } : nil
        )
    }

    private var bottomBar: some View {
        VStack(spacing: 0) {
            // Keyboard-first action strip
            HStack(spacing: 4) {
                paletteAction("Copy Value", key: "⏎", action: copyValue)
                    .help("Copy the value. Asks for Touch ID or your password. The clipboard is cleared after 30 seconds.")
                paletteAction("Copy Ref", key: "⇧⏎", action: copyReference)
                    .help("Copy the kasa:// reference. It names the record and holds no secret.")
                Spacer(minLength: 4)
                paletteAction("Open", key: "⌘⏎", action: openSelected)
                    .help("Open the record in the main window.")
            }
            .disabled(model.selected == nil)
            .padding(.horizontal, 10)
            .padding(.vertical, 7)

            Hairline(color: Theme.subtleDivider)

            // Quiet status + utility links
            HStack(spacing: 10) {
                if let flash = store.flash {
                    FlashLine(flash: flash)
                } else {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(store.grants.isEmpty ? Theme.textTertiary.opacity(0.45) : Theme.emerald)
                            .frame(width: 6, height: 6)
                        Text(verbatim: GrantListing.summary(count: store.grants.count))
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(Theme.textSecondary)
                    }
                }
                Spacer(minLength: 4)
                Button("Open \(Brand.displayName)") { onOpenMain(nil) }
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(Theme.textSecondary)
                    .buttonStyle(.plain)
                Text("·")
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.textTertiary)
                Button("Quit") { AppController.shared.quit() }
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(Theme.textSecondary)
                    .buttonStyle(.plain)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
        }
        .background(Theme.panelFooterBg)
    }

    private func paletteAction(_ title: String, key: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Text(verbatim: title)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Theme.textPrimary)
                Keycap(text: key, fontSize: 10)
            }
            .lineLimit(1)
            .fixedSize()
        }
        .kasaButton(.ghost, size: .compact)
        .accessibilityLabel(title)
    }

    // MARK: Actions

    private func handleKey(_ event: NSEvent) -> Bool {
        let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        switch event.keyCode {
        case 125:
            model.moveSelection(by: 1)
            return true
        case 126:
            model.moveSelection(by: -1)
            return true
        case 36, 76:
            if flags.contains(.command) {
                openSelected()
            } else if flags.contains(.shift) {
                copyReference()
            } else {
                copyValue()
            }
            return true
        case 53:
            onClose()
            return true
        default:
            return false
        }
    }

    private func copyValue() {
        guard let record = model.selected else { return }
        let close = onClose
        Task {
            // The daemon asks for Touch ID. The panel may lose the
            // keyboard to that dialog and close; the copy goes on.
            if await store.copyValue(of: record.ref) { close() }
        }
    }

    private func copyReference() {
        guard let record = model.selected else { return }
        store.copyText(UsageHints.reference(record.ref), saying: "Copied the reference to \(record.ref.path).")
    }

    private func openSelected() {
        guard let record = model.selected else { return }
        onOpenMain(record.ref)
    }
}

/// One match in the list.
private struct QuickAccessRow: View {
    let record: RecordInfo
    let selected: Bool

    @State private var hovered = false

    var body: some View {
        HStack(spacing: 11) {
            IconBadge(
                symbol: record.kind.filledSymbol,
                tint: record.kind.tint,
                size: 28,
                iconSize: 12.5
            )

            VStack(alignment: .leading, spacing: 1.5) {
                RefPathText(ref: record.ref, fontSize: 13)
                Text(verbatim: RecordListModel.subtitle(of: record))
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.textSecondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 6)

            if record.level != .standard {
                Image(systemName: LevelInfo.symbol(record.level))
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(record.level.tint)
                    .help(LevelInfo.title(record.level))
                    .accessibilityLabel(LevelInfo.title(record.level))
            }

            if selected {
                Keycap(text: "⏎", fontSize: 10)
            }
        }
        .padding(.horizontal, 10)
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
        .onHover { hovered = $0 }
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

/// What the menu bar item opens.
struct MenuBarContent: View {
    let controller: AppController
    @State private var model: QuickAccessModel
    @State private var window: NSWindow?

    init(controller: AppController) {
        self.controller = controller
        let store = controller.store
        _model = State(initialValue: QuickAccessModel(search: { store.search($0) }))
    }

    var body: some View {
        Group {
            switch controller.store.phase {
            case .running:
                QuickAccessView(
                    store: controller.store, model: model,
                    onClose: { window?.close() },
                    onOpenMain: { ref in
                        window?.close()
                        controller.openMainWindow(record: ref)
                    })
            case .starting:
                notice(symbol: "hourglass", tint: Theme.accent, title: "Opening the vault…", message: nil)
            case .failed(let message):
                notice(
                    symbol: "exclamationmark.triangle.fill",
                    tint: Theme.amber,
                    title: "\(Brand.displayName) could not start",
                    message: message)
            }
        }
        .background(WindowReader { window = $0 })
    }

    private func notice(symbol: String, tint: Color, title: String, message: String?) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            DevelopmentBanner(options: controller.store.options)
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 10) {
                    IconBadge(symbol: symbol, tint: tint, size: 30, iconSize: 13)
                    Text(verbatim: title)
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(Theme.textPrimary)
                }
                if let message {
                    Text(verbatim: message)
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.textSecondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    Spacer()
                    Button("Quit \(Brand.displayName)") { controller.quit() }
                        .kasaButton(.secondary, size: .compact)
                }
            }
            .padding(16)
        }
        .frame(width: QuickAccessView.width)
        .background(Theme.panelBg)
    }
}

/// The menu bar item itself.
struct MenuBarLabel: View {
    let store: AppStore

    var body: some View {
        // The warning is part of the icon, so it is on screen for as long
        // as the app runs in a way that is not safe for real secrets.
        if let warning = store.options.shortWarning {
            Image(systemName: "exclamationmark.triangle.fill")
            Text(verbatim: "\(Brand.displayName): \(warning)")
        } else if case .failed = store.phase {
            Image(systemName: "key.slash")
                .accessibilityLabel("\(Brand.displayName) could not start")
        } else if store.flash?.kind == .done {
            Image(systemName: "checkmark.circle.fill")
                .accessibilityLabel(Brand.displayName)
        } else {
            Image(systemName: "key.fill")
                .accessibilityLabel(Brand.displayName)
        }
    }
}

/// The search panel the global shortcut opens.
///
/// The menu bar item's own panel cannot be opened from code, so the
/// shortcut brings up this one, with the same content.
@MainActor
final class QuickAccessPanelController: NSObject, NSWindowDelegate {
    private unowned let controller: AppController
    private var panel: FloatingPanel?
    private let model: QuickAccessModel

    init(controller: AppController) {
        self.controller = controller
        let store = controller.store
        model = QuickAccessModel(search: { store.search($0) })
    }

    var isVisible: Bool { panel?.isVisible ?? false }

    func toggle() {
        if isVisible {
            close()
        } else {
            show()
        }
    }

    func show() {
        // Nothing to search before the vault is open, and nothing after
        // it failed to: the main window says which.
        guard controller.store.phase == .running else {
            controller.openMainWindow()
            return
        }
        let panel = self.panel ?? makePanel()
        self.panel = panel
        panel.placeOnActiveScreen()
        panel.makeKeyAndOrderFront(nil)
        panel.orderFrontRegardless()
    }

    func close() {
        panel?.orderOut(nil)
    }

    /// A click anywhere else puts it away, like a menu.
    func windowDidResignKey(_ notification: Notification) {
        close()
    }

    private func makePanel() -> FloatingPanel {
        let view = QuickAccessView(
            store: controller.store, model: model,
            onClose: { [weak self] in self?.close() },
            onOpenMain: { [weak self] ref in
                self?.close()
                self?.controller.openMainWindow(record: ref)
            })
        let host = NSHostingController(rootView: view)
        host.safeAreaRegions = []
        host.sizingOptions = []
        let panel = FloatingPanel.make(size: host.view.fittingSize, content: host)
        panel.delegate = self
        return panel
    }
}
