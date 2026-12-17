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

    static let width: CGFloat = 430
    static let listHeight: CGFloat = 270

    var body: some View {
        VStack(spacing: 0) {
            DevelopmentBanner(options: store.options)
            searchField
            Divider()
            results
                .frame(height: Self.listHeight)
            Divider()
            actions
            Divider()
            footer
        }
        .frame(width: Self.width)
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
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            TextField("Search records", text: $model.query)
                .textFieldStyle(.plain)
                .font(.title3)
                .focused($searchFocused)
                .accessibilityLabel("Search records")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    @ViewBuilder
    private var results: some View {
        if model.results.isEmpty {
            emptyState
        } else {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(spacing: 1) {
                        ForEach(model.results) { record in
                            QuickAccessRow(record: record, selected: record.ref == model.selection)
                                .id(record.ref)
                                .onTapGesture { model.select(record.ref) }
                        }
                    }
                    .padding(6)
                }
                .onChange(of: model.selection) { _, selection in
                    if let selection { proxy.scrollTo(selection) }
                }
            }
        }
    }

    private var emptyState: some View {
        VStack(spacing: 8) {
            Image(systemName: store.records.isEmpty ? "key" : "magnifyingglass")
                .font(.largeTitle)
                .foregroundStyle(.tertiary)
                .accessibilityHidden(true)
            if store.records.isEmpty {
                Text("No records yet")
                    .font(.headline)
                Button("Add a Record…") { onOpenMain(nil) }
            } else {
                Text("No record matches")
                    .font(.headline)
                Text(verbatim: Shown.line(model.query, limit: 60))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding()
    }

    private var actions: some View {
        HStack(spacing: 8) {
            actionButton("Copy Value", key: "⏎", action: copyValue)
                .help("Copy the value. Asks for Touch ID or your password. The clipboard is cleared after 30 seconds.")
            actionButton("Copy Reference", key: "⇧⏎", action: copyReference)
                .help("Copy the kasa:// reference. It names the record and holds no secret.")
            Spacer(minLength: 0)
            actionButton("Open", key: "⌘⏎", action: openSelected)
                .help("Open the record in the main window.")
        }
        .disabled(model.selected == nil)
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
    }

    /// A button that says which key does the same. Three of them share the
    /// width of the panel, so they carry no symbol, and none gives up part
    /// of its title to the others.
    private func actionButton(_ title: String, key: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Text(verbatim: title)
                Text(verbatim: key).foregroundStyle(.secondary)
            }
            .lineLimit(1)
            .fixedSize()
        }
        .accessibilityLabel(title)
    }

    private var footer: some View {
        HStack(spacing: 10) {
            if let flash = store.flash {
                FlashLine(flash: flash)
            } else {
                Label {
                    Text(verbatim: GrantListing.summary(count: store.grants.count))
                } icon: {
                    Image(systemName: "checkmark.shield")
                }
                .font(.callout)
                .foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
            Button("Open \(Brand.displayName)") { onOpenMain(nil) }
            Button("Quit") { AppController.shared.quit() }
        }
        .buttonStyle(.borderless)
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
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

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: record.kind.symbol)
                .frame(width: 20)
                .foregroundStyle(selected ? AnyShapeStyle(selectedText) : AnyShapeStyle(.secondary))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: record.ref.path)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(verbatim: RecordListModel.subtitle(of: record))
                    .font(.caption)
                    .foregroundStyle(selected ? AnyShapeStyle(selectedText.opacity(0.8)) : AnyShapeStyle(.secondary))
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
            if record.level != .standard {
                Image(systemName: LevelInfo.symbol(record.level))
                    .foregroundStyle(selected ? AnyShapeStyle(selectedText) : AnyShapeStyle(.secondary))
                    .help(LevelInfo.title(record.level))
                    .accessibilityLabel(LevelInfo.title(record.level))
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .foregroundStyle(selected ? selectedText : Color.primary)
        .background(
            selected ? Color(nsColor: .selectedContentBackgroundColor) : Color.clear,
            in: RoundedRectangle(cornerRadius: 6))
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var selectedText: Color { Color(nsColor: .alternateSelectedControlTextColor) }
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
                notice(symbol: "hourglass", title: "Opening the vault…", message: nil)
            case .failed(let message):
                notice(
                    symbol: "exclamationmark.triangle.fill",
                    title: "\(Brand.displayName) could not start", message: message)
            }
        }
        .background(WindowReader { window = $0 })
    }

    private func notice(symbol: String, title: String, message: String?) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            DevelopmentBanner(options: controller.store.options)
            Label {
                Text(verbatim: title).font(.headline)
            } icon: {
                Image(systemName: symbol)
            }
            if let message {
                Text(verbatim: message)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Quit \(Brand.displayName)") { controller.quit() }
            }
        }
        .padding(14)
        .frame(width: QuickAccessView.width)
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
            .ignoresSafeArea()
        let host = NSHostingController(rootView: view)
        let panel = FloatingPanel.make(size: host.view.fittingSize, content: host)
        panel.delegate = self
        return panel
    }
}
