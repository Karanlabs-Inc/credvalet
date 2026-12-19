import AppKit
import CredValetCore
import SwiftUI

/// Where the search panel is shown.
///
/// The two are one panel and look alike. They differ in what the hand
/// that opened them is on: the mouse, under the key in the menu bar, or
/// the keyboard, where the shortcut brings the panel up.
enum QuickAccessStyle {
    /// Under the key in the menu bar. As narrow as the system's own
    /// panels there, and without the keys written out.
    case menuBar
    /// In the middle of the screen, opened by the global shortcut. Wider,
    /// and it says which key does what.
    case palette

    var width: CGFloat {
        switch self {
        case .menuBar: return 348
        case .palette: return 468
        }
    }

    var searchHeight: CGFloat {
        switch self {
        case .menuBar: return 44
        case .palette: return 50
        }
    }

    var showsKeys: Bool { self == .palette }
}

/// Where the panel can send the person in the main window.
enum QuickAccessDestination: Equatable {
    case main
    case record(Ref)
    case newRecord
    case approvals
    case settings
}

/// How much room the panel gives its list.
enum QuickAccessLayout {
    /// A row and the gap under it.
    static let rowPitch: CGFloat = 34
    static let rowHeight: CGFloat = 32
    static let headingHeight: CGFloat = 24
    static let listPadding: CGFloat = 6
    /// The list of the palette, whose window keeps one size.
    static let paletteListHeight: CGFloat = 300
    /// Room for the words that stand in for a list with nothing in it.
    static let emptyHeight: CGFloat = 216

    /// The height of the list under the menu bar: as many rows as there
    /// are records, between five and ten of them.
    ///
    /// It goes by what is in the vault and not by what a search finds, so
    /// the panel does not change its size at every letter typed.
    static func menuListHeight(records: Int, listsRecent: Bool) -> CGFloat {
        guard records > 0 else { return emptyHeight }
        let rows = CGFloat(min(max(records, 5), 10))
        return rows * rowPitch + 2 * listPadding + (listsRecent ? 2 * headingHeight : 0)
    }
}

/// Search and copy, without opening a window: the content of the menu bar
/// panel and of the panel the global shortcut opens.
///
/// A click on a record copies its value, and so does Return. The search
/// field has the focus from the start; the arrow keys move through the
/// matches and Escape closes the panel.
///
/// The view paints no background. Under the menu bar the system draws the
/// same material it draws for every other panel there, and the palette
/// puts one of its own behind the view. So the text is written in the
/// system's label colours, which stay readable on whatever shows through.
struct QuickAccessView: View {
    let store: AppStore
    @Bindable var model: QuickAccessModel
    var style: QuickAccessStyle = .menuBar
    /// Closes the window this view is in.
    var onClose: () -> Void
    /// Opens the main window at a place.
    var onOpen: (QuickAccessDestination) -> Void

    @FocusState private var searchFocused: Bool
    @State private var window: NSWindow?

    var body: some View {
        VStack(spacing: 0) {
            DevelopmentBanner(options: store.options)
            searchField
            PanelDivider()
            if !store.grants.isEmpty {
                approvalsInEffect
                PanelDivider()
            }
            list
            PanelDivider()
            footer
        }
        .frame(width: style.width)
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
        HStack(spacing: 9) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 13.5, weight: .medium))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)

            TextField("", text: $model.query, prompt: Text("Search records…"))
                .textFieldStyle(.plain)
                .font(.system(size: style == .palette ? 15.5 : 14))
                .focused($searchFocused)
                .accessibilityLabel("Search records")

            if !model.query.isEmpty {
                Button {
                    model.query = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 12.5))
                        .foregroundStyle(.tertiary)
                }
                .buttonStyle(.plain)
                .help("Clear the search")
                .accessibilityLabel("Clear the search")
            }

            if style.showsKeys {
                Keycap(text: "ESC", fontSize: 9.5)
            }
        }
        .padding(.horizontal, 14)
        .frame(height: style.searchHeight)
    }

    /// Approvals that agents hold right now, and the one click that ends
    /// them. Shown only while there are any.
    private var approvalsInEffect: some View {
        HStack(spacing: 7) {
            Circle()
                .fill(Theme.emerald)
                .frame(width: 6, height: 6)
                .accessibilityHidden(true)
            Button {
                onOpen(.approvals)
            } label: {
                Text(verbatim: GrantListing.summary(count: store.grants.count))
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(.primary)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("See who holds each approval and what it covers.")

            Spacer(minLength: 8)

            Button("Revoke All") { store.revokeAllGrants() }
                .credValetButton(.subtleDestructive, size: .compact)
                .help("End every approval now. Agents will have to ask again before they use a record.")
        }
        .padding(.leading, 14)
        .padding(.trailing, 10)
        .frame(height: 36)
    }

    @ViewBuilder
    private var list: some View {
        switch style {
        case .menuBar:
            results.frame(height: QuickAccessLayout.menuListHeight(
                records: store.records.count, listsRecent: model.listsRecent))
        case .palette:
            // The palette's window keeps the size it was made with. The
            // list takes up whatever the parts around it leave.
            results.frame(minHeight: QuickAccessLayout.paletteListHeight, maxHeight: .infinity)
        }
    }

    @ViewBuilder
    private var results: some View {
        if model.results.isEmpty {
            nothingListed
        } else {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: QuickAccessLayout.rowPitch - QuickAccessLayout.rowHeight) {
                        if model.recentCount > 0 {
                            heading("Recently Used")
                            rows(model.recentResults)
                            heading("All Records")
                        }
                        rows(model.otherResults)
                    }
                    .padding(.horizontal, 6)
                    .padding(.vertical, QuickAccessLayout.listPadding)
                }
                .onChange(of: model.selection) { _, selection in
                    if let selection { proxy.scrollTo(selection) }
                }
            }
        }
    }

    private func rows(_ records: ArraySlice<RecordInfo>) -> some View {
        ForEach(records) { record in
            QuickAccessRow(
                record: record, selected: record.ref == model.selection, showsKey: style.showsKeys,
                onCopy: { copyValue(of: record) },
                onCopyReference: { copyReference(to: record) },
                onOpen: { onOpen(.record(record.ref)) })
                .id(record.ref)
        }
    }

    private func heading(_ title: String) -> some View {
        Text(verbatim: title)
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.tertiary)
            .padding(.horizontal, 8)
            .frame(height: QuickAccessLayout.headingHeight - (QuickAccessLayout.rowPitch - QuickAccessLayout.rowHeight),
                   alignment: .bottomLeading)
            .accessibilityAddTraits(.isHeader)
    }

    private var nothingListed: some View {
        let empty = store.records.isEmpty
        return VStack(spacing: 7) {
            Image(systemName: empty ? "key.fill" : "magnifyingglass")
                .font(.system(size: 22, weight: .regular))
                .foregroundStyle(.tertiary)
                .padding(.bottom, 3)
                .accessibilityHidden(true)
            Text(verbatim: empty ? "No Records Yet" : "No Matches")
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(.primary)
            Text(verbatim: empty
                ? "Add a key, a token or a server to start using \(Brand.displayName)."
                : "No record matches “\(Shown.line(model.query, limit: 40))”.")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 250)
            if empty {
                Button("Add a Record…") { onOpen(.newRecord) }
                    .credValetButton(.primary, size: .compact)
                    .padding(.top, 6)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var footer: some View {
        HStack(spacing: 10) {
            if let flash = store.flash {
                HStack(spacing: 6) {
                    Image(systemName: flash.kind == .done ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(flash.kind == .done ? Theme.emerald : Theme.amber)
                        .accessibilityHidden(true)
                    Text(verbatim: flash.text)
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(2)
                }
            } else if style.showsKeys {
                keys
            } else {
                Text(verbatim: Formatting.count(store.records.count, "record"))
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 6)
            more
        }
        .padding(.leading, 14)
        .padding(.trailing, 10)
        .frame(height: 40)
    }

    /// Which key does what, for the panel that is driven from the
    /// keyboard.
    private var keys: some View {
        HStack(spacing: 12) {
            key("⏎", "Copy value")
            key("⇧⏎", "Copy reference")
            key("⌘⏎", "Open")
        }
        .accessibilityElement(children: .combine)
    }

    private func key(_ cap: String, _ does: String) -> some View {
        HStack(spacing: 5) {
            Keycap(text: cap, fontSize: 10)
            Text(verbatim: does)
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .fixedSize()
        }
    }

    /// The rest of the app, behind one button.
    private var more: some View {
        Menu {
            Button("Open \(Brand.displayName)") { onOpen(.main) }
            Button("New Record…") { onOpen(.newRecord) }
            Button("Settings…") { onOpen(.settings) }
            Divider()
            Button("Quit \(Brand.displayName)") { AppController.shared.quit() }
        } label: {
            Image(systemName: "ellipsis.circle")
                .font(.system(size: 14, weight: .regular))
                .foregroundStyle(.secondary)
                .frame(width: 26, height: 24)
                .contentShape(Rectangle())
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        .help("Open \(Brand.displayName), add a record, settings, quit")
        .accessibilityLabel("More")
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
            guard let record = model.selected else { return true }
            if flags.contains(.command) {
                onOpen(.record(record.ref))
            } else if flags.contains(.shift) {
                copyReference(to: record)
            } else {
                copyValue(of: record)
            }
            return true
        case 53:
            onClose()
            return true
        default:
            return false
        }
    }

    private func copyValue(of record: RecordInfo) {
        model.select(record.ref)
        let close = onClose
        Task {
            // The daemon asks for Touch ID. The panel may lose the
            // keyboard to that dialog and close; the copy goes on.
            if await store.copyValue(of: record.ref) { close() }
        }
    }

    private func copyReference(to record: RecordInfo) {
        model.select(record.ref)
        store.copyText(UsageHints.reference(record.ref), saying: "Copied the reference to \(record.ref.path).")
    }
}

/// A line between the parts of the panel, in a colour that works on the
/// material behind it.
private struct PanelDivider: View {
    var body: some View {
        Rectangle()
            .fill(Color.primary.opacity(0.09))
            .frame(height: 1)
    }
}

/// One match in the list. A click anywhere on it copies the value; the
/// two things that are done less often come up at its end while the
/// pointer is on it.
private struct QuickAccessRow: View {
    let record: RecordInfo
    let selected: Bool
    /// True where the selected row says which key copies it.
    let showsKey: Bool
    var onCopy: () -> Void
    var onCopyReference: () -> Void
    var onOpen: () -> Void

    @State private var hovered = false

    var body: some View {
        HStack(spacing: 9) {
            RecordBadge(record: record, size: 22, iconSize: 10.5)
            name
                .layoutPriority(1)
            Spacer(minLength: 8)
            if hovered {
                RowAction(
                    symbol: "link", label: "Copy the reference to \(record.ref.path)",
                    help: "Copy the credvalet:// reference. It names the record and holds no secret.",
                    action: onCopyReference)
                RowAction(
                    symbol: "arrow.up.forward.square", label: "Open \(record.ref.path)",
                    help: "Open the record in the main window.", action: onOpen)
            } else {
                Text(verbatim: RecordListModel.subtitle(of: record))
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                if record.level != .standard {
                    Image(systemName: LevelInfo.symbol(record.level))
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(record.level.tint)
                        .help(LevelInfo.title(record.level))
                        .accessibilityLabel(LevelInfo.title(record.level))
                }
                if selected && showsKey {
                    Keycap(text: "⏎", fontSize: 10)
                }
            }
        }
        .padding(.leading, 7)
        .padding(.trailing, 6)
        .frame(height: QuickAccessLayout.rowHeight)
        .background(
            Color.primary.opacity(selected ? 0.10 : (hovered ? 0.055 : 0)),
            in: RoundedRectangle(cornerRadius: 7, style: .continuous))
        .contentShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
        .onHover { hovered = $0 }
        .onTapGesture(perform: onCopy)
        .help("Click to copy the value. \(Brand.displayName) asks for Touch ID or your password first.")
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
        .accessibilityAction(named: "Copy the value", onCopy)
        .accessibilityAction(named: "Copy the reference", onCopyReference)
        .accessibilityAction(named: "Open in the main window", onOpen)
    }

    /// `project/` a step back, the record's own name in front.
    private var name: some View {
        let segments = record.ref.segments
        let leaf = segments.last ?? record.ref.path
        let project = segments.count > 1 ? segments.dropLast().joined(separator: "/") + "/" : ""
        return (Text(verbatim: project).foregroundStyle(.secondary) + Text(verbatim: leaf).foregroundStyle(.primary))
            .font(.system(size: 13, weight: .medium))
            .lineLimit(1)
            .truncationMode(.middle)
    }
}

/// A small button at the end of a row.
private struct RowAction: View {
    let symbol: String
    let label: String
    let help: String
    var action: () -> Void

    @State private var hovered = false

    var body: some View {
        Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(hovered ? .primary : .secondary)
                .frame(width: 24, height: 22)
                .background(
                    Color.primary.opacity(hovered ? 0.10 : 0),
                    in: RoundedRectangle(cornerRadius: 5.5, style: .continuous))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovered = $0 }
        .help(help)
        .accessibilityLabel(label)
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
        _model = State(initialValue: QuickAccessModel(
            search: { store.search($0) }, recent: { store.recentlyUsed }))
    }

    var body: some View {
        Group {
            switch controller.store.phase {
            case .running:
                QuickAccessView(
                    store: controller.store, model: model, style: .menuBar,
                    onClose: { window?.close() },
                    onOpen: { destination in
                        window?.close()
                        controller.open(destination)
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
                        .foregroundStyle(.primary)
                }
                if let message {
                    Text(verbatim: message)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    Spacer()
                    Button("Quit \(Brand.displayName)") { controller.quit() }
                        .credValetButton(.ghost, size: .compact)
                }
            }
            .padding(16)
        }
        .frame(width: QuickAccessStyle.menuBar.width)
    }
}

/// The menu bar item itself.
struct MenuBarLabel: View {
    let store: AppStore
    let approvals: ApprovalCenter

    var body: some View {
        // The warning is part of the icon, so it is on screen for as long
        // as the app runs in a way that is not safe for real secrets.
        if let warning = store.options.shortWarning {
            Image(systemName: "exclamationmark.triangle.fill")
            Text(verbatim: "\(Brand.displayName): \(warning)")
        } else if case .failed = store.phase {
            Image(systemName: "key.slash")
                .accessibilityLabel("\(Brand.displayName) could not start")
        } else if approvals.current != nil {
            // The panel that asks is in front of everything. The dot says
            // the same from the corner of the eye, and for as long as the
            // question is open.
            Image(nsImage: MenuBarIcon.waiting)
                .accessibilityLabel("\(Brand.displayName): a request is waiting for your answer")
        } else if store.flash?.kind == .done {
            Image(systemName: "checkmark.circle.fill")
                .accessibilityLabel(Brand.displayName)
        } else {
            Image(systemName: "key.fill")
                .accessibilityLabel(Brand.displayName)
        }
    }
}

/// Pictures for the menu bar that the system's symbols do not have.
@MainActor
enum MenuBarIcon {
    /// The key with a dot at its upper right.
    static let waiting = dotted("key.fill")

    /// A symbol with a dot at its upper right, as a template: the menu
    /// bar draws it in its own colour, light or dark.
    static func dotted(_ symbol: String) -> NSImage {
        let configuration = NSImage.SymbolConfiguration(pointSize: 15, weight: .regular)
        guard let base = NSImage(systemSymbolName: symbol, accessibilityDescription: nil)?
            .withSymbolConfiguration(configuration)
        else { return NSImage() }

        let dot: CGFloat = 6
        // Room for the dot beside the symbol, so that it does not cover it.
        let size = NSSize(width: base.size.width + dot * 0.75, height: max(base.size.height, 16))
        let image = NSImage(size: size, flipped: false) { bounds in
            base.draw(at: NSPoint(x: 0, y: (bounds.height - base.size.height) / 2), from: .zero, operation: .sourceOver, fraction: 1)
            let spot = NSRect(x: bounds.maxX - dot, y: bounds.maxY - dot, width: dot, height: dot)
            // A gap around the dot keeps it apart from the symbol.
            NSGraphicsContext.current?.compositingOperation = .destinationOut
            NSBezierPath(ovalIn: spot.insetBy(dx: -1.5, dy: -1.5)).fill()
            NSGraphicsContext.current?.compositingOperation = .sourceOver
            NSColor.black.setFill()
            NSBezierPath(ovalIn: spot).fill()
            return true
        }
        image.isTemplate = true
        return image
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
        model = QuickAccessModel(search: { store.search($0) }, recent: { store.recentlyUsed })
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
            store: controller.store, model: model, style: .palette,
            onClose: { [weak self] in self?.close() },
            onOpen: { [weak self] destination in
                self?.close()
                self?.controller.open(destination)
            })
        let host = NSHostingController(rootView: view)
        host.safeAreaRegions = []
        host.sizingOptions = []
        let size = host.view.fittingSize
        // The view paints no background of its own. Here it gets the
        // material the system puts behind its panels under the menu bar.
        let panel = FloatingPanel.make(size: size, content: MaterialBackdrop.controller(around: host, size: size))
        panel.delegate = self
        return panel
    }
}

/// The translucent material of a popover, behind a view that paints no
/// background itself.
@MainActor
enum MaterialBackdrop {
    /// - Parameter size: the size the content is shown at. The backdrop
    ///   starts out with it, and the content follows the backdrop from
    ///   then on.
    static func controller(around content: NSViewController, size: NSSize) -> NSViewController {
        let backdrop = NSVisualEffectView(frame: NSRect(origin: .zero, size: size))
        backdrop.material = .popover
        backdrop.blendingMode = .behindWindow
        // A panel that floats over other apps is not the active window
        // of anything, and would be drawn faded.
        backdrop.state = .active

        let container = NSViewController()
        container.view = backdrop
        container.addChild(content)
        content.view.frame = backdrop.bounds
        content.view.autoresizingMask = [.width, .height]
        backdrop.addSubview(content.view)
        return container
    }
}
