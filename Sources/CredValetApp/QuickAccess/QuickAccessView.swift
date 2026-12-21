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
    case changelog
    /// Settings, with GitHub asked for the newest release on the way.
    case updates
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
/// The view paints its own ground, in the app's colours, in both places.
struct QuickAccessView: View {
    let store: AppStore
    @Bindable var model: QuickAccessModel
    var style: QuickAccessStyle = .menuBar
    /// What is known about newer releases. Nil where nobody looks for one.
    var updates: UpdateModel?
    /// Closes the window this view is in.
    var onClose: () -> Void
    /// Opens the main window at a place.
    var onOpen: (QuickAccessDestination) -> Void

    @Environment(\.colorScheme) private var colorScheme
    @FocusState private var searchFocused: Bool
    @State private var window: NSWindow?

    var body: some View {
        VStack(spacing: 0) {
            DevelopmentBanner(options: store.options)
            OutsideChangeBanner(store: store, isCompact: true)
            UpdateBanner(updates: updates, isCompact: true)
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
        .background(Theme.panelBg)
        .tint(Theme.accent)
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
        // The command line tool may have looked since.
        updates?.refresh()
        searchFocused = true
    }

    // MARK: Parts

    private var searchField: some View {
        HStack(spacing: 9) {
            Glyph(.search, size: style == .palette ? 17 : 16)
                .foregroundStyle(Theme.textTertiary)
                .accessibilityHidden(true)

            TextField(
                "", text: $model.query,
                prompt: Text("Search records…").foregroundStyle(Theme.textTertiary))
                .textFieldStyle(.plain)
                .font(.system(size: style == .palette ? 15.5 : 14))
                .foregroundStyle(Theme.textPrimary)
                .focused($searchFocused)
                .accessibilityLabel("Search records")

            if !model.query.isEmpty {
                Button {
                    model.query = ""
                } label: {
                    Glyph(.xmarkCircle, size: 15)
                        .foregroundStyle(Theme.textTertiary)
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
                .fill(Theme.goodMark)
                .frame(width: 7, height: 7)
                .accessibilityHidden(true)
            Button {
                onOpen(.approvals)
            } label: {
                Text(verbatim: GrantListing.summary(count: store.grants.count))
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(Theme.textPrimary)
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
        .frame(height: 42)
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
            .foregroundStyle(Theme.textTertiary)
            .padding(.horizontal, 8)
            .frame(height: QuickAccessLayout.headingHeight - (QuickAccessLayout.rowPitch - QuickAccessLayout.rowHeight),
                   alignment: .bottomLeading)
            .accessibilityAddTraits(.isHeader)
    }

    private var nothingListed: some View {
        let empty = store.records.isEmpty
        return VStack(spacing: 7) {
            IconBadge(icon: empty ? .key : .search, tone: .accent, size: 40, iconSize: 19)
                .padding(.bottom, 4)
            Text(verbatim: empty ? "No Records Yet" : "No Matches")
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(Theme.textPrimary)
            Text(verbatim: empty
                ? "Add a key, a token or a server to start using \(Brand.displayName)."
                : "No record matches “\(Shown.line(model.query, limit: 40))”.")
                .font(.system(size: 12))
                .foregroundStyle(Theme.textSecondary)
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
                    Glyph(flash.kind == .done ? .checkCircle : .warningTriangle, size: 14, line: 1.5)
                        .foregroundStyle(flash.kind == .done ? Theme.good : Theme.caution)
                        .accessibilityHidden(true)
                    Text(verbatim: flash.text)
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(Theme.textPrimary)
                        .lineLimit(2)
                }
            } else if style.showsKeys {
                keys
            } else {
                Text(verbatim: Formatting.count(store.records.count, "record"))
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.textTertiary)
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
                .foregroundStyle(Theme.textSecondary)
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
            Button("Release Notes…") { onOpen(.changelog) }
            if updates != nil {
                Button("Check for Updates…") { onOpen(.updates) }
            }
            Divider()
            Button("Quit \(Brand.displayName)") { AppController.shared.quit() }
        } label: {
            Image(nsImage: Icon.moreHorizCircle.picture(
                size: 18, color: Theme.resolvedNSColor(Theme.textTertiary, for: colorScheme)))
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

/// A line between the parts of the panel.
private struct PanelDivider: View {
    var body: some View {
        Hairline()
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
            RecordBadge(record: record, size: 22, iconSize: 13)
            name
                .layoutPriority(1)
            Spacer(minLength: 8)
            if hovered {
                RowAction(
                    icon: .link, label: "Copy the reference to \(record.ref.path)",
                    help: "Copy the credvalet:// reference. It names the record and holds no secret.",
                    action: onCopyReference)
                RowAction(
                    icon: .openNewWindow, label: "Open \(record.ref.path)",
                    help: "Open the record in the main window.", action: onOpen)
            } else {
                Text(verbatim: RecordListModel.subtitle(of: record))
                    .font(.system(size: 11.5))
                    .foregroundStyle(selected ? Theme.accent.opacity(0.78) : Theme.textTertiary)
                    .lineLimit(1)
                if record.level != .standard {
                    Glyph(LevelInfo.icon(record.level), size: 14)
                        .foregroundStyle(record.level.tone.ink)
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
            selected ? Theme.rowSelectedBg : (hovered ? Theme.hoverBg : .clear),
            in: RoundedRectangle(cornerRadius: Theme.radiusSmall, style: .continuous))
        .contentShape(RoundedRectangle(cornerRadius: Theme.radiusSmall, style: .continuous))
        .onHover { hovered = $0 }
        .onTapGesture(perform: onCopy)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
        // A tap is not something assistive software can press. Without
        // this the row says it is a button and has nothing to press.
        .accessibilityAction(.default, onCopy)
        .accessibilityAction(named: "Copy the value", onCopy)
        .accessibilityAction(named: "Copy the reference", onCopyReference)
        .accessibilityAction(named: "Open in the main window", onOpen)
        // After the parts are made one, so that it is said once and not
        // once for each of them.
        .help("Click to copy the value. \(Brand.displayName) asks for Touch ID or your password first.")
    }

    /// `project/` a step back, the record's own name in front.
    private var name: some View {
        let segments = record.ref.segments
        let leaf = segments.last ?? record.ref.path
        let project = segments.count > 1 ? segments.dropLast().joined(separator: "/") + "/" : ""
        return (
            Text(verbatim: project)
                .fontWeight(.medium)
                .foregroundStyle(selected ? Theme.accent : Theme.textTertiary)
            + Text(verbatim: leaf)
                .fontWeight(.semibold)
                .foregroundStyle(selected ? Theme.accent : Theme.textPrimary)
        )
            .font(.system(size: 13))
            .lineLimit(1)
            .truncationMode(.middle)
    }
}

/// A small button at the end of a row.
private struct RowAction: View {
    let icon: Icon
    let label: String
    let help: String
    var action: () -> Void

    @State private var hovered = false

    var body: some View {
        Button(action: action) {
            Glyph(icon, size: 14)
                .foregroundStyle(hovered ? Theme.accent : Theme.textSecondary)
                .frame(width: 24, height: 22)
                .background(
                    hovered ? Theme.cardElevatedBg : .clear,
                    in: RoundedRectangle(cornerRadius: 6, style: .continuous))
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
                    store: controller.store, model: model, style: .menuBar, updates: controller.updates,
                    onClose: { window?.close() },
                    onOpen: { destination in
                        window?.close()
                        controller.open(destination)
                    })
            case .starting:
                notice(icon: .hourglass, tone: .accent, title: "Opening the vault…", message: nil)
            case .failed(let message):
                notice(
                    icon: .warningTriangle,
                    tone: .caution,
                    title: "\(Brand.displayName) could not start",
                    message: message)
            }
        }
        .background(WindowReader {
            window = $0
            $0?.appearance = controller.appearance.setting.nsAppearance
        })
        .onChange(of: controller.appearance.setting) { _, setting in
            window?.appearance = setting.nsAppearance
        }
    }

    private func notice(icon: Icon, tone: Tone, title: String, message: String?) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            DevelopmentBanner(options: controller.store.options)
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 10) {
                    IconBadge(icon: icon, tone: tone, size: 32, iconSize: 16)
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
                        .credValetButton(.ghost, size: .compact)
                }
            }
            .padding(16)
        }
        .frame(width: QuickAccessStyle.menuBar.width)
        .background(Theme.panelBg)
    }
}

/// The menu bar item itself.
struct MenuBarLabel: View {
    let store: AppStore
    let approvals: ApprovalCenter
    var updates: UpdateModel?

    var body: some View {
        // The warning is part of the icon, so it is on screen for as long
        // as the app runs in a way that is not safe for real secrets.
        if let warning = store.options.shortWarning {
            Image(nsImage: MenuBarIcon.warning)
            Text(verbatim: "\(Brand.displayName): \(warning)")
        } else if case .failed = store.phase {
            Image(nsImage: MenuBarIcon.failed)
                .accessibilityLabel("\(Brand.displayName) could not start")
        } else if approvals.current != nil {
            // The panel that asks is in front of everything. The dot says
            // the same from the corner of the eye, and for as long as the
            // question is open.
            Image(nsImage: MenuBarIcon.waiting)
                .accessibilityLabel("\(Brand.displayName): a request is waiting for your answer")
        } else if !store.outsideChanges.isEmpty {
            // The vault file or its key was changed from outside. Nobody
            // may have a window open when that happens, so the item
            // itself says it until the notice in the windows is put away.
            Image(nsImage: MenuBarIcon.warning)
                .accessibilityLabel(OutsideChangeNotice.menuBarLabel)
        } else if store.flash?.kind == .done {
            Image(nsImage: MenuBarIcon.done)
                .accessibilityLabel(Brand.displayName)
        } else if let updates, updates.showsNotice, let available = updates.available {
            // There is a newer release. Nothing comes up by itself for
            // that: the dot is there until the notice in the windows is
            // put away, or the update is installed.
            Image(nsImage: MenuBarIcon.update)
                .accessibilityLabel(UpdateNoticeText.menuBarLabel(available))
        } else {
            Image(nsImage: MenuBarIcon.key)
                .accessibilityLabel(Brand.displayName)
        }
    }
}

/// The pictures of the menu bar item. All are templates: the menu bar
/// draws them in its own colour, light or dark.
@MainActor
enum MenuBarIcon {
    /// The side of a picture, in points.
    static let side: CGFloat = 18

    static let key = Icon.key.template(size: side, line: 1.5)
    static let failed = Icon.keyXmark.template(size: side, line: 1.5)
    static let done = Icon.checkCircle.template(size: side, line: 1.5)
    static let warning = Icon.warningTriangle.template(size: side, line: 1.5)
    /// The key with a dot at its upper right.
    static let waiting = dotted(.key)
    /// The key with a dot at its lower right: there is a newer release.
    static let update = dotted(.key, low: true)

    /// An icon with a dot at its upper right, or at its lower right.
    static func dotted(_ icon: Icon, low: Bool = false) -> NSImage {
        let base = icon.template(size: side, line: 1.5)
        let dot: CGFloat = 6
        // Room for the dot beside the icon, so that it does not cover it.
        let size = NSSize(width: base.size.width + dot * 0.75, height: base.size.height)
        let image = NSImage(size: size, flipped: false) { bounds in
            base.draw(at: .zero, from: .zero, operation: .sourceOver, fraction: 1)
            let spot = NSRect(x: bounds.maxX - dot, y: low ? bounds.minY : bounds.maxY - dot, width: dot, height: dot)
            // A gap around the dot keeps it apart from the icon.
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
    /// What fills the panel. It is asked how much room it needs.
    private var host: NSHostingController<QuickAccessView>?
    private let model: QuickAccessModel

    init(controller: AppController) {
        self.controller = controller
        let store = controller.store
        model = QuickAccessModel(search: { store.search($0) }, recent: { store.recentlyUsed })
    }

    var isVisible: Bool { panel?.isVisible ?? false }

    func apply(appearance: NSAppearance?) {
        panel?.appearance = appearance
    }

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
        // What is in the panel is not the same each time it comes up:
        // approvals in effect add a line to it.
        if let host {
            panel.setFrame(NSRect(origin: panel.frame.origin, size: Self.size(of: host)), display: false)
        }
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
        let made = Self.makePanel(
            store: controller.store, model: model, appearance: controller.appearance.setting.nsAppearance,
            updates: controller.updates,
            onClose: { [weak self] in self?.close() },
            onOpen: { [weak self] destination in
                self?.close()
                self?.controller.open(destination)
            })
        made.panel.delegate = self
        host = made.host
        return made.panel
    }

    /// The palette's window, and what fills it.
    static func makePanel(
        store: AppStore, model: QuickAccessModel, appearance: NSAppearance?, updates: UpdateModel? = nil,
        onClose: @escaping () -> Void, onOpen: @escaping (QuickAccessDestination) -> Void
    ) -> (panel: FloatingPanel, host: NSHostingController<QuickAccessView>) {
        let view = QuickAccessView(
            store: store, model: model, style: .palette, updates: updates, onClose: onClose, onOpen: onOpen)
        let host = NSHostingController(rootView: view)
        host.safeAreaRegions = []
        host.sizingOptions = []
        let panel = FloatingPanel.make(size: size(of: host), content: host, appearance: appearance)
        return (panel, host)
    }

    /// The size the palette's window is given: as wide as the palette, and
    /// as tall as its content while the list has the least room it takes.
    ///
    /// The content is asked directly. The hosting view's `fittingSize` goes
    /// by the constraints the view hands its window, and a host that is
    /// told to leave the window's size alone hands it none. The answer was
    /// zero, and the panel came up with no size at all: nothing to see,
    /// and the keyboard went to it all the same.
    static func size(of host: NSHostingController<QuickAccessView>) -> NSSize {
        let width = QuickAccessStyle.palette.width
        // No height offered, so every part answers with the least it takes.
        let least = host.sizeThatFits(in: NSSize(width: width, height: 0))
        return NSSize(width: width, height: least.height.rounded(.up))
    }
}
