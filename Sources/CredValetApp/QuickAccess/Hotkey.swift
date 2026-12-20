import AppKit
import Carbon.HIToolbox
import CredValetCore
import Observation

/// A key and the modifiers held with it, as the system-wide shortcut that
/// opens the search panel.
struct Hotkey: Equatable, Sendable {
    /// Modifier keys, with the values Carbon's hot key API uses.
    struct Modifiers: OptionSet, Sendable, Hashable {
        let rawValue: UInt32

        static let command = Modifiers(rawValue: 1 << 8)
        static let shift = Modifiers(rawValue: 1 << 9)
        static let option = Modifiers(rawValue: 1 << 11)
        static let control = Modifiers(rawValue: 1 << 12)

        static let all: Modifiers = [.command, .shift, .option, .control]
    }

    /// The key's position on the keyboard (a virtual key code).
    var keyCode: UInt32
    var modifiers: Modifiers
    /// What is printed on the key, for display: `K`, `Space`, `F5`.
    var key: String

    /// Control-Option-Command-K.
    static let standard = Hotkey(keyCode: 40, modifiers: [.control, .option, .command], key: "K")

    init(keyCode: UInt32, modifiers: Modifiers, key: String) {
        self.keyCode = keyCode
        self.modifiers = modifiers.intersection(.all)
        self.key = key
    }

    /// A shortcut from a key press, or nil if it cannot serve as one.
    ///
    /// Without Command, Control or Option the key would be taken away from
    /// ordinary typing everywhere, so such a combination is refused.
    init?(keyCode: UInt16, flags: NSEvent.ModifierFlags, characters: String?) {
        var modifiers: Modifiers = []
        if flags.contains(.command) { modifiers.insert(.command) }
        if flags.contains(.shift) { modifiers.insert(.shift) }
        if flags.contains(.option) { modifiers.insert(.option) }
        if flags.contains(.control) { modifiers.insert(.control) }
        guard !modifiers.isDisjoint(with: [.command, .option, .control]) else { return nil }
        guard let key = Self.name(ofKeyCode: keyCode, characters: characters) else { return nil }
        self.init(keyCode: UInt32(keyCode), modifiers: modifiers, key: key)
    }

    /// `⌃⌥⌘K`, in the order macOS writes modifiers.
    var display: String {
        var text = ""
        if modifiers.contains(.control) { text += "⌃" }
        if modifiers.contains(.option) { text += "⌥" }
        if modifiers.contains(.shift) { text += "⇧" }
        if modifiers.contains(.command) { text += "⌘" }
        return text + key
    }

    /// The same in words, for people who do not read the symbols.
    var spokenDisplay: String {
        var parts: [String] = []
        if modifiers.contains(.control) { parts.append("Control") }
        if modifiers.contains(.option) { parts.append("Option") }
        if modifiers.contains(.shift) { parts.append("Shift") }
        if modifiers.contains(.command) { parts.append("Command") }
        parts.append(key)
        return parts.joined(separator: "-")
    }

    private static let namedKeys: [UInt16: String] = [
        49: "Space", 36: "Return", 48: "Tab", 51: "Delete", 117: "Forward Delete",
        123: "←", 124: "→", 125: "↓", 126: "↑", 115: "Home", 119: "End", 116: "Page Up", 121: "Page Down",
        122: "F1", 120: "F2", 99: "F3", 118: "F4", 96: "F5", 97: "F6", 98: "F7", 100: "F8",
        101: "F9", 109: "F10", 103: "F11", 111: "F12",
    ]

    static func name(ofKeyCode keyCode: UInt16, characters: String?) -> String? {
        if let named = namedKeys[keyCode] { return named }
        // Escape closes things everywhere. It is not offered as a shortcut.
        guard keyCode != 53 else { return nil }
        guard let characters, let first = characters.unicodeScalars.first, characters.unicodeScalars.count == 1 else {
            return nil
        }
        // Function keys and arrows arrive as private-use characters.
        switch first.properties.generalCategory {
        case .control, .format, .privateUse, .unassigned, .spaceSeparator, .lineSeparator, .paragraphSeparator:
            return nil
        default:
            return characters.uppercased()
        }
    }

    // MARK: Storing

    /// The shortcut as it is kept in the app's preferences.
    var stored: [String: Any] {
        ["keyCode": Int(keyCode), "modifiers": Int(modifiers.rawValue), "key": key]
    }

    init?(stored: [String: Any]) {
        guard let keyCode = stored["keyCode"] as? Int, (0...0xFFFF).contains(keyCode),
              let raw = stored["modifiers"] as? Int, raw >= 0,
              let key = stored["key"] as? String, !key.isEmpty, key.count <= 20
        else { return nil }
        let modifiers = Modifiers(rawValue: UInt32(truncatingIfNeeded: raw)).intersection(.all)
        guard !modifiers.isDisjoint(with: [.command, .option, .control]) else { return nil }
        self.init(keyCode: UInt32(keyCode), modifiers: modifiers, key: Printable.clean(key))
    }
}

/// What the person chose for the shortcut.
enum HotkeySetting: Equatable, Sendable {
    /// Never changed: Control-Option-Command-K.
    case standard
    case custom(Hotkey)
    /// No shortcut.
    case off

    var hotkey: Hotkey? {
        switch self {
        case .standard: return .standard
        case .custom(let hotkey): return hotkey
        case .off: return nil
        }
    }

    /// The value kept in preferences. Nil means "nothing stored", which
    /// reads back as the standard shortcut.
    var stored: Any? {
        switch self {
        case .standard: return nil
        case .custom(let hotkey): return hotkey.stored
        case .off: return "off"
        }
    }

    /// Reads a stored value. Anything that does not make sense falls back
    /// to the standard shortcut instead of leaving the person without one.
    init(stored: Any?) {
        if let text = stored as? String, text == "off" {
            self = .off
        } else if let dictionary = stored as? [String: Any], let hotkey = Hotkey(stored: dictionary) {
            self = hotkey == .standard ? .standard : .custom(hotkey)
        } else {
            self = .standard
        }
    }

    static let preferencesKey = "quickAccessHotkey"

    static func load(from defaults: UserDefaults = .standard) -> HotkeySetting {
        HotkeySetting(stored: defaults.object(forKey: preferencesKey))
    }

    func save(to defaults: UserDefaults = .standard) {
        if let stored {
            defaults.set(stored, forKey: Self.preferencesKey)
        } else {
            defaults.removeObject(forKey: Self.preferencesKey)
        }
    }
}

/// Registers the shortcut with the system, so it works whichever app is in
/// front.
///
/// Carbon's hot key API is the one supported way to do this without asking
/// for the right to watch every key press.
@MainActor
final class GlobalHotkey {
    /// Called on the main thread when the shortcut is pressed.
    var onPress: (() -> Void)?

    private var registration: EventHotKeyRef?
    private var handler: EventHandlerRef?
    /// `CRVL`, to tell this app's hot keys from others in the same process.
    private static let signature: OSType = 0x4352_564C

    /// Replaces the registered shortcut. Passing nil removes it.
    ///
    /// - Returns: false if the system refused the shortcut.
    @discardableResult
    func register(_ hotkey: Hotkey?) -> Bool {
        unregister()
        guard let hotkey else { return true }
        guard installHandler() else { return false }

        var reference: EventHotKeyRef?
        let status = RegisterEventHotKey(
            hotkey.keyCode, hotkey.modifiers.rawValue, EventHotKeyID(signature: Self.signature, id: 1),
            GetApplicationEventTarget(), 0, &reference)
        guard status == noErr, let reference else { return false }
        registration = reference
        return true
    }

    func unregister() {
        if let registration {
            UnregisterEventHotKey(registration)
            self.registration = nil
        }
    }

    private func installHandler() -> Bool {
        guard handler == nil else { return true }
        var eventType = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        let status = InstallEventHandler(
            GetApplicationEventTarget(),
            { _, _, userData in
                guard let userData else { return OSStatus(eventNotHandledErr) }
                let hotkey = Unmanaged<GlobalHotkey>.fromOpaque(userData).takeUnretainedValue()
                // Carbon delivers hot key events on the main thread.
                MainActor.assumeIsolated { hotkey.onPress?() }
                return noErr
            },
            1, &eventType, Unmanaged.passUnretained(self).toOpaque(), &handler)
        return status == noErr
    }
}

/// The global shortcut as the person set it, and whether the system took it.
@MainActor
@Observable
final class HotkeyController {
    private(set) var setting: HotkeySetting
    /// False if there is a shortcut and the system refused it.
    private(set) var isRefused = false

    @ObservationIgnored var onPress: (() -> Void)? {
        didSet { hotkey.onPress = onPress }
    }

    @ObservationIgnored private let hotkey = GlobalHotkey()
    @ObservationIgnored private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        setting = HotkeySetting.load(from: defaults)
    }

    /// Registers the shortcut as it is set.
    func activate() {
        isRefused = !hotkey.register(setting.hotkey)
    }

    /// Takes the shortcut away for a moment, so the key press that is to
    /// become the new shortcut reaches the app.
    func suspend() {
        hotkey.unregister()
    }

    func deactivate() {
        hotkey.unregister()
    }

    func change(to setting: HotkeySetting) {
        self.setting = setting
        setting.save(to: defaults)
        activate()
    }
}
