import Foundation
import KasaCore

/// The switches the app can be started with. Both exist for development and
/// tests, and both weaken what the app is for, so each one comes with a
/// warning that stays on screen for as long as the app runs.
struct LaunchOptions: Equatable, Sendable {
    /// `--insecure-file-key`: keep the master key in a file next to the
    /// vault instead of the keychain.
    var insecureFileKey = false
    /// `--no-presence`: do not ask for Touch ID or the password.
    var noPresence = false

    static let insecureFileKeyFlag = "--insecure-file-key"
    static let noPresenceFlag = "--no-presence"

    init(insecureFileKey: Bool = false, noPresence: Bool = false) {
        self.insecureFileKey = insecureFileKey
        self.noPresence = noPresence
    }

    /// Reads the switches from a command line, the program name included.
    ///
    /// Anything else is left alone: AppKit and the system add arguments of
    /// their own, and an unknown one is no reason not to start.
    init(arguments: [String]) {
        for argument in arguments.dropFirst() {
            switch argument {
            case Self.insecureFileKeyFlag: insecureFileKey = true
            case Self.noPresenceFlag: noPresence = true
            default: continue
            }
        }
    }

    /// True if the app runs in a way that is not safe for real secrets.
    var isDevelopment: Bool { insecureFileKey || noPresence }

    /// One sentence for each active switch, saying what it gives up.
    var warnings: [String] {
        var lines: [String] = []
        if insecureFileKey {
            lines.append(
                "The master key is kept in a file next to the vault. Any program running as you can read it.")
        }
        if noPresence {
            lines.append(
                "Touch ID and password checks are off. Anything that can click can approve a request or read a value.")
        }
        return lines
    }

    /// A few words for places with no room for a sentence, such as the
    /// menu bar.
    var shortWarning: String? {
        switch (insecureFileKey, noPresence) {
        case (true, true): return "insecure key, no checks"
        case (true, false): return "insecure key"
        case (false, true): return "no checks"
        case (false, false): return nil
        }
    }
}
