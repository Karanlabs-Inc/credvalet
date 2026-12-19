import Foundation
import CredValetCore

/// The switches the app can be started with. Both exist for development and
/// tests, and both weaken what the app is for, so each one comes with a
/// warning that stays on screen for as long as the app runs.
///
/// Neither can be used against a vault that is already protected. A
/// command line is something any program can write: an agent can quit the
/// app and start it again with whatever switches it likes. So
/// `--insecure-file-key` opens only a vault that was made with a key in a
/// file, and `--no-presence` works only together with it. The checks stay
/// on for every vault whose key is in the keychain. See `refusal`, and
/// `Daemon.checkGuards`, which holds the same line for every program that
/// runs a daemon.
struct LaunchOptions: Equatable, Sendable {
    /// `--insecure-file-key`: keep the master key in a file next to the
    /// vault instead of the keychain.
    var insecureFileKey = false
    /// `--no-presence`: do not ask for Touch ID or the password. Only
    /// together with `--insecure-file-key`.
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

    /// Why the app does not start with these switches, or nil if it does.
    var refusal: String? {
        guard noPresence, !insecureFileKey else { return nil }
        return "\(Self.noPresenceFlag) only works together with \(Self.insecureFileKeyFlag). "
            + "The check that a person is there cannot be turned off for a vault whose key is in the keychain."
    }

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
