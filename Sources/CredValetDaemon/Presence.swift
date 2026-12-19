import Foundation
import CredValetCore
import LocalAuthentication

/// A way to make sure the person is at the machine.
///
/// A click can be produced by a program, and so can a line typed on a
/// terminal. A fingerprint cannot, and neither can the account password
/// typed into the system's own dialog. The daemon asks for one of them
/// before a secret's value is shown or copied and before the vault is
/// changed in the app, and the app does the same before it lets an
/// approval through.
public protocol PresenceChecker: Sendable {
    /// True if this asks the person at the machine. False for a stand-in
    /// that answers by itself. A daemon accepts a stand-in only for a
    /// vault whose key any program can read anyway: see
    /// `Daemon.checkGuards`.
    var asksPerson: Bool { get }

    /// Returns once the person has shown they are there. Throws
    /// `CredValetError.denied` if they did not.
    ///
    /// - Parameter reason: completes the sentence the system shows, as in
    ///   "CredValet is trying to *show the value of myapp/stripe*".
    func confirm(reason: String) async throws
}

/// Touch ID, a paired Apple Watch, or the account password.
public struct DevicePresence: PresenceChecker {
    public let asksPerson = true

    public init() {}

    public func confirm(reason: String) async throws {
        let context = LAContext()
        // The account password is always accepted as a fallback, so this
        // also works on a Mac without Touch ID and with the lid closed.
        context.localizedFallbackTitle = nil
        var failure: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &failure) else {
            throw CredValetError.denied(
                "this Mac cannot confirm that you are here: "
                + (failure?.localizedDescription ?? "no password or Touch ID is set up"))
        }
        do {
            let passed = try await withTaskCancellationHandler {
                try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            } onCancel: {
                // Nobody waits for the answer any more. Take the system's
                // dialog down instead of leaving a question on screen
                // that no longer decides anything.
                context.invalidate()
            }
            guard passed else { throw CredValetError.denied("not confirmed") }
        } catch let error as CredValetError {
            throw error
        } catch {
            throw CredValetError.denied("not confirmed: \(error.localizedDescription)")
        }
    }
}

/// Always gives the same answer, without asking anyone. For tests, and for
/// development on a vault whose key is kept in a file.
public struct FixedPresence: PresenceChecker {
    public let asksPerson = false
    public let present: Bool

    public init(present: Bool) {
        self.present = present
    }

    public func confirm(reason: String) async throws {
        guard present else { throw CredValetError.denied("not confirmed") }
    }
}
