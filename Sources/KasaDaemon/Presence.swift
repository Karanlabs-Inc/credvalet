import Foundation
import KasaCore
import LocalAuthentication

/// A way to make sure the person is at the machine.
///
/// A click can be produced by a program. A fingerprint cannot, and neither
/// can the account password typed into the system's own dialog. The daemon
/// asks for one of them before a secret's value is shown or copied, and
/// the app does the same before it lets an approval through.
public protocol PresenceChecker: Sendable {
    /// Returns once the person has shown they are there. Throws
    /// `KasaError.denied` if they did not.
    ///
    /// - Parameter reason: completes the sentence the system shows, as in
    ///   "Kasa is trying to *show the value of myapp/stripe*".
    func confirm(reason: String) async throws
}

/// Touch ID, a paired Apple Watch, or the account password.
public struct DevicePresence: PresenceChecker {
    public init() {}

    public func confirm(reason: String) async throws {
        let context = LAContext()
        // The account password is always accepted as a fallback, so this
        // also works on a Mac without Touch ID and with the lid closed.
        context.localizedFallbackTitle = nil
        var failure: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &failure) else {
            throw KasaError.denied(
                "this Mac cannot confirm that you are here: "
                + (failure?.localizedDescription ?? "no password or Touch ID is set up"))
        }
        do {
            let passed = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            guard passed else { throw KasaError.denied("not confirmed") }
        } catch let error as KasaError {
            throw error
        } catch {
            throw KasaError.denied("not confirmed: \(error.localizedDescription)")
        }
    }
}

/// Always gives the same answer, without asking anyone. For tests.
public struct FixedPresence: PresenceChecker {
    public let present: Bool

    public init(present: Bool) {
        self.present = present
    }

    public func confirm(reason: String) async throws {
        guard present else { throw KasaError.denied("not confirmed") }
    }
}
