import Foundation
import Security
import CredValetCore

/// What a program has to be signed as before it is put in the place of
/// this one.
///
/// The one that is used is `release`. Tests, which have no Developer ID,
/// make their own.
public struct SignatureCheck: Sendable {
    /// Throws unless the program or the app at the address is signed as
    /// asked, and whole.
    var verify: @Sendable (URL) throws -> Void
    /// Whether it was built with the hardened runtime. Nil if that cannot
    /// be found out.
    var isHardened: @Sendable (URL) -> Bool?

    /// Signed with the Developer ID of this project, as `install.sh` asks
    /// of what it installs.
    public static let release = SignatureCheck(
        verify: { try CodeSignature.verify($0, requirement: CodeSignature.releaseRequirement) },
        isHardened: { CodeSignature.isHardened($0) })

    /// Stops unless `item`, called `name` when it is spoken of, is signed
    /// as asked and built with the hardened runtime, without which
    /// another program running as the person can read the daemon's memory.
    func check(_ item: URL, called name: String) throws {
        do {
            try verify(item)
        } catch let error as CredValetError {
            throw CredValetError.denied("\(name) \(error.message). Nothing was installed.")
        }
        guard isHardened(item) == true else {
            throw CredValetError.denied("\(name) is not built with the hardened runtime. Nothing was installed.")
        }
    }
}

/// Reading code signatures, with the system's own functions.
public enum CodeSignature {
    /// What a program of a release satisfies: signed with a Developer ID
    /// that Apple issued, to the team of this project. The same words as
    /// in `install.sh`.
    public static let releaseRequirement =
        "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists "
        + "and certificate leaf[field.1.2.840.113635.100.6.1.13] exists "
        + "and certificate leaf[subject.OU] = \"\(Brand.releaseTeam)\""

    private static func requirement(_ text: String) throws -> SecRequirement {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, let requirement else {
            throw CredValetError.internal("the requirement for a release's signature cannot be read")
        }
        return requirement
    }

    /// Stops unless the program or the app at `item` has a signature that
    /// is valid for every file in it and every kind of Mac it is built
    /// for, and that meets `requirement`.
    ///
    /// The message of what is thrown goes after the item's name: "is not
    /// signed with …".
    public static func verify(_ item: URL, requirement text: String) throws {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(item as CFURL, [], &code) == errSecSuccess, let code else {
            throw CredValetError.denied("has no code signature that can be read")
        }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSCheckNestedCode)
        // First on its own: a program that is not signed at all, or was
        // changed after it was signed, is told apart from one that is
        // signed by somebody else.
        let whole = SecStaticCodeCheckValidityWithErrors(code, flags, nil, nil)
        guard whole == errSecSuccess else {
            throw CredValetError.denied("has no valid code signature (\(said(whole)))")
        }
        let asked = SecStaticCodeCheckValidityWithErrors(code, flags, try requirement(text), nil)
        guard asked == errSecSuccess else {
            throw CredValetError.denied(
                "is not signed with the Developer ID of this project (team \(Brand.releaseTeam))")
        }
    }

    private static func said(_ status: OSStatus) -> String {
        (SecCopyErrorMessageString(status, nil) as String?) ?? "status \(status)"
    }

    /// Whether the program at `item` is signed with the hardened runtime,
    /// which keeps other programs of the same account from attaching to
    /// it. Nil if its signature cannot be read.
    public static func isHardened(_ item: URL) -> Bool? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(item as CFURL, [], &code) == errSecSuccess, let code else { return nil }
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let read = information as? [String: Any] else {
            return nil
        }
        // A program that is not signed at all has no flags to read.
        guard let flags = read[kSecCodeInfoFlags as String] as? UInt32 else { return false }
        return flags & SecCodeSignatureFlags.runtime.rawValue != 0
    }

    /// Whether the program that is running is one of a release: signed
    /// with the Developer ID of this project.
    ///
    /// One that was built on this Mac is not, and does not update itself:
    /// it would be replaced by a program somebody else built, and the
    /// keychain would ask for the login password over the change.
    public static func runningProgramIsRelease() -> Bool {
        var running: SecCode?
        guard SecCodeCopySelf([], &running) == errSecSuccess, let running,
              let requirement = try? requirement(releaseRequirement) else { return false }
        return SecCodeCheckValidity(running, [], requirement) == errSecSuccess
    }
}
