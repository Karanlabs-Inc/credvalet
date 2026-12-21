import Foundation
import CredValetCore

/// The version of a release: three numbers, as in `0.2.0`.
///
/// Read strictly. The text comes from an address GitHub answers with, from
/// a file any program running as the person can write, and from a program
/// that was just downloaded, and it ends up in a sentence shown to a
/// person and in an address that is downloaded from. So it is digits and
/// two dots, or it is no version.
public struct ReleaseVersion: Comparable, Hashable, Sendable, CustomStringConvertible {
    public let major: Int
    public let minor: Int
    public let patch: Int

    public init(_ major: Int, _ minor: Int, _ patch: Int) {
        self.major = major
        self.minor = minor
        self.patch = patch
    }

    /// Reads `1.2.3`, and `v1.2.3` as a tag is written. Nil for anything
    /// else: a pre-release such as `1.2.3-beta`, two numbers, a number
    /// with a sign or with more than six digits.
    public init?(_ text: String) {
        var rest = Substring(text)
        if rest.hasPrefix("v") { rest = rest.dropFirst() }
        let parts = rest.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return nil }
        var numbers: [Int] = []
        for part in parts {
            guard !part.isEmpty, part.utf8.count <= 6, part.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
                  let number = Int(part) else { return nil }
            numbers.append(number)
        }
        self.init(numbers[0], numbers[1], numbers[2])
    }

    /// The version of the program this is part of.
    public static let current = ReleaseVersion(Brand.version) ?? ReleaseVersion(0, 0, 0)

    public var description: String { "\(major).\(minor).\(patch)" }

    public static func < (left: ReleaseVersion, right: ReleaseVersion) -> Bool {
        (left.major, left.minor, left.patch) < (right.major, right.minor, right.patch)
    }
}
