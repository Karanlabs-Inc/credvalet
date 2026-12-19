import Foundation

/// The smallest part of DER needed to hand an RSA key to the Security
/// framework: `INTEGER` and `SEQUENCE`, definite lengths.
enum DER {
    /// Encodes a non-negative integer from its bytes, most significant
    /// first. Leading zeros are dropped, and one zero byte is put in front
    /// when the top bit is set so that the value does not read as negative.
    static func integer<Bytes: Collection>(_ magnitude: Bytes) -> [UInt8]
    where Bytes.Element == UInt8 {
        var content = Array(magnitude.drop(while: { $0 == 0 }))
        if content.isEmpty || content[0] & 0x80 != 0 {
            content.insert(0, at: 0)
        }
        return [0x02] + length(content.count) + content
    }

    /// Encodes a sequence of already encoded elements.
    static func sequence(_ elements: [[UInt8]]) -> [UInt8] {
        let content = elements.flatMap { $0 }
        return [0x30] + length(content.count) + content
    }

    /// Encodes a length: one byte below 128, otherwise the number of length
    /// bytes with the top bit set, followed by the length.
    static func length(_ count: Int) -> [UInt8] {
        if count < 0x80 {
            return [UInt8(count)]
        }
        var digits: [UInt8] = []
        var rest = count
        while rest > 0 {
            digits.insert(UInt8(truncatingIfNeeded: rest), at: 0)
            rest >>= 8
        }
        return [0x80 | UInt8(digits.count)] + digits
    }
}
