import Foundation

/// A non-negative integer of any size, with just the operations needed to
/// check an RSA private key and to derive the two exponents that PKCS#1
/// wants and the OpenSSH format leaves out.
///
/// The operands are secret, so the arithmetic takes the same steps whatever
/// their value: loop counts depend on lengths only, and the one conditional
/// step in the division is done with a mask instead of a branch. This is
/// care, not a guarantee. The signing itself is left to the Security
/// framework.
struct BigUInt: Equatable {
    /// 64-bit digits, least significant first, with no zero digit at the top.
    /// Zero has no digits.
    private(set) var limbs: [UInt64]

    static let zero = BigUInt(limbs: [])
    static let one = BigUInt(limbs: [1])

    init(limbs: [UInt64]) {
        var trimmed = limbs
        while let last = trimmed.last, last == 0 {
            trimmed.removeLast()
        }
        self.limbs = trimmed
    }

    /// Creates a number from its bytes, most significant first.
    init<Bytes: BidirectionalCollection>(bigEndian bytes: Bytes) where Bytes.Element == UInt8 {
        var limbs: [UInt64] = []
        limbs.reserveCapacity(bytes.count / 8 + 1)
        var limb: UInt64 = 0
        var shift: UInt64 = 0
        for byte in bytes.reversed() {
            limb |= UInt64(byte) << shift
            shift += 8
            if shift == 64 {
                limbs.append(limb)
                limb = 0
                shift = 0
            }
        }
        if shift > 0 {
            limbs.append(limb)
        }
        self.init(limbs: limbs)
    }

    /// The bytes of the number, most significant first, without leading
    /// zeros. Empty for zero.
    var bigEndianBytes: Data {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(limbs.count * 8)
        for limb in limbs.reversed() {
            var shift: UInt64 = 64
            while shift > 0 {
                shift -= 8
                bytes.append(UInt8(truncatingIfNeeded: limb >> shift))
            }
        }
        return Data(bytes.drop(while: { $0 == 0 }))
    }

    var isZero: Bool { limbs.isEmpty }

    var isOdd: Bool { (limbs.first ?? 0) & 1 == 1 }

    /// Number of bits needed to write the number. Zero for zero.
    var bitWidth: Int {
        guard let top = limbs.last else { return 0 }
        return limbs.count * 64 - top.leadingZeroBitCount
    }

    /// The product of two numbers, by the schoolbook method.
    func multiplied(by other: BigUInt) -> BigUInt {
        if isZero || other.isZero {
            return .zero
        }
        let count = limbs.count
        let otherCount = other.limbs.count
        var product = [UInt64](repeating: 0, count: count + otherCount)
        var i = 0
        while i < count {
            let digit = limbs[i]
            var carry: UInt64 = 0
            var j = 0
            while j < otherCount {
                // digit * other[j] + product[i + j] + carry fits in 128 bits:
                // (2^64 - 1)^2 + 2 * (2^64 - 1) = 2^128 - 1.
                let (high, low) = digit.multipliedFullWidth(by: other.limbs[j])
                let (partial, overflow1) = product[i + j].addingReportingOverflow(low)
                let (sum, overflow2) = partial.addingReportingOverflow(carry)
                product[i + j] = sum
                carry = high &+ (overflow1 ? 1 : 0) &+ (overflow2 ? 1 : 0)
                j += 1
            }
            product[i + otherCount] = carry
            i += 1
        }
        return BigUInt(limbs: product)
    }

    /// The number minus one, or nil for zero.
    func decremented() -> BigUInt? {
        if isZero {
            return nil
        }
        var result = limbs
        var borrow: UInt64 = 1
        var i = 0
        while i < result.count {
            let (difference, overflow) = result[i].subtractingReportingOverflow(borrow)
            result[i] = difference
            borrow = overflow ? 1 : 0
            i += 1
        }
        return BigUInt(limbs: result)
    }

    /// The remainder of dividing by `modulus`, or nil when `modulus` is zero.
    ///
    /// Binary long division: the dividend is fed in one bit at a time, most
    /// significant first, and the modulus is taken off whenever the running
    /// remainder reaches it. Slow next to word-wise division, but simple
    /// enough to check by reading, and it runs once per key.
    func remainder(dividingBy modulus: BigUInt) -> BigUInt? {
        if modulus.isZero {
            return nil
        }
        // One extra digit: before the modulus is taken off, the remainder
        // can be as large as twice the modulus.
        let width = modulus.limbs.count + 1
        var divisor = modulus.limbs
        divisor.append(0)
        var remainder = [UInt64](repeating: 0, count: width)
        var reduced = [UInt64](repeating: 0, count: width)

        var limbIndex = limbs.count
        while limbIndex > 0 {
            limbIndex -= 1
            let limb = limbs[limbIndex]
            var bit: UInt64 = 64
            while bit > 0 {
                bit -= 1

                // remainder = remainder * 2 + next bit of the dividend
                var carry = (limb >> bit) & 1
                var i = 0
                while i < width {
                    let digit = remainder[i]
                    remainder[i] = (digit << 1) | carry
                    carry = digit >> 63
                    i += 1
                }

                // reduced = remainder - divisor
                var borrow: UInt64 = 0
                i = 0
                while i < width {
                    let (partial, overflow1) = remainder[i].subtractingReportingOverflow(divisor[i])
                    let (difference, overflow2) = partial.subtractingReportingOverflow(borrow)
                    reduced[i] = difference
                    borrow = (overflow1 ? 1 : 0) | (overflow2 ? 1 : 0)
                    i += 1
                }

                // A borrow means remainder < divisor: keep it. Otherwise
                // take the reduced value. `keep` is all ones or all zeros.
                let keep = 0 &- borrow
                i = 0
                while i < width {
                    remainder[i] = (remainder[i] & keep) | (reduced[i] & ~keep)
                    i += 1
                }
            }
        }
        return BigUInt(limbs: remainder)
    }
}
