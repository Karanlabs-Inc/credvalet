import XCTest

@testable import CredValetSSH

final class SSHWireTests: XCTestCase {
    // MARK: Reading

    func testReadsByteAndUInt32() throws {
        var reader = SSHWireReader(Data([0x7f, 0x01, 0x02, 0x03, 0x04, 0xff, 0xff, 0xff, 0xff]))
        XCTAssertEqual(try reader.readByte(), 0x7f)
        XCTAssertEqual(try reader.readUInt32(), 0x0102_0304)
        XCTAssertEqual(try reader.readUInt32(), UInt32.max)
        XCTAssertTrue(reader.isAtEnd)
        XCTAssertNoThrow(try reader.expectEnd())
    }

    func testTruncatedFixedWidthFieldsThrowAndDoNotAdvance() {
        var reader = SSHWireReader(Data([0x01, 0x02, 0x03]))
        XCTAssertThrowsError(try reader.readUInt32()) { XCTAssertEqual($0 as? SSHWireError, .truncated) }
        XCTAssertEqual(reader.remainingCount, 3)

        var empty = SSHWireReader(Data())
        XCTAssertThrowsError(try empty.readByte()) { XCTAssertEqual($0 as? SSHWireError, .truncated) }
        XCTAssertThrowsError(try empty.readUInt32()) { XCTAssertEqual($0 as? SSHWireError, .truncated) }
        XCTAssertThrowsError(try empty.readString()) { XCTAssertEqual($0 as? SSHWireError, .truncated) }
    }

    func testReadsStrings() throws {
        var reader = SSHWireReader(Data([0, 0, 0, 3, 0x61, 0x62, 0x63, 0, 0, 0, 0, 0x09]))
        XCTAssertEqual(try reader.readString(), Data("abc".utf8))
        XCTAssertEqual(try reader.readString(), Data())
        XCTAssertEqual(reader.remainingCount, 1)
        XCTAssertThrowsError(try reader.expectEnd()) {
            XCTAssertEqual($0 as? SSHWireError, .trailingData)
        }
    }

    func testStringLongerThanTheDataIsTruncated() {
        // Announces 4 bytes, carries 3.
        var reader = SSHWireReader(Data([0, 0, 0, 4, 1, 2, 3]))
        XCTAssertThrowsError(try reader.readString()) { XCTAssertEqual($0 as? SSHWireError, .truncated) }
        XCTAssertEqual(reader.remainingCount, 7, "a failed read must not move the position")
    }

    func testHugeAnnouncedLengthIsRejectedWithoutAllocating() {
        // 0xffffffff bytes announced, none present.
        var reader = SSHWireReader(Data([0xff, 0xff, 0xff, 0xff]))
        XCTAssertThrowsError(try reader.readString()) { XCTAssertEqual($0 as? SSHWireError, .truncated) }

        var limited = SSHWireReader(Data([0xff, 0xff, 0xff, 0xff]))
        XCTAssertThrowsError(try limited.readString(maximumLength: 1024)) {
            XCTAssertEqual($0 as? SSHWireError, .lengthExceedsLimit)
        }
    }

    func testStringAboveTheCallersLimitIsRejectedEvenIfPresent() {
        var reader = SSHWireReader(Data([0, 0, 0, 5, 1, 2, 3, 4, 5]))
        XCTAssertThrowsError(try reader.readString(maximumLength: 4)) {
            XCTAssertEqual($0 as? SSHWireError, .lengthExceedsLimit)
        }
        XCTAssertEqual(try reader.readString(maximumLength: 5), Data([1, 2, 3, 4, 5]))
    }

    func testReadsFromASliceThatDoesNotStartAtZero() throws {
        let whole = Data([0xaa, 0xbb, 0, 0, 0, 2, 0x68, 0x69, 0xcc])
        let slice = whole[2..<8]
        XCTAssertEqual(slice.startIndex, 2)
        var reader = SSHWireReader(slice)
        let value = try reader.readString()
        XCTAssertEqual(value, Data("hi".utf8))
        XCTAssertEqual(value.startIndex, 0, "values handed out are independent of the buffer")
        XCTAssertTrue(reader.isAtEnd)
    }

    func testReadBytes() throws {
        var reader = SSHWireReader(Data([1, 2, 3, 4]))
        XCTAssertEqual(try reader.readBytes(count: 3), Data([1, 2, 3]))
        XCTAssertThrowsError(try reader.readBytes(count: 2)) { XCTAssertEqual($0 as? SSHWireError, .truncated) }
        XCTAssertThrowsError(try reader.readBytes(count: -1)) { XCTAssertEqual($0 as? SSHWireError, .truncated) }
        XCTAssertEqual(try reader.readBytes(count: 0), Data())
        XCTAssertEqual(try reader.readBytes(count: 1), Data([4]))
    }

    func testReadsText() throws {
        var reader = SSHWireReader(Data([0, 0, 0, 11]) + Data("ssh-ed25519".utf8))
        XCTAssertEqual(try reader.readText(), "ssh-ed25519")
    }

    func testTextThatIsNotUTF8OrContainsNULIsRejected() {
        var invalid = SSHWireReader(Data([0, 0, 0, 2, 0xc3, 0x28]))
        XCTAssertThrowsError(try invalid.readText()) { XCTAssertEqual($0 as? SSHWireError, .invalidText) }
        XCTAssertEqual(invalid.remainingCount, 6)

        var embeddedNUL = SSHWireReader(Data([0, 0, 0, 3, 0x61, 0x00, 0x62]))
        XCTAssertThrowsError(try embeddedNUL.readText()) {
            XCTAssertEqual($0 as? SSHWireError, .invalidText)
        }
    }

    // MARK: Integers

    /// The examples of RFC 4251, section 5.
    func testReadsThePositiveIntegerExamplesOfRFC4251() throws {
        var zero = SSHWireReader(Data([0, 0, 0, 0]))
        XCTAssertEqual(try zero.readPositiveInteger(), Data())

        var large = SSHWireReader(
            Data([0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]))
        XCTAssertEqual(
            try large.readPositiveInteger(), Data([0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]))

        // 0x80 needs a zero byte in front so that it does not read as negative.
        var topBit = SSHWireReader(Data([0, 0, 0, 2, 0x00, 0x80]))
        XCTAssertEqual(try topBit.readPositiveInteger(), Data([0x80]))
    }

    func testNegativeIntegersAreRejected() {
        // -1234 and -0xdeadbeef from RFC 4251.
        for encoded in [[0, 0, 0, 2, 0xed, 0xcc], [0, 0, 0, 5, 0xff, 0x21, 0x52, 0x41, 0x11]] as [[UInt8]] {
            var reader = SSHWireReader(Data(encoded))
            XCTAssertThrowsError(try reader.readPositiveInteger()) {
                XCTAssertEqual($0 as? SSHWireError, .negativeInteger)
            }
            XCTAssertEqual(reader.remainingCount, encoded.count)
        }
    }

    func testRedundantLeadingZerosAreDroppedLikeOpenSSHDoes() throws {
        var reader = SSHWireReader(Data([0, 0, 0, 4, 0x00, 0x00, 0x01, 0x02]))
        XCTAssertEqual(try reader.readPositiveInteger(), Data([0x01, 0x02]))

        var onlyZeros = SSHWireReader(Data([0, 0, 0, 2, 0x00, 0x00]))
        XCTAssertEqual(try onlyZeros.readPositiveInteger(), Data())
    }

    func testIntegerSizeLimit() throws {
        // Four bytes of magnitude with a limit of four: accepted with and
        // without the sign byte.
        var plain = SSHWireReader(Data([0, 0, 0, 4, 0x7f, 2, 3, 4]))
        XCTAssertEqual(try plain.readPositiveInteger(maximumLength: 4), Data([0x7f, 2, 3, 4]))
        var padded = SSHWireReader(Data([0, 0, 0, 5, 0x00, 0xff, 2, 3, 4]))
        XCTAssertEqual(try padded.readPositiveInteger(maximumLength: 4), Data([0xff, 2, 3, 4]))

        // Five bytes of magnitude: refused.
        var tooLong = SSHWireReader(Data([0, 0, 0, 5, 0x01, 1, 2, 3, 4]))
        XCTAssertThrowsError(try tooLong.readPositiveInteger(maximumLength: 4)) {
            XCTAssertEqual($0 as? SSHWireError, .lengthExceedsLimit)
        }
        var wayTooLong = SSHWireReader(Data([0, 0, 0, 6, 0x00, 0x00, 1, 2, 3, 4]))
        XCTAssertThrowsError(try wayTooLong.readPositiveInteger(maximumLength: 4)) {
            XCTAssertEqual($0 as? SSHWireError, .lengthExceedsLimit)
        }
    }

    func testDefaultIntegerLimitIs16384Bits() throws {
        var atLimit = SSHWireWriter()
        atLimit.writePositiveInteger([UInt8](repeating: 0xff, count: 2048))
        var reader = SSHWireReader(atLimit.data)
        XCTAssertEqual(try reader.readPositiveInteger().count, 2048)

        var aboveLimit = SSHWireWriter()
        aboveLimit.writePositiveInteger([UInt8](repeating: 0xff, count: 2049))
        var rejecting = SSHWireReader(aboveLimit.data)
        XCTAssertThrowsError(try rejecting.readPositiveInteger()) {
            XCTAssertEqual($0 as? SSHWireError, .lengthExceedsLimit)
        }
    }

    func testTruncatedIntegerIsRejected() {
        var reader = SSHWireReader(Data([0, 0, 0, 3, 0x01, 0x02]))
        XCTAssertThrowsError(try reader.readPositiveInteger()) {
            XCTAssertEqual($0 as? SSHWireError, .truncated)
        }
    }

    // MARK: Writing

    func testWritesFixedWidthFieldsAndStrings() {
        var writer = SSHWireWriter()
        writer.writeByte(0x0b)
        writer.writeUInt32(0xdead_beef)
        writer.writeString([UInt8]([1, 2, 3]))
        writer.writeText("hé")
        writer.writeString([UInt8]())
        writer.writeBytes([UInt8]([9, 9]))
        XCTAssertEqual(
            writer.bytes,
            [0x0b, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 3, 0x68, 0xc3, 0xa9, 0, 0, 0, 0, 9, 9])
        XCTAssertEqual(writer.count, 25)
        XCTAssertEqual(writer.data, Data(writer.bytes))
    }

    /// The examples of RFC 4251, section 5.
    func testWritesThePositiveIntegerExamplesOfRFC4251() {
        func encode(_ magnitude: [UInt8]) -> [UInt8] {
            var writer = SSHWireWriter()
            writer.writePositiveInteger(magnitude)
            return writer.bytes
        }
        XCTAssertEqual(encode([]), [0, 0, 0, 0])
        XCTAssertEqual(encode([0]), [0, 0, 0, 0], "zero has no bytes, however it is given")
        XCTAssertEqual(
            encode([0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]),
            [0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7])
        XCTAssertEqual(encode([0x80]), [0, 0, 0, 2, 0x00, 0x80])
        XCTAssertEqual(encode([0x00, 0x00, 0x7f]), [0, 0, 0, 1, 0x7f], "leading zeros are dropped")
        XCTAssertEqual(encode([0x00, 0xff, 0x01]), [0, 0, 0, 3, 0x00, 0xff, 0x01])
    }

    func testIntegersSurviveARoundTrip() throws {
        var generator = SystemRandomNumberGenerator()
        for length in [1, 2, 31, 32, 33, 255, 256, 257, 512] {
            for _ in 0..<20 {
                var magnitude = (0..<length).map { _ in UInt8.random(in: 0...255, using: &generator) }
                if magnitude[0] == 0 {
                    magnitude[0] = 1
                }
                var writer = SSHWireWriter()
                writer.writePositiveInteger(magnitude)
                writer.writeByte(0x55)
                var reader = SSHWireReader(writer.data)
                XCTAssertEqual(try reader.readPositiveInteger(), Data(magnitude))
                XCTAssertEqual(try reader.readByte(), 0x55)
            }
        }
    }

    /// Whatever bytes arrive, the reader either returns a value or throws.
    /// It must never read out of bounds, which would crash this test.
    func testRandomInputNeverCrashesTheReader() {
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<2000 {
            let length = Int.random(in: 0...64, using: &generator)
            var bytes = (0..<length).map { _ in UInt8.random(in: 0...255, using: &generator) }
            // Make short, plausible lengths likely, so that reads get past
            // the first field now and then.
            if bytes.count >= 4, Bool.random(using: &generator) {
                bytes[0] = 0
                bytes[1] = 0
                bytes[2] = 0
                bytes[3] = UInt8.random(in: 0...40, using: &generator)
            }
            var reader = SSHWireReader(Data(bytes))
            for _ in 0..<8 {
                switch Int.random(in: 0..<5, using: &generator) {
                case 0: _ = try? reader.readByte()
                case 1: _ = try? reader.readUInt32()
                case 2: _ = try? reader.readString()
                case 3: _ = try? reader.readPositiveInteger()
                default: _ = try? reader.readText()
                }
            }
            XCTAssertGreaterThanOrEqual(reader.remainingCount, 0)
            XCTAssertLessThanOrEqual(reader.remainingCount, bytes.count)
        }
    }
}
