import XCTest

@testable import CredValetSSH

final class DERTests: XCTestCase {
    func testIntegers() {
        XCTAssertEqual(DER.integer([UInt8]()), [0x02, 0x01, 0x00])
        XCTAssertEqual(DER.integer([UInt8]([0x00, 0x00])), [0x02, 0x01, 0x00])
        XCTAssertEqual(DER.integer([UInt8]([0x7f])), [0x02, 0x01, 0x7f])
        // A leading zero keeps a value with the top bit set positive.
        XCTAssertEqual(DER.integer([UInt8]([0x80])), [0x02, 0x02, 0x00, 0x80])
        XCTAssertEqual(DER.integer([UInt8]([0x01, 0x00])), [0x02, 0x02, 0x01, 0x00])
        XCTAssertEqual(DER.integer([UInt8]([0x00, 0x00, 0x01, 0x00, 0x01])), [0x02, 0x03, 0x01, 0x00, 0x01])
        XCTAssertEqual(DER.integer(Data([0x00, 0xff])), [0x02, 0x02, 0x00, 0xff])
    }

    func testLengths() {
        XCTAssertEqual(DER.length(0), [0x00])
        XCTAssertEqual(DER.length(127), [0x7f])
        XCTAssertEqual(DER.length(128), [0x81, 0x80])
        XCTAssertEqual(DER.length(255), [0x81, 0xff])
        XCTAssertEqual(DER.length(256), [0x82, 0x01, 0x00])
        XCTAssertEqual(DER.length(65535), [0x82, 0xff, 0xff])
        XCTAssertEqual(DER.length(65536), [0x83, 0x01, 0x00, 0x00])
    }

    func testLongInteger() {
        let magnitude = [UInt8](repeating: 0xab, count: 256)
        let encoded = DER.integer(magnitude)
        XCTAssertEqual(Array(encoded.prefix(5)), [0x02, 0x82, 0x01, 0x01, 0x00])
        XCTAssertEqual(encoded.count, 4 + 257)
    }

    func testSequence() {
        XCTAssertEqual(DER.sequence([]), [0x30, 0x00])
        XCTAssertEqual(
            DER.sequence([DER.integer([UInt8]([0x01])), DER.integer([UInt8]([0x80]))]),
            [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80])
        let long = DER.sequence([DER.integer([UInt8](repeating: 0x11, count: 200))])
        XCTAssertEqual(Array(long.prefix(3)), [0x30, 0x81, 0xcb])
    }
}
