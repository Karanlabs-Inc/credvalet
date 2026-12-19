import XCTest

@testable import CredValetSSH

extension SSHAgentFrameBuffer {
    fileprivate mutating func append(_ bytes: [UInt8]) {
        bytes.withUnsafeBytes { append($0) }
    }
}

/// The agent protocol without a socket: parsing requests, building replies
/// and cutting a byte stream into messages.
final class SSHAgentProtocolTests: XCTestCase {
    private let maximum = SSHAgentLimits().maximumMessageLength

    private func signBody(publicKeyBlob: [UInt8], data: [UInt8], flags: UInt32) -> Data {
        Data(
            [13]
                + AgentMessages.signRequestContents(
                    publicKeyBlob: Data(publicKeyBlob), data: Data(data), flags: flags))
    }

    // MARK: Requests

    func testMessageNumbers() {
        XCTAssertEqual(SSHAgentMessage.failure, 5)
        XCTAssertEqual(SSHAgentMessage.requestIdentities, 11)
        XCTAssertEqual(SSHAgentMessage.identitiesAnswer, 12)
        XCTAssertEqual(SSHAgentMessage.signRequest, 13)
        XCTAssertEqual(SSHAgentMessage.signResponse, 14)
        XCTAssertEqual(maximum, 256 * 1024)
    }

    func testRequestIdentities() throws {
        XCTAssertEqual(try SSHAgentRequest(body: Data([11])), .requestIdentities)
        XCTAssertThrowsError(try SSHAgentRequest(body: Data([11, 0])), "bytes after the type")
    }

    func testSignRequest() throws {
        XCTAssertEqual(
            try SSHAgentRequest(body: signBody(publicKeyBlob: [1, 2, 3], data: Array("abc".utf8), flags: 4)),
            .sign(publicKeyBlob: Data([1, 2, 3]), data: Data("abc".utf8), flags: 4))
        XCTAssertEqual(
            try SSHAgentRequest(body: signBody(publicKeyBlob: [9], data: [], flags: 0xffff_ffff)),
            .sign(publicKeyBlob: Data([9]), data: Data(), flags: 0xffff_ffff))
    }

    func testRequestInTheMiddleOfOtherData() throws {
        let body = signBody(publicKeyBlob: [1, 2, 3], data: [4, 5], flags: 2)
        let surrounded = Data([0xaa, 0xbb]) + body + Data([0xcc])
        let slice = surrounded[2..<(2 + body.count)]
        XCTAssertEqual(
            try SSHAgentRequest(body: slice),
            .sign(publicKeyBlob: Data([1, 2, 3]), data: Data([4, 5]), flags: 2))
    }

    func testEveryTruncationOfASignRequestIsRejected() {
        let body = signBody(publicKeyBlob: Array(0..<51), data: Array("data to sign".utf8), flags: 2)
        for length in 1..<body.count {
            XCTAssertThrowsError(try SSHAgentRequest(body: body.prefix(length)), "cut to \(length) bytes")
        }
    }

    func testMalformedSignRequestsAreRejected() {
        let good = signBody(publicKeyBlob: [1, 2, 3], data: [4, 5], flags: 0)
        XCTAssertThrowsError(try SSHAgentRequest(body: good + Data([0])), "bytes after the flags")
        XCTAssertThrowsError(
            try SSHAgentRequest(body: signBody(publicKeyBlob: [], data: [4, 5], flags: 0)), "no key")
        // A string that claims to be longer than the message.
        for claimed: [UInt8] in [[0, 0, 0, 200], [0x7f, 0xff, 0xff, 0xff], [0xff, 0xff, 0xff, 0xff]] {
            XCTAssertThrowsError(try SSHAgentRequest(body: Data([13] + claimed + [1, 2, 3])))
            XCTAssertThrowsError(try SSHAgentRequest(body: Data([13, 0, 0, 0, 1, 7] + claimed + [1, 2, 3])))
        }
    }

    func testEmptyBodyIsRejected() {
        XCTAssertThrowsError(try SSHAgentRequest(body: Data()))
    }

    func testEveryOtherTypeIsUnsupported() throws {
        for type in UInt8.min...UInt8.max where type != 11 && type != 13 {
            XCTAssertEqual(try SSHAgentRequest(body: Data([type])), .unsupported(type: type))
            XCTAssertEqual(
                try SSHAgentRequest(body: Data([type, 0xff, 0xff, 0xff, 0xff, 1])), .unsupported(type: type))
        }
    }

    // MARK: Replies

    func testFailureReply() {
        XCTAssertEqual(SSHAgentReply.failure, [0, 0, 0, 1, 5])
    }

    func testIdentitiesReply() {
        XCTAssertEqual(SSHAgentReply.identities([], maximumLength: maximum), [0, 0, 0, 5, 12, 0, 0, 0, 0])

        let identities = [
            SSHAgentIdentity(publicKeyBlob: Data([1, 2, 3]), comment: "ab"),
            SSHAgentIdentity(publicKeyBlob: Data([4]), comment: ""),
        ]
        XCTAssertEqual(
            SSHAgentReply.identities(identities, maximumLength: maximum),
            [
                0, 0, 0, 27, 12, 0, 0, 0, 2,
                0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 2, 0x61, 0x62,
                0, 0, 0, 1, 4, 0, 0, 0, 0,
            ])
    }

    func testListedCommentsAreOneLine() throws {
        let identities = [
            SSHAgentIdentity(publicKeyBlob: Data([1]), comment: " label\nssh-ed25519 AAAA another\r\n"),
            SSHAgentIdentity(publicKeyBlob: Data([2]), comment: "tab\tnul\u{0}separator\u{2028}end"),
            SSHAgentIdentity(publicKeyBlob: Data([3]), comment: "anahtar 🔑 şifre"),
        ]
        let reply = SSHAgentReply.identities(identities, maximumLength: maximum)
        XCTAssertEqual(reply[4], SSHAgentMessage.identitiesAnswer)
        XCTAssertEqual(Array(reply.prefix(4)), [0, 0, 0, UInt8(reply.count - 4)])
        let listed = try AgentMessages.identities(in: Data(reply.dropFirst(5)))
        XCTAssertEqual(listed.map(\.publicKeyBlob), [Data([1]), Data([2]), Data([3])])
        XCTAssertEqual(
            listed.map(\.comment),
            ["label ssh-ed25519 AAAA another", "tab nul separator end", "anahtar 🔑 şifre"])
    }

    func testIdentitiesThatDoNotFitBecomeAFailure() {
        // type, count, two length prefixes: 13 bytes around the contents.
        let fits = [SSHAgentIdentity(publicKeyBlob: Data(count: 100), comment: String(repeating: "c", count: 1000 - 113))]
        XCTAssertEqual(SSHAgentReply.identities(fits, maximumLength: 1000).count, 4 + 1000)
        let tooLong = [SSHAgentIdentity(publicKeyBlob: Data(count: 100), comment: String(repeating: "c", count: 1000 - 112))]
        XCTAssertEqual(SSHAgentReply.identities(tooLong, maximumLength: 1000), SSHAgentReply.failure)

        let many = [SSHAgentIdentity](
            repeating: SSHAgentIdentity(publicKeyBlob: Data(count: 51), comment: "a key"), count: 10_000)
        XCTAssertEqual(SSHAgentReply.identities(many, maximumLength: maximum), SSHAgentReply.failure)
    }

    func testSignatureReply() {
        XCTAssertEqual(
            SSHAgentReply.signature(Data([7, 8, 9]), maximumLength: maximum),
            [0, 0, 0, 8, 14, 0, 0, 0, 3, 7, 8, 9])
        XCTAssertEqual(SSHAgentReply.signature(Data(count: 995), maximumLength: 1000).count, 4 + 1000)
        XCTAssertEqual(SSHAgentReply.signature(Data(count: 996), maximumLength: 1000), SSHAgentReply.failure)
    }

    // MARK: Framing

    func testCutsMessages() {
        var buffer = SSHAgentFrameBuffer()
        XCTAssertEqual(buffer.next(maximumLength: maximum), .incomplete)
        buffer.append([0, 0, 0, 1, 11, 0, 0, 0, 3, 27, 1, 2, 0, 0])
        XCTAssertEqual(buffer.next(maximumLength: maximum), .message(Data([11])))
        XCTAssertEqual(buffer.next(maximumLength: maximum), .message(Data([27, 1, 2])))
        XCTAssertEqual(buffer.next(maximumLength: maximum), .incomplete)
        XCTAssertEqual(buffer.count, 2)
        buffer.append([0, 2, 5, 6])
        XCTAssertEqual(buffer.next(maximumLength: maximum), .message(Data([5, 6])))
        XCTAssertEqual(buffer.count, 0)
    }

    func testWaitsForTheWholeMessage() {
        var buffer = SSHAgentFrameBuffer()
        let frame: [UInt8] = [0, 0, 0, 4, 13, 1, 2, 3]
        for byte in frame.dropLast() {
            buffer.append([byte])
            XCTAssertEqual(buffer.next(maximumLength: maximum), .incomplete)
        }
        buffer.append([3])
        XCTAssertEqual(buffer.next(maximumLength: maximum), .message(Data([13, 1, 2, 3])))
    }

    func testLengthOfZeroIsInvalid() {
        var buffer = SSHAgentFrameBuffer()
        buffer.append([0, 0, 0, 0])
        XCTAssertEqual(buffer.next(maximumLength: maximum), .invalid)
        // And stays invalid: nothing is skipped.
        XCTAssertEqual(buffer.next(maximumLength: maximum), .invalid)
    }

    func testLengthAboveTheLimitIsInvalidBeforeTheMessageArrives() {
        for header: [UInt8] in [[0, 4, 0, 1], [0x7f, 0xff, 0xff, 0xff], [0x80, 0, 0, 0], [0xff, 0xff, 0xff, 0xff]] {
            var buffer = SSHAgentFrameBuffer()
            buffer.append(header)
            XCTAssertEqual(buffer.next(maximumLength: maximum), .invalid, "\(header)")
        }
        var atTheLimit = SSHAgentFrameBuffer()
        atTheLimit.append([0, 4, 0, 0])
        XCTAssertEqual(atTheLimit.next(maximumLength: maximum), .incomplete)
    }

    func testLargestMessageIsAccepted() {
        var buffer = SSHAgentFrameBuffer()
        buffer.append([0, 4, 0, 0])
        let body = [UInt8](repeating: 0x5a, count: maximum)
        buffer.append(body)
        XCTAssertEqual(buffer.count, SSHAgentLimits().inputBufferLimit)
        XCTAssertEqual(buffer.next(maximumLength: maximum), .message(Data(body)))
        XCTAssertEqual(buffer.count, 0)
    }

    /// Whatever way a stream is cut into pieces, the same messages come out.
    func testAnyChunkingGivesTheSameMessages() {
        var generator = SystemRandomNumberGenerator()
        var messages: [[UInt8]] = []
        var stream: [UInt8] = []
        for _ in 0..<3_000 {
            let length = Int.random(in: 1...40, using: &generator)
            let body = (0..<length).map { _ in UInt8.random(in: 0...255, using: &generator) }
            messages.append(body)
            stream += [0, 0, 0, UInt8(length)] + body
        }

        for maximumChunk in [1, 7, 4096, 70_000, stream.count] {
            var buffer = SSHAgentFrameBuffer()
            var received: [[UInt8]] = []
            var offset = 0
            while offset < stream.count {
                let chunk = min(Int.random(in: 1...maximumChunk, using: &generator), stream.count - offset)
                buffer.append(Array(stream[offset..<offset + chunk]))
                offset += chunk
                while case .message(let body) = buffer.next(maximumLength: maximum) {
                    received.append([UInt8](body))
                }
            }
            XCTAssertEqual(received, messages, "chunks of up to \(maximumChunk) bytes")
            XCTAssertEqual(buffer.count, 0)
        }
    }

    func testRandomBytesNeverCrashTheParser() {
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<20_000 {
            let length = Int.random(in: 0...64, using: &generator)
            var bytes = (0..<length).map { _ in UInt8.random(in: 0...255, using: &generator) }
            if !bytes.isEmpty, Bool.random(using: &generator) {
                bytes[0] = 13
            }
            _ = try? SSHAgentRequest(body: Data(bytes))

            var buffer = SSHAgentFrameBuffer()
            buffer.append(bytes)
            var steps = 0
            while case .message = buffer.next(maximumLength: 48), steps < 100 {
                steps += 1
            }
        }
    }
}
