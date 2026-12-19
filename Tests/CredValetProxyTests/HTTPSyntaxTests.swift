import Foundation
import NIOHTTP1
import XCTest

@testable import CredValetProxy

/// What the proxy reads out of names and values on the wire has to be what
/// an HTTP parser reads out of the same bytes. Swift compares and folds text
/// by Unicode rules, which is more than HTTP knows: the Kelvin sign
/// lowercases to `k`, a no-break space counts as white space, and a comma
/// followed by a combining mark is one character that is not a comma.
final class HTTPSyntaxTests: XCTestCase {
    private let kelvin = "\u{212A}"
    private let noBreakSpace = "\u{00A0}"
    private let combiningAcute = "\u{0301}"

    private func bytes(_ text: String) -> [UInt8] { Array(text.utf8) }

    func testOnlyTheLettersAToZAreLowercased() {
        XCTAssertEqual("Transfer-ENCODING".asciiLowercased(), "transfer-encoding")
        XCTAssertEqual("@[`{ 09".asciiLowercased(), "@[`{ 09", "the neighbours of A, Z, a and z stay")

        // The premise: Unicode reads this word as `chunked`.
        let odd = "chun\(self.kelvin)ed"
        XCTAssertEqual(odd.lowercased(), "chunked")
        XCTAssertEqual(self.bytes(odd.asciiLowercased()), self.bytes(odd))
        XCTAssertNotEqual(odd.asciiLowercased(), "chunked")
        XCTAssertEqual(self.bytes("\u{00C9}T\u{00C9}".asciiLowercased()), self.bytes("\u{00C9}t\u{00C9}"))
    }

    func testOnlySpacesAndTabsAreTrimmed() {
        XCTAssertEqual(" \t value \t ".trimmingASCIIWhitespace(), "value")
        XCTAssertEqual("".trimmingASCIIWhitespace(), "")
        XCTAssertEqual(" \t ".trimmingASCIIWhitespace(), "")
        for space in [self.noBreakSpace, "\u{2003}", "\u{3000}", "\u{000B}", "\u{000C}"] {
            let text = "\(space)value\(space)"
            XCTAssertEqual(self.bytes(text.trimmingASCIIWhitespace()), self.bytes(text), text.debugDescription)
            XCTAssertEqual(self.bytes(" \(text) ".trimmingASCIIWhitespace()), self.bytes(text), text.debugDescription)
        }
    }

    func testListsAreCutAtEveryCommaByte() {
        XCTAssertEqual(HTTPSyntax.listMembers("a, b ,\tc"), ["a", "b", "c"])
        XCTAssertEqual(HTTPSyntax.listMembers("a"), ["a"])
        XCTAssertEqual(HTTPSyntax.listMembers(""), [""])
        XCTAssertEqual(HTTPSyntax.listMembers("a,"), ["a", ""])
        XCTAssertEqual(HTTPSyntax.listMembers(" , a,,"), ["", "a", "", ""])

        // To Swift the comma and the mark after it are one character.
        let members = HTTPSyntax.listMembers("close,\(self.combiningAcute)")
        XCTAssertEqual(members.map(self.bytes), [self.bytes("close"), self.bytes(self.combiningAcute)])
    }

    private func codings(_ lines: String...) -> [String] {
        var headers = HTTPHeaders()
        for line in lines { headers.add(name: "Transfer-Encoding", value: line) }
        return HTTPSyntax.transferCodings(headers)
    }

    func testTransferCodingsAreReadTheWayAParserReadsThem() {
        XCTAssertEqual(self.codings(), [])
        XCTAssertEqual(self.codings("Chunked"), ["chunked"])
        XCTAssertEqual(self.codings("GZip ,\tCHUNKED"), ["gzip", "chunked"])
        XCTAssertEqual(self.codings("gzip", "chunked"), ["gzip", "chunked"])
        XCTAssertEqual(self.codings("chunked,"), ["chunked", ""])

        // None of these says `chunked` to a parser, so none may say it here.
        for odd in [
            "chun\(self.kelvin)ed", "chunked\(self.noBreakSpace)", "\u{2003}chunked", "chunked\(self.combiningAcute)",
            "chunked\u{000B}",
        ] {
            let read = self.codings(odd)
            XCTAssertEqual(read.count, 1, odd.debugDescription)
            XCTAssertNotEqual(read.first, "chunked", odd.debugDescription)
            XCTAssertFalse(read.allSatisfy(HTTPSyntax.isToken), "\(odd.debugDescription) must be refused as a coding")
        }

        // And this one says `chunked` and then something else.
        let two = self.codings("chunked,\(self.combiningAcute)")
        XCTAssertEqual(two.first, "chunked")
        XCTAssertEqual(two.count, 2)
        XCTAssertFalse(two.allSatisfy(HTTPSyntax.isToken))
    }

    func testListMembershipIsDecidedOnBytes() {
        var headers = HTTPHeaders()
        headers.add(name: "Connection", value: "Keep-Alive")
        headers.add(name: "Connection", value: "x-other,\tUPGRADE")
        XCTAssertTrue(HTTPSyntax.listContains(headers, name: "connection", token: "keep-alive"))
        XCTAssertTrue(HTTPSyntax.listContains(headers, name: "connection", token: "upgrade"))
        XCTAssertFalse(HTTPSyntax.listContains(headers, name: "connection", token: "close"))
        XCTAssertFalse(HTTPSyntax.listContains(headers, name: "connection", token: "x"))

        var odd = HTTPHeaders()
        odd.add(name: "Connection", value: "\(self.kelvin)eep-alive, upgrade\(self.noBreakSpace)")
        XCTAssertFalse(HTTPSyntax.listContains(odd, name: "connection", token: "keep-alive"))
        XCTAssertFalse(HTTPSyntax.listContains(odd, name: "connection", token: "upgrade"))

        var cut = HTTPHeaders()
        cut.add(name: "Connection", value: "close,\(self.combiningAcute)")
        XCTAssertTrue(HTTPSyntax.listContains(cut, name: "connection", token: "close"))
    }

    func testAbsoluteTargetsAreTakenApartOnBytes() throws {
        let plain = try XCTUnwrap(AbsoluteHTTPTarget("HTTP://Example.COM:8080/a/b?c=d#e"))
        XCTAssertEqual(plain.target.host.name, "example.com")
        XCTAssertEqual(plain.target.port, 8080)
        XCTAssertEqual(plain.path, "/a/b?c=d")

        XCTAssertEqual(AbsoluteHTTPTarget("http://example.com")?.path, "/")
        XCTAssertEqual(AbsoluteHTTPTarget("http://example.com")?.target.port, 80)
        XCTAssertEqual(AbsoluteHTTPTarget("http://example.com?x=1")?.path, "/?x=1")
        XCTAssertEqual(AbsoluteHTTPTarget("http://example.com#top")?.path, "/")
        XCTAssertEqual(AbsoluteHTTPTarget("http://[::1]:81/x")?.target.host.name, "::1")

        // The slash, the question mark and the number sign end what they
        // end even when a combining mark follows them.
        let marked = try XCTUnwrap(AbsoluteHTTPTarget("http://example.com/\(self.combiningAcute)a?\(self.combiningAcute)b"))
        XCTAssertEqual(marked.target.host.name, "example.com")
        XCTAssertEqual(self.bytes(marked.path), self.bytes("/\(self.combiningAcute)a?\(self.combiningAcute)b"))
        let fragment = try XCTUnwrap(AbsoluteHTTPTarget("http://example.com/a#\(self.combiningAcute)b"))
        XCTAssertEqual(self.bytes(fragment.path), self.bytes("/a"))

        for refused in [
            "", "http://", "http:/example.com/", "https://example.com/", "/path", "example.com/path",
            "http://user@example.com/", "http://example.com:0/", "http://example.com:port/",
            "http://exam\(self.kelvin)le.com/", "http://example.com\(self.combiningAcute)/",
            "http:/\(self.combiningAcute)/example.com/", "http://example.com:80\(self.combiningAcute)/",
        ] {
            XCTAssertNil(AbsoluteHTTPTarget(refused), "\(refused.debugDescription) must be refused")
        }
    }

    private func sessionToken(_ value: String?) -> String? {
        var headers = HTTPHeaders()
        if let value { headers.add(name: "Proxy-Authorization", value: value) }
        return ProxyAuthorization.sessionToken(in: headers)
    }

    private func basic(_ credentials: String) -> String {
        Data(credentials.utf8).base64EncodedString()
    }

    func testTheSessionTokenIsThePasswordOfBasicCredentials() {
        XCTAssertEqual(self.sessionToken("Basic \(self.basic("credvalet:made-up-token"))"), "made-up-token")
        XCTAssertEqual(self.sessionToken("basic   \(self.basic(":made-up-token"))"), "made-up-token")
        XCTAssertEqual(
            self.sessionToken("BASIC \(self.basic("any:name:made:up"))"),
            "name:made:up",
            "the password begins after the first colon"
        )

        // The first colon byte is the first colon, whatever follows it.
        let marked = self.sessionToken("Basic \(self.basic("credvalet:\(self.combiningAcute)token:x"))")
        XCTAssertEqual(marked.map(self.bytes), self.bytes("\(self.combiningAcute)token:x"))

        for refused in [
            nil, "", "Basic", "Basic ", "Bearer \(self.basic("credvalet:made-up-token"))",
            "Basic \(self.basic("credvalet:"))", "Basic \(self.basic("no-colon-here"))", "Basic not*base64",
            "Basic \(self.basic("credvalet:made-up-token")) trailing", "Basic\t\(self.basic("credvalet:made-up-token"))",
            "Basic\(self.noBreakSpace)\(self.basic("credvalet:made-up-token"))",
        ] {
            XCTAssertNil(self.sessionToken(refused), "\(String(describing: refused)) must not yield a token")
        }
    }
}

final class BodyMeterTests: XCTestCase {
    func testABodyIsHeldToItsAnnouncedLength() {
        var exact = BodyMeter(announced: 10)
        XCTAssertFalse(exact.isComplete)
        XCTAssertTrue(exact.take(4))
        XCTAssertTrue(exact.take(0))
        XCTAssertFalse(exact.isComplete, "six bytes are still owed")
        XCTAssertFalse(exact.take(7), "one byte more than announced")
        XCTAssertTrue(exact.take(6), "a refused part is not counted")
        XCTAssertTrue(exact.isComplete)
        XCTAssertTrue(exact.take(0))
        XCTAssertFalse(exact.take(1))
        XCTAssertTrue(exact.isComplete)

        var empty = BodyMeter(announced: 0)
        XCTAssertTrue(empty.isComplete)
        XCTAssertFalse(empty.take(1))
        XCTAssertTrue(empty.isComplete)

        var huge = BodyMeter(announced: Int.max)
        XCTAssertTrue(huge.take(Int.max - 1))
        XCTAssertFalse(huge.take(2))
        XCTAssertTrue(huge.take(1))
        XCTAssertTrue(huge.isComplete)

        // No length announced: the body ends where its framing says.
        var open = BodyMeter(announced: nil)
        XCTAssertTrue(open.isComplete)
        XCTAssertTrue(open.take(1 << 40))
        XCTAssertTrue(open.isComplete)
    }
}
