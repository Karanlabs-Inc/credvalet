import Foundation
import XCTest

@testable import CredValetProxy

/// The certificates are checked with `/usr/bin/openssl`: an implementation
/// that shares no code with the one that wrote them.
final class CertificateAuthorityTests: XCTestCase {
    private var scratch: Scratch!

    override func setUpWithError() throws {
        self.scratch = try Scratch()
    }

    override func tearDown() {
        self.scratch = nil
    }

    // MARK: Helpers

    private static func pem(der: [UInt8]) -> String {
        let body = Data(der).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN CERTIFICATE-----\n\(body)\n-----END CERTIFICATE-----\n"
    }

    /// Runs `openssl x509` on a certificate and returns what it prints.
    private func x509(_ pem: String, _ arguments: [String]) throws -> ProcessResult {
        try Subprocess.openssl(["x509", "-noout"] + arguments, input: Data(pem.utf8))
    }

    private func text(_ pem: String) throws -> String {
        let result = try self.x509(pem, ["-text"])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        return result.text
    }

    /// The value of an extension as `openssl x509 -text` prints it: the line
    /// that follows its title.
    private static func extensionValue(_ title: String, in text: String) -> String? {
        let lines = text.components(separatedBy: "\n")
        guard let index = lines.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces).hasPrefix("X509v3 \(title):") }),
            index + 1 < lines.count
        else { return nil }
        return lines[index + 1].trimmingCharacters(in: .whitespaces)
    }

    private static func isCritical(_ title: String, in text: String) -> Bool {
        text.contains("X509v3 \(title): critical")
    }

    /// One of the two dates of a certificate (`-startdate` or `-enddate`).
    private func date(_ pem: String, _ option: String) throws -> Date {
        let result = try self.x509(pem, [option])
        XCTAssertEqual(result.exitCode, 0, result.errors)
        // notBefore=Dec  6 22:36:00 2026 GMT
        let value = try XCTUnwrap(result.text.split(separator: "=", maxSplits: 1).last)
            .split(separator: " ", omittingEmptySubsequences: true)
            .joined(separator: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "GMT")
        formatter.dateFormat = "MMM d HH:mm:ss yyyy 'GMT'"
        return try XCTUnwrap(formatter.date(from: value), value)
    }

    /// Whether `openssl verify` accepts `certificate` as a TLS server
    /// certificate under `root` alone.
    private func verifies(_ certificate: String, under root: String) throws -> Bool {
        let rootFile = try self.scratch.write("root-\(UUID().uuidString).pem", root)
        let certificateFile = try self.scratch.write("certificate-\(UUID().uuidString).pem", certificate)
        let result = try Subprocess.openssl(["verify", "-purpose", "sslserver", "-CAfile", rootFile, certificateFile])
        return result.exitCode == 0 && result.text.contains(": OK")
    }

    private func makeAuthority() throws -> CertificateAuthority {
        try CertificateAuthority(store: InMemoryCertificateAuthorityStore())
    }

    private func leafPEM(_ authority: CertificateAuthority, _ hosts: [String]) throws -> String {
        let leaf = try authority.issueLeaf(for: try hosts.map { try XCTUnwrap(ProxyHost($0)) })
        return Self.pem(der: leaf.certificateDER)
    }

    // MARK: The root

    func testRootIsCreatedOnFirstUseAndReloaded() throws {
        let store = InMemoryCertificateAuthorityStore()
        XCTAssertNil(try store.load())

        let first = try CertificateAuthority(store: store)
        let blob = try XCTUnwrap(try store.load())
        let second = try CertificateAuthority(store: store)

        XCTAssertEqual(first.certificatePEM, second.certificatePEM)
        XCTAssertEqual(try store.load(), blob, "loading must not rewrite a valid authority")
        XCTAssertTrue(first.certificatePEM.hasPrefix("-----BEGIN CERTIFICATE-----"))

        let other = try self.makeAuthority()
        XCTAssertNotEqual(first.certificatePEM, other.certificatePEM)
    }

    func testAReloadedAuthoritySignsForTheSameRoot() throws {
        let store = InMemoryCertificateAuthorityStore()
        let first = try CertificateAuthority(store: store)
        let second = try CertificateAuthority(store: store)
        XCTAssertTrue(try self.verifies(try self.leafPEM(second, ["example.com"]), under: first.certificatePEM))
    }

    func testRootCertificateProfile() throws {
        let authority = try self.makeAuthority()
        let root = authority.certificatePEM
        let text = try self.text(root)

        // Self-signed, P-256, and named after credvalet with an identifier.
        let subject = try self.x509(root, ["-subject"]).text.replacingOccurrences(of: "subject=", with: "")
        let issuer = try self.x509(root, ["-issuer"]).text.replacingOccurrences(of: "issuer=", with: "")
        XCTAssertEqual(subject, issuer)
        XCTAssertNotNil(subject.range(of: "O ?= ?credvalet", options: .regularExpression), subject)
        XCTAssertNotNil(subject.range(of: "CN ?= ?credvalet local proxy CA [0-9a-f]{8}", options: .regularExpression), subject)
        XCTAssertTrue(text.contains("Public Key Algorithm: id-ecPublicKey"), text)
        XCTAssertTrue(text.contains("prime256v1"), text)
        XCTAssertTrue(text.contains("Signature Algorithm: ecdsa-with-SHA256"), text)

        // May sign certificates, and nothing below it may.
        XCTAssertEqual(Self.extensionValue("Basic Constraints", in: text), "CA:TRUE, pathlen:0")
        XCTAssertTrue(Self.isCritical("Basic Constraints", in: text))
        XCTAssertEqual(Self.extensionValue("Key Usage", in: text), "Certificate Sign")
        XCTAssertTrue(Self.isCritical("Key Usage", in: text))

        // About ten years, starting a little in the past.
        let notBefore = try self.date(root, "-startdate")
        let notAfter = try self.date(root, "-enddate")
        XCTAssertLessThan(notBefore, Date().addingTimeInterval(-60))
        XCTAssertGreaterThan(notBefore, Date().addingTimeInterval(-86_400))
        XCTAssertGreaterThan(notAfter, Date().addingTimeInterval(3640 * 86_400))
        XCTAssertLessThan(notAfter, Date().addingTimeInterval(3660 * 86_400))
    }

    func testTwoAuthoritiesHaveDifferentSubjectsAndSerialNumbers() throws {
        let first = try self.makeAuthority()
        let second = try self.makeAuthority()
        XCTAssertNotEqual(first.rootSubject, second.rootSubject)
        XCTAssertNotEqual(
            try self.x509(first.certificatePEM, ["-serial"]).text,
            try self.x509(second.certificatePEM, ["-serial"]).text
        )
    }

    // MARK: Leaves

    func testLeafForDNSName() throws {
        let authority = try self.makeAuthority()
        let leaf = try self.leafPEM(authority, ["API.Example.com"])
        let text = try self.text(leaf)

        XCTAssertEqual(Self.extensionValue("Subject Alternative Name", in: text), "DNS:api.example.com")
        XCTAssertEqual(Self.extensionValue("Basic Constraints", in: text), "CA:FALSE")
        XCTAssertTrue(Self.isCritical("Basic Constraints", in: text))
        XCTAssertEqual(Self.extensionValue("Key Usage", in: text), "Digital Signature")
        XCTAssertEqual(Self.extensionValue("Extended Key Usage", in: text), "TLS Web Server Authentication")
        XCTAssertEqual(
            try self.x509(leaf, ["-issuer"]).text.replacingOccurrences(of: "issuer=", with: ""),
            try self.x509(authority.certificatePEM, ["-subject"]).text.replacingOccurrences(of: "subject=", with: "")
        )

        XCTAssertTrue(try self.verifies(leaf, under: authority.certificatePEM))
        XCTAssertFalse(
            try self.verifies(leaf, under: try self.makeAuthority().certificatePEM),
            "a leaf is good under its own authority only"
        )

        // A few days, starting a little in the past.
        let notBefore = try self.date(leaf, "-startdate")
        let notAfter = try self.date(leaf, "-enddate")
        XCTAssertLessThan(notBefore, Date().addingTimeInterval(-60))
        XCTAssertGreaterThan(notBefore, Date().addingTimeInterval(-2 * 86_400))
        XCTAssertGreaterThan(notAfter, Date().addingTimeInterval(86_400))
        XCTAssertLessThan(notAfter, Date().addingTimeInterval(8 * 86_400))
    }

    func testLeafForIPAddresses() throws {
        let authority = try self.makeAuthority()

        let v4 = try self.text(try self.leafPEM(authority, ["127.0.0.1"]))
        XCTAssertEqual(Self.extensionValue("Subject Alternative Name", in: v4), "IP Address:127.0.0.1")

        let v6 = try self.text(try self.leafPEM(authority, ["::1"]))
        XCTAssertEqual(Self.extensionValue("Subject Alternative Name", in: v6), "IP Address:0:0:0:0:0:0:0:1")

        // An address is never written as a DNS name, which clients would
        // not match against an IP target.
        XCTAssertFalse(v4.contains("DNS:"))
        XCTAssertFalse(v6.contains("DNS:"))
    }

    func testLeafNamesOnlyTheHostsAskedFor() throws {
        let authority = try self.makeAuthority()
        let text = try self.text(try self.leafPEM(authority, ["localhost", "127.0.0.1"]))
        XCTAssertEqual(
            Self.extensionValue("Subject Alternative Name", in: text),
            "DNS:localhost, IP Address:127.0.0.1"
        )
    }

    func testLeafSerialNumbersDiffer() throws {
        let authority = try self.makeAuthority()
        XCTAssertNotEqual(
            try self.x509(try self.leafPEM(authority, ["example.com"]), ["-serial"]).text,
            try self.x509(try self.leafPEM(authority, ["example.com"]), ["-serial"]).text
        )
    }

    func testServerContextIsCachedUntilRenewalIsDue() throws {
        let authority = try self.makeAuthority()
        let host = try XCTUnwrap(ProxyHost("example.com"))
        let now = Date()

        let first = try authority.serverContext(for: host, now: now)
        XCTAssertTrue(first === (try authority.serverContext(for: host, now: now.addingTimeInterval(3600))))
        XCTAssertFalse(first === (try authority.serverContext(for: try XCTUnwrap(ProxyHost("example.org")), now: now)))

        let later = now.addingTimeInterval(CertificateAuthority.leafLifetime - 3600)
        XCTAssertFalse(first === (try authority.serverContext(for: host, now: later)))
    }

    // MARK: The stored blob

    func testGarbageInTheStoreIsRefusedNotReplaced() throws {
        let garbage = Data("not an authority".utf8)
        let store = InMemoryCertificateAuthorityStore(blob: garbage)
        XCTAssertThrowsError(try CertificateAuthority(store: store)) { error in
            XCTAssertEqual(error as? CertificateAuthorityError, .invalidStoredAuthority)
        }
        XCTAssertEqual(try store.load(), garbage)
    }

    func testKeyThatDoesNotMatchTheCertificateIsRefused() throws {
        let first = InMemoryCertificateAuthorityStore()
        let second = InMemoryCertificateAuthorityStore()
        _ = try CertificateAuthority(store: first)
        _ = try CertificateAuthority(store: second)

        // The blob is the key followed by the certificate.
        func parts(_ store: InMemoryCertificateAuthorityStore) throws -> (key: String, certificate: String) {
            let text = String(decoding: try XCTUnwrap(try store.load()), as: UTF8.self)
            let cut = try XCTUnwrap(text.range(of: "-----BEGIN CERTIFICATE-----"))
            return (String(text[..<cut.lowerBound]), String(text[cut.lowerBound...]))
        }
        let mixed = InMemoryCertificateAuthorityStore(
            blob: Data((try parts(first).key + (try parts(second).certificate)).utf8)
        )
        XCTAssertThrowsError(try CertificateAuthority(store: mixed)) { error in
            XCTAssertEqual(error as? CertificateAuthorityError, .invalidStoredAuthority)
        }

        // The same pieces from one authority are accepted.
        let whole = InMemoryCertificateAuthorityStore(
            blob: Data((try parts(first).key + (try parts(first).certificate)).utf8)
        )
        XCTAssertNoThrow(try CertificateAuthority(store: whole))
    }

    func testALeafCertificateInTheStoreIsRefused() throws {
        // A key with a certificate that is not an authority's.
        let store = InMemoryCertificateAuthorityStore()
        let authority = try CertificateAuthority(store: store)
        let text = String(decoding: try XCTUnwrap(try store.load()), as: UTF8.self)
        let cut = try XCTUnwrap(text.range(of: "-----BEGIN CERTIFICATE-----"))
        let leaf = try self.leafPEM(authority, ["example.com"])

        let forged = InMemoryCertificateAuthorityStore(blob: Data((String(text[..<cut.lowerBound]) + leaf).utf8))
        XCTAssertThrowsError(try CertificateAuthority(store: forged)) { error in
            XCTAssertEqual(error as? CertificateAuthorityError, .invalidStoredAuthority)
        }
    }

    func testFileStoreKeepsTheBlobPrivate() throws {
        let store = FileCertificateAuthorityStore(url: self.scratch.url.appendingPathComponent("nested/proxy-ca.pem"))

        XCTAssertNil(try store.load())
        let authority = try CertificateAuthority(store: store)
        let attributes = try FileManager.default.attributesOfItem(atPath: store.url.path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        XCTAssertEqual(try CertificateAuthority(store: store).certificatePEM, authority.certificatePEM)

        // Only the blob is left behind, no temporary file.
        let siblings = try FileManager.default.contentsOfDirectory(atPath: store.url.deletingLastPathComponent().path)
        XCTAssertEqual(siblings, ["proxy-ca.pem"])
    }
}

final class ProxyHostTests: XCTestCase {
    func testAcceptedHosts() {
        XCTAssertEqual(ProxyHost("Example.COM")?.name, "example.com")
        XCTAssertEqual(ProxyHost("localhost")?.kind, .dnsName)
        XCTAssertEqual(ProxyHost("a-b_c.example")?.name, "a-b_c.example")
        XCTAssertEqual(ProxyHost("127.0.0.1")?.kind, .ipv4([127, 0, 0, 1]))
        XCTAssertEqual(ProxyHost("0:0:0:0:0:0:0:1")?.name, "::1")
        XCTAssertEqual(ProxyHost("::1")?.authorityForm, "[::1]")
        XCTAssertEqual(ProxyHost("4f3c2a")?.kind, .dnsName)
    }

    func testRefusedHosts() {
        let refused = [
            "", ".", "example.com.", ".example.com", "a..b", "exa mple.com", "example.com/path", "user@example.com",
            "ex\u{0}ample.com", "exämple.com", "127.1", "2130706433", "0x7f.1", "0x7f000001", "example.0x10",
            "1.2.3.4.5", "256.1.1.1", "fe80::1%en0", "[::1]", "::g", String(repeating: "a", count: 64) + ".com",
            String(repeating: "a.", count: 127) + "b",
        ]
        for host in refused {
            XCTAssertNil(ProxyHost(host), "\(host.debugDescription) must be refused")
        }
    }

    func testAuthorityParsing() {
        XCTAssertEqual(ProxyTarget(authority: "example.com:443", defaultPort: nil)?.port, 443)
        XCTAssertEqual(ProxyTarget(authority: "example.com:443", defaultPort: nil)?.host.name, "example.com")
        XCTAssertEqual(ProxyTarget(authority: "[::1]:8443", defaultPort: nil)?.host.name, "::1")
        XCTAssertEqual(ProxyTarget(authority: "[::1]", defaultPort: 443)?.port, 443)
        XCTAssertEqual(ProxyTarget(authority: "example.com", defaultPort: 80)?.port, 80)
        XCTAssertEqual(ProxyTarget(authority: "127.0.0.1:1", defaultPort: nil)?.host.kind, .ipv4([127, 0, 0, 1]))

        let refused = [
            "example.com", "example.com:", "example.com:0", "example.com:65536", "example.com:443x", "example.com:-1",
            "example.com:+443", "example.com:123456", ":443", "::1:443", "[::1", "[::1]443", "[example.com]:443",
            "[127.0.0.1]:443", "user@example.com:443", "example.com:443/path", "example.com:443:443", " example.com:443",
            // Nothing outside ASCII, wherever it is put: after a bracket or
            // a colon a combining mark makes one Swift character of the two.
            "example.com:\u{0301}443", "example.com\u{0301}:443", "[\u{0301}::1]:443", "[::1]\u{0301}:443",
            "[::1]:\u{0301}443", "exam\u{212A}le.com:443", "example.com:44\u{0663}",
        ]
        for authority in refused {
            XCTAssertNil(ProxyTarget(authority: authority, defaultPort: nil), "\(authority.debugDescription) must be refused")
        }
    }

    func testHostHeaderValue() throws {
        let target = try XCTUnwrap(ProxyTarget(authority: "[::1]:8443", defaultPort: nil))
        XCTAssertEqual(target.hostHeaderValue(defaultPort: 443), "[::1]:8443")
        XCTAssertEqual(target.hostHeaderValue(defaultPort: 8443), "[::1]")
    }
}
