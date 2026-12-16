import Crypto
import Foundation
import SwiftASN1
import X509
import XCTest

@testable import KasaProxy

final class CertificateAuthorityTests: XCTestCase {
    private func parse(_ pem: String) throws -> Certificate {
        try Certificate(pemEncoded: pem)
    }

    func testRootIsCreatedOnFirstUseAndReloaded() throws {
        let store = InMemoryCertificateAuthorityStore()
        XCTAssertNil(try store.load())

        let first = try CertificateAuthority(store: store)
        let blob = try XCTUnwrap(try store.load())
        let second = try CertificateAuthority(store: store)

        XCTAssertEqual(first.certificatePEM, second.certificatePEM)
        XCTAssertEqual(try store.load(), blob, "loading must not rewrite a valid authority")
        XCTAssertTrue(first.certificatePEM.hasPrefix("-----BEGIN CERTIFICATE-----"))

        let other = try CertificateAuthority(store: InMemoryCertificateAuthorityStore())
        XCTAssertNotEqual(first.certificatePEM, other.certificatePEM)
    }

    func testRootCertificateProfile() throws {
        let authority = try CertificateAuthority(store: InMemoryCertificateAuthorityStore())
        let root = try self.parse(authority.certificatePEM)

        XCTAssertEqual(root.issuer, root.subject)
        XCTAssertTrue(root.subject.description.contains("kasa"))
        XCTAssertTrue(root.publicKey.isValidSignature(root.signature, for: root))
        XCTAssertNotNil(P256.Signing.PublicKey(root.publicKey))

        XCTAssertEqual(try root.extensions.basicConstraints, .isCertificateAuthority(maxPathLength: 0))
        XCTAssertEqual(try root.extensions.keyUsage, KeyUsage(keyCertSign: true))
        XCTAssertTrue(try XCTUnwrap(root.extensions[oid: .X509ExtensionID.basicConstraints]).critical)
        XCTAssertTrue(try XCTUnwrap(root.extensions[oid: .X509ExtensionID.keyUsage]).critical)

        let lifetime = root.notValidAfter.timeIntervalSinceNow
        XCTAssertGreaterThan(lifetime, 3640 * 86_400)
        XCTAssertLessThan(lifetime, 3660 * 86_400)
        XCTAssertLessThan(root.notValidBefore, Date())
    }

    func testTwoAuthoritiesHaveDifferentSubjects() throws {
        let first = try self.parse(try CertificateAuthority(store: InMemoryCertificateAuthorityStore()).certificatePEM)
        let second = try self.parse(try CertificateAuthority(store: InMemoryCertificateAuthorityStore()).certificatePEM)
        XCTAssertNotEqual(first.subject, second.subject)
        XCTAssertNotEqual(first.serialNumber, second.serialNumber)
    }

    func testLeafForDNSName() throws {
        let authority = try CertificateAuthority(store: InMemoryCertificateAuthorityStore())
        let root = try self.parse(authority.certificatePEM)
        let host = try XCTUnwrap(ProxyHost("API.Example.com"))
        let leaf = try authority.issueLeaf(for: [host]).certificate

        XCTAssertEqual(Array(try XCTUnwrap(leaf.extensions.subjectAlternativeNames)), [.dnsName("api.example.com")])
        XCTAssertEqual(leaf.issuer, root.subject)
        XCTAssertTrue(root.publicKey.isValidSignature(leaf.signature, for: leaf))
        XCTAssertEqual(try leaf.extensions.basicConstraints, .notCertificateAuthority)
        XCTAssertEqual(try leaf.extensions.keyUsage, KeyUsage(digitalSignature: true))
        XCTAssertEqual(Array(try XCTUnwrap(leaf.extensions.extendedKeyUsage)), [.serverAuth])
        XCTAssertEqual(
            try leaf.extensions.authorityKeyIdentifier?.keyIdentifier,
            try root.extensions.subjectKeyIdentifier?.keyIdentifier
        )

        // A few days, starting a little in the past.
        XCTAssertLessThan(leaf.notValidBefore, Date().addingTimeInterval(-60))
        XCTAssertGreaterThan(leaf.notValidBefore, Date().addingTimeInterval(-2 * 86_400))
        XCTAssertGreaterThan(leaf.notValidAfter, Date().addingTimeInterval(86_400))
        XCTAssertLessThan(leaf.notValidAfter, Date().addingTimeInterval(8 * 86_400))
        XCTAssertLessThan(leaf.notValidAfter, root.notValidAfter)
    }

    func testLeafForIPAddresses() throws {
        let authority = try CertificateAuthority(store: InMemoryCertificateAuthorityStore())

        let v4 = try authority.issueLeaf(for: [try XCTUnwrap(ProxyHost("127.0.0.1"))]).certificate
        XCTAssertEqual(
            Array(try XCTUnwrap(v4.extensions.subjectAlternativeNames)),
            [.ipAddress(ASN1OctetString(contentBytes: [127, 0, 0, 1]))]
        )

        let v6 = try authority.issueLeaf(for: [try XCTUnwrap(ProxyHost("::1"))]).certificate
        XCTAssertEqual(
            Array(try XCTUnwrap(v6.extensions.subjectAlternativeNames)),
            [.ipAddress(ASN1OctetString(contentBytes: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]))]
        )
    }

    func testLeafSerialNumbersDiffer() throws {
        let authority = try CertificateAuthority(store: InMemoryCertificateAuthorityStore())
        let host = try XCTUnwrap(ProxyHost("example.com"))
        let first = try authority.issueLeaf(for: [host]).certificate
        let second = try authority.issueLeaf(for: [host]).certificate
        XCTAssertNotEqual(first.serialNumber, second.serialNumber)
    }

    func testServerContextIsCachedUntilRenewalIsDue() throws {
        let authority = try CertificateAuthority(store: InMemoryCertificateAuthorityStore())
        let host = try XCTUnwrap(ProxyHost("example.com"))
        let now = Date()

        let first = try authority.serverContext(for: host, now: now)
        XCTAssertTrue(first === (try authority.serverContext(for: host, now: now.addingTimeInterval(3600))))
        XCTAssertFalse(first === (try authority.serverContext(for: try XCTUnwrap(ProxyHost("example.org")), now: now)))

        let later = now.addingTimeInterval(CertificateAuthority.leafLifetime - 3600)
        XCTAssertFalse(first === (try authority.serverContext(for: host, now: later)))
    }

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

        func parts(_ store: InMemoryCertificateAuthorityStore) throws -> [PEMDocument] {
            let text = String(decoding: try XCTUnwrap(try store.load()), as: UTF8.self)
            return try PEMDocument.parseMultiple(pemString: text)
        }
        let key = try XCTUnwrap(try parts(first).first { $0.discriminator == "PRIVATE KEY" })
        let certificate = try XCTUnwrap(try parts(second).first { $0.discriminator == "CERTIFICATE" })
        let mixed = InMemoryCertificateAuthorityStore(blob: Data("\(key.pemString)\n\(certificate.pemString)\n".utf8))

        XCTAssertThrowsError(try CertificateAuthority(store: mixed)) { error in
            XCTAssertEqual(error as? CertificateAuthorityError, .invalidStoredAuthority)
        }
    }

    func testFileStoreKeepsTheBlobPrivate() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("kasa-proxy-tests-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = FileCertificateAuthorityStore(url: directory.appendingPathComponent("nested/proxy-ca.pem"))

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
