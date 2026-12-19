import Crypto
import Foundation
import NIOSSL
import SwiftASN1
import X509

/// Errors thrown by ``CertificateAuthority``.
public enum CertificateAuthorityError: Error, Sendable, Equatable {
    /// The blob in the store is not something this version wrote: it cannot
    /// be parsed, or its key and certificate do not belong together. The
    /// authority does not replace it on its own; remove the blob to start
    /// over.
    case invalidStoredAuthority
}

/// The proxy's own certificate authority.
///
/// It signs a short-lived certificate for every host the proxy intercepts.
/// Only programs that were told to trust ``certificatePEM`` (through a CA
/// bundle variable set by `credvalet run`) accept those certificates. The authority
/// is never added to a system or user trust store.
public final class CertificateAuthority: Sendable {
    /// How long a new root is valid: about ten years.
    static let rootLifetime: TimeInterval = 3650 * 86_400
    /// A stored root this close to its end is replaced by a new one.
    static let rootRenewalMargin: TimeInterval = 30 * 86_400
    /// How long a leaf is valid, counted from the moment it is signed.
    static let leafLifetime: TimeInterval = 3 * 86_400
    /// A cached leaf this close to its end is signed again.
    static let leafRenewalMargin: TimeInterval = 86_400
    /// Leaves and roots are dated this far into the past, for clients whose
    /// clock runs a little behind.
    static let backdate: TimeInterval = 3600
    /// Upper bound on cached leaves; the oldest are dropped beyond it.
    static let leafCacheLimit = 512

    private let rootKey: P256.Signing.PrivateKey
    private let rootCertificate: Certificate
    /// One key for all leaves of this process. It lives in memory only.
    private let leafKey: P256.Signing.PrivateKey
    private let leafCache = LeafCache()

    /// The root certificate in PEM, for a CA bundle file.
    public let certificatePEM: String

    /// The root's subject as text, such as `CN=credvalet local proxy CA 1a2b3c4d,O=credvalet`.
    var rootSubject: String { String(describing: self.rootCertificate.subject) }

    /// Loads the CA from `store`, creating it on first use.
    ///
    /// A stored root that has expired, or will within a month, is replaced by
    /// a new one and saved. A blob that cannot be read as an authority throws
    /// ``CertificateAuthorityError/invalidStoredAuthority``.
    public init(store: CertificateAuthorityStore) throws {
        let now = Date()
        var root: (key: P256.Signing.PrivateKey, certificate: Certificate)?
        if let blob = try store.load() {
            let stored = try Self.decode(blob)
            if stored.certificate.notValidAfter.timeIntervalSince(now) > Self.rootRenewalMargin {
                root = stored
            }
        }
        if root == nil {
            let created = try Self.makeRoot(now: now)
            try store.save(try Self.encode(key: created.key, certificate: created.certificate))
            root = created
        }
        guard let root else { throw CertificateAuthorityError.invalidStoredAuthority }

        self.rootKey = root.key
        self.rootCertificate = root.certificate
        self.certificatePEM = try root.certificate.serializeAsPEM().pemString + "\n"
        self.leafKey = P256.Signing.PrivateKey()
    }

    // MARK: Leaves

    /// A leaf certificate and what is needed to serve it.
    struct Leaf: Sendable {
        let certificate: Certificate
        let certificateDER: [UInt8]
        let notValidAfter: Date
    }

    /// Returns a TLS server context that presents a certificate for `host`,
    /// offering HTTP/1.1 only. Contexts are cached until their certificate is
    /// about to expire.
    func serverContext(for host: ProxyHost, now: Date = Date()) throws -> NIOSSLContext {
        if let cached = self.leafCache.context(for: host, validAt: now.addingTimeInterval(Self.leafRenewalMargin)) {
            return cached
        }
        let leaf = try self.issueLeaf(for: [host], now: now)
        let context = try self.makeServerContext(leaf: leaf)
        self.leafCache.insert(context, for: host, notValidAfter: leaf.notValidAfter, limit: Self.leafCacheLimit)
        return context
    }

    /// Builds a server context for an already issued leaf.
    func makeServerContext(leaf: Leaf) throws -> NIOSSLContext {
        var configuration = TLSConfiguration.makeServerConfiguration(
            certificateChain: [.certificate(try NIOSSLCertificate(bytes: leaf.certificateDER, format: .der))],
            privateKey: .privateKey(
                try NIOSSLPrivateKey(bytes: Array(self.leafKey.derRepresentation), format: .der)
            )
        )
        configuration.minimumTLSVersion = .tlsv12
        // HTTP/2 is out of scope: never let a client negotiate it.
        configuration.applicationProtocols = ["http/1.1"]
        return try NIOSSLContext(configuration: configuration)
    }

    /// Signs a certificate valid for exactly the given hosts.
    func issueLeaf(for hosts: [ProxyHost], now: Date = Date()) throws -> Leaf {
        let names: [GeneralName] = hosts.map { host in
            switch host.kind {
            case .dnsName:
                return .dnsName(host.name)
            case .ipv4(let bytes), .ipv6(let bytes):
                return .ipAddress(ASN1OctetString(contentBytes: bytes[...]))
            }
        }
        // The common name is informational (clients match on the subject
        // alternative name) and limited to 64 characters by X.509.
        let commonName = hosts.first.map { String($0.name.prefix(64)) } ?? "credvalet"
        let subject = try DistinguishedName {
            OrganizationName("credvalet")
            CommonName(commonName)
        }
        let leafPublicKey = Certificate.PublicKey(self.leafKey.publicKey)
        let rootPublicKey = self.rootCertificate.publicKey
        let notValidAfter = now.addingTimeInterval(Self.leafLifetime)
        let extensions = try Certificate.Extensions {
            Critical(BasicConstraints.notCertificateAuthority)
            Critical(KeyUsage(digitalSignature: true))
            try ExtendedKeyUsage([.serverAuth])
            SubjectAlternativeNames(names)
            SubjectKeyIdentifier(hash: leafPublicKey)
            AuthorityKeyIdentifier(keyIdentifier: SubjectKeyIdentifier(hash: rootPublicKey).keyIdentifier)
        }
        let certificate = try Certificate(
            version: .v3,
            serialNumber: Certificate.SerialNumber(),
            publicKey: leafPublicKey,
            notValidBefore: now.addingTimeInterval(-Self.backdate),
            notValidAfter: notValidAfter,
            issuer: self.rootCertificate.subject,
            subject: subject,
            signatureAlgorithm: .ecdsaWithSHA256,
            extensions: extensions,
            issuerPrivateKey: Certificate.PrivateKey(self.rootKey)
        )
        var serializer = DER.Serializer()
        try serializer.serialize(certificate)
        return Leaf(certificate: certificate, certificateDER: serializer.serializedBytes, notValidAfter: notValidAfter)
    }

    // MARK: Root

    private static func makeRoot(now: Date) throws -> (key: P256.Signing.PrivateKey, certificate: Certificate) {
        let key = P256.Signing.PrivateKey()
        var generator = SystemRandomNumberGenerator()
        let identifier = String(UInt32.random(in: .min ... .max, using: &generator), radix: 16)
        let name = try DistinguishedName {
            OrganizationName("credvalet")
            CommonName("credvalet local proxy CA \(String(repeating: "0", count: 8 - identifier.count))\(identifier)")
        }
        let publicKey = Certificate.PublicKey(key.publicKey)
        let extensions = try Certificate.Extensions {
            // May sign leaves, may not sign further authorities.
            Critical(BasicConstraints.isCertificateAuthority(maxPathLength: 0))
            Critical(KeyUsage(keyCertSign: true))
            SubjectKeyIdentifier(hash: publicKey)
        }
        let certificate = try Certificate(
            version: .v3,
            serialNumber: Certificate.SerialNumber(),
            publicKey: publicKey,
            notValidBefore: now.addingTimeInterval(-Self.backdate),
            notValidAfter: now.addingTimeInterval(Self.rootLifetime),
            issuer: name,
            subject: name,
            signatureAlgorithm: .ecdsaWithSHA256,
            extensions: extensions,
            issuerPrivateKey: Certificate.PrivateKey(key)
        )
        return (key, certificate)
    }

    // MARK: Blob

    private static let keyDiscriminator = "PRIVATE KEY"
    private static let certificateDiscriminator = "CERTIFICATE"

    /// The blob is a PEM bundle: the PKCS#8 private key, then the certificate.
    private static func encode(key: P256.Signing.PrivateKey, certificate: Certificate) throws -> Data {
        let keyPEM = PEMDocument(type: Self.keyDiscriminator, derBytes: Array(key.derRepresentation)).pemString
        let certificatePEM = try certificate.serializeAsPEM().pemString
        return Data("\(keyPEM)\n\(certificatePEM)\n".utf8)
    }

    private static func decode(_ blob: Data) throws -> (key: P256.Signing.PrivateKey, certificate: Certificate) {
        // Nothing from the parsers is passed on: their errors may quote input,
        // and the input here is a private key.
        guard let text = String(data: blob, encoding: .utf8),
            let documents = try? PEMDocument.parseMultiple(pemString: text),
            documents.count == 2,
            let keyDocument = documents.first(where: { $0.discriminator == Self.keyDiscriminator }),
            let certificateDocument = documents.first(where: { $0.discriminator == Self.certificateDiscriminator }),
            let key = try? P256.Signing.PrivateKey(derRepresentation: keyDocument.derBytes),
            let certificate = try? Certificate(derEncoded: certificateDocument.derBytes)
        else {
            throw CertificateAuthorityError.invalidStoredAuthority
        }
        guard certificate.publicKey == Certificate.PublicKey(key.publicKey),
            let constraints = try? certificate.extensions.basicConstraints,
            case .isCertificateAuthority = constraints
        else {
            throw CertificateAuthorityError.invalidStoredAuthority
        }
        return (key, certificate)
    }
}

/// Server contexts by host, guarded by a lock: leaves are requested from
/// several event loops.
private final class LeafCache: @unchecked Sendable {
    private struct Entry {
        let context: NIOSSLContext
        let notValidAfter: Date
        let sequence: UInt64
    }

    private let lock = NSLock()
    private var entries: [ProxyHost: Entry] = [:]
    private var sequence: UInt64 = 0

    func context(for host: ProxyHost, validAt date: Date) -> NIOSSLContext? {
        self.lock.lock()
        defer { self.lock.unlock() }
        guard let entry = self.entries[host] else { return nil }
        guard entry.notValidAfter > date else {
            self.entries[host] = nil
            return nil
        }
        return entry.context
    }

    func insert(_ context: NIOSSLContext, for host: ProxyHost, notValidAfter: Date, limit: Int) {
        self.lock.lock()
        defer { self.lock.unlock() }
        self.sequence += 1
        self.entries[host] = Entry(context: context, notValidAfter: notValidAfter, sequence: self.sequence)
        // A policy that intercepts a wildcard lets a client name hosts without
        // end. Keep the cache bounded by dropping the oldest half.
        if self.entries.count > limit {
            let cutoff = self.entries.values.map(\.sequence).sorted()[self.entries.count / 2]
            self.entries = self.entries.filter { $0.value.sequence >= cutoff }
        }
    }
}
