import Foundation

/// Where a ``CertificateAuthority`` keeps its private key and certificate.
///
/// The blob is opaque to the store. It contains the authority's private key,
/// so a store must protect it like any other secret.
public protocol CertificateAuthorityStore: Sendable {
    /// Returns the stored blob, or nil if there is none yet.
    func load() throws -> Data?
    /// Replaces the stored blob.
    func save(_ blob: Data) throws
}

/// Keeps the authority in memory. Every process start creates a new
/// authority; meant for tests and for short-lived daemons.
public final class InMemoryCertificateAuthorityStore: CertificateAuthorityStore, @unchecked Sendable {
    private let lock = NSLock()
    private var blob: Data?

    public init(blob: Data? = nil) {
        self.blob = blob
    }

    public func load() throws -> Data? {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.blob
    }

    public func save(_ blob: Data) throws {
        self.lock.lock()
        defer { self.lock.unlock() }
        self.blob = blob
    }
}

/// Keeps the authority in one file, readable and writable by its owner only.
///
/// File permissions are the only protection, which is what the development
/// key file gives too. The daemon is expected to supply a store backed by the
/// vault or the Keychain for real use.
public struct FileCertificateAuthorityStore: CertificateAuthorityStore {
    public let url: URL

    public init(url: URL) {
        self.url = url
    }

    public func load() throws -> Data? {
        do {
            return try Data(contentsOf: self.url)
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return nil
        }
    }

    public func save(_ blob: Data) throws {
        let directory = self.url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)

        // Write a private temporary file and rename it over the target, so a
        // reader sees either the old blob or the new one. The file is created
        // with its final mode: the key is never on disk with wider
        // permissions, not even briefly.
        let temporary = directory.appendingPathComponent(".\(self.url.lastPathComponent).\(UUID().uuidString).tmp")
        let descriptor = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw Self.posixError() }
        do {
            defer { close(descriptor) }
            try blob.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
                var offset = 0
                while offset < bytes.count {
                    let written = write(descriptor, bytes.baseAddress.map { $0 + offset }, bytes.count - offset)
                    if written < 0 {
                        if errno == EINTR { continue }
                        throw Self.posixError()
                    }
                    offset += written
                }
            }
            guard fsync(descriptor) == 0 else { throw Self.posixError() }
            guard rename(temporary.path, self.url.path) == 0 else { throw Self.posixError() }
        } catch {
            unlink(temporary.path)
            throw error
        }
    }

    private static func posixError() -> POSIXError {
        POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
}
