import CryptoKit
import Foundation

/// What a file was when this program last read or wrote it: enough to tell
/// later whether the file in its place is still that one.
///
/// The modification time would not do. Whoever can replace a file can set
/// its times, and an older copy of the same length looks the same. So the
/// bytes are compared, by their SHA-256.
public struct FileFingerprint: Equatable, Sendable {
    public let size: Int
    public let digest: Data

    public init(of data: Data) {
        size = data.count
        digest = Data(SHA256.hash(data: data))
    }

    /// What a look at the file's place finds.
    public enum Finding: Equatable, Sendable {
        /// The file this fingerprint was taken of.
        case same
        /// Nothing is there.
        case missing
        /// Something else is there: other bytes, or not a file at all.
        case different
    }

    /// Looks at what is at `file` now.
    ///
    /// Whatever is there was put there by somebody else, so it is not
    /// trusted to be a file that can be read to its end: a link is not
    /// followed, a pipe is not waited on, and no more is read than the
    /// file this fingerprint was taken of was long.
    public func compare(with file: URL) -> Finding {
        var info = stat()
        guard lstat(file.path, &info) == 0 else {
            return errno == ENOENT || errno == ENOTDIR ? .missing : .different
        }
        guard Self.isPlainFile(info), Int(info.st_size) == size else { return .different }

        let descriptor = open(file.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return errno == ENOENT ? .missing : .different }
        defer { close(descriptor) }
        // What was opened is not necessarily what was looked at a moment
        // ago.
        guard fstat(descriptor, &info) == 0, Self.isPlainFile(info), Int(info.st_size) == size else {
            return .different
        }

        var hasher = SHA256()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        var remaining = size
        while remaining > 0 {
            let count = read(descriptor, &buffer, min(buffer.count, remaining))
            if count < 0, errno == EINTR { continue }
            // Shorter than it said it was.
            guard count > 0 else { return .different }
            hasher.update(data: buffer[0..<count])
            remaining -= count
        }
        return Data(hasher.finalize()) == digest ? .same : .different
    }

    private static func isPlainFile(_ info: stat) -> Bool {
        info.st_mode & S_IFMT == S_IFREG
    }
}
