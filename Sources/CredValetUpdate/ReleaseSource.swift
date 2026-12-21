import Foundation
import CredValetCore

/// Where releases are published: a repository on GitHub.
///
/// These are the addresses `install.sh` downloads from. Nothing here is a
/// server of this project's: GitHub answers, and what it is asked says
/// nothing about the person or the vault.
public struct ReleaseSource: Sendable, Equatable {
    /// Owner and name, as in `Karanlabs-Inc/credvalet`.
    public let repository: String

    /// The repository this project's releases are in.
    public static let standard = ReleaseSource(repository: Brand.repository)

    public init(repository: String) {
        self.repository = repository
    }

    static let host = "github.com"

    /// The address GitHub answers by sending on to the page of the newest
    /// release, which has the version in its own address. Drafts and
    /// pre-releases are never what it sends on to.
    public var latest: URL { address("releases/latest") }

    /// The page of a release, for a person to read what changed.
    public func page(for version: ReleaseVersion) -> URL {
        address("releases/tag/v\(version)")
    }

    /// The folder the files of a release are downloaded from.
    public func files(for version: ReleaseVersion) -> URL {
        address("releases/download/v\(version)")
    }

    /// The version in the address that `latest` led to, or nil if that is
    /// not the page of a release of this repository: there is no release
    /// yet, or the answer came from somewhere else.
    public func version(at destination: URL) -> ReleaseVersion? {
        guard destination.scheme?.lowercased() == "https", destination.host?.lowercased() == Self.host else { return nil }
        let parts = destination.path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        let expected = repository.split(separator: "/").map(String.init) + ["releases", "tag"]
        guard parts.count == expected.count + 1,
              zip(parts, expected).allSatisfy({ $0.lowercased() == $1.lowercased() }),
              let tag = parts.last, tag.hasPrefix("v") else { return nil }
        return ReleaseVersion(tag)
    }

    private func address(_ path: String) -> URL {
        var components = URLComponents()
        components.scheme = "https"
        components.host = Self.host
        components.path = "/\(repository)/\(path)"
        // A path that starts with a slash always makes an address.
        guard let url = components.url else { preconditionFailure("no address for \(repository)/\(path)") }
        return url
    }
}

/// How the files of a release are reached. The network for a person, a
/// folder for a test.
public protocol ReleaseTransport: Sendable {
    /// The address `url` leads to once the redirects it answers with are
    /// followed. Nothing is downloaded.
    func destination(of url: URL) async throws -> URL

    /// Puts what is at `url` into `file`, which does not exist yet.
    ///
    /// - Parameters:
    ///   - limit: the most bytes that are taken.
    ///   - progress: told how much has arrived, from 0 to 1, when the
    ///     size is known.
    func download(_ url: URL, to file: URL, limit: Int64, progress: (@Sendable (Double) -> Void)?) async throws
}

/// The network, and folders of this Mac.
///
/// Every request is https, to GitHub or to where GitHub sends it on. No
/// cookie is kept or sent, nothing is cached, and the only thing a request
/// says about its sender is the name and version of this program.
///
/// An address that is a file is copied from. That is how a release is
/// tried before it is published: from the folder `scripts/release.sh`
/// leaves it in.
public struct NetworkTransport: ReleaseTransport {
    public init() {}

    /// How long one answer may take to start, in seconds.
    static let patience: TimeInterval = 20
    /// How long a download may take in all, in seconds.
    static let longestDownload: TimeInterval = 15 * 60

    private static func session(_ delegate: Redirects) -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpShouldSetCookies = false
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        configuration.timeoutIntervalForRequest = patience
        configuration.timeoutIntervalForResource = longestDownload
        configuration.waitsForConnectivity = false
        configuration.httpAdditionalHeaders = ["User-Agent": "\(Brand.displayName)/\(Brand.version)"]
        return URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    }

    /// Follows a redirect only to an https address.
    private final class Redirects: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        func urlSession(
            _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
        ) {
            completionHandler(request.url?.scheme?.lowercased() == "https" ? request : nil)
        }
    }

    private static func unreachable(_ url: URL, _ error: Error) -> CredValetError {
        .unavailable("\(url.host ?? url.absoluteString) could not be reached: \(error.localizedDescription)")
    }

    public func destination(of url: URL) async throws -> URL {
        guard url.scheme?.lowercased() == "https" else {
            throw CredValetError.invalid("\(url.absoluteString) is not an https address")
        }
        let session = Self.session(Redirects())
        defer { session.finishTasksAndInvalidate() }
        var request = URLRequest(url: url)
        request.httpMethod = "HEAD"
        let response: URLResponse
        do {
            (_, response) = try await session.data(for: request)
        } catch {
            throw Self.unreachable(url, error)
        }
        guard let answer = response as? HTTPURLResponse, (200..<300).contains(answer.statusCode),
              let destination = answer.url else {
            let status = (response as? HTTPURLResponse)?.statusCode
            throw CredValetError.unavailable(
                "\(url.host ?? "the server") did not say where the latest release is"
                + (status.map { " (it answered \($0))" } ?? ""))
        }
        return destination
    }

    public func download(_ url: URL, to file: URL, limit: Int64, progress: (@Sendable (Double) -> Void)?) async throws {
        if url.isFileURL {
            guard let size = (try? FileManager.default.attributesOfItem(atPath: url.path))?[.size] as? NSNumber else {
                throw CredValetError.notFound("there is no \(url.lastPathComponent) in \(url.deletingLastPathComponent().path)")
            }
            guard size.int64Value <= limit else { throw Self.tooLarge(url) }
            do {
                try FileManager.default.copyItem(at: url, to: file)
            } catch {
                throw CredValetError.storage("cannot copy \(url.path): \(error.localizedDescription)")
            }
            progress?(1)
            return
        }
        guard url.scheme?.lowercased() == "https" else {
            throw CredValetError.invalid("\(url.absoluteString) is neither an https address nor a folder")
        }

        let session = Self.session(Redirects())
        defer { session.finishTasksAndInvalidate() }
        let watch = Watch()
        let response: URLResponse
        do {
            response = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<URLResponse, Error>) in
                let task = session.downloadTask(with: URLRequest(url: url)) { location, response, error in
                    watch.end()
                    if let error {
                        continuation.resume(throwing: error)
                        return
                    }
                    guard let location, let response else {
                        continuation.resume(throwing: CredValetError.failed("the download of \(url.lastPathComponent) gave nothing"))
                        return
                    }
                    // Here and now: the file is gone when this returns.
                    do {
                        try FileManager.default.moveItem(at: location, to: file)
                        continuation.resume(returning: response)
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
                watch.begin(task.progress.observe(\.completedUnitCount) { arriving, _ in
                    // More than a release ever has: not one.
                    if arriving.completedUnitCount > limit { task.cancel() }
                    if arriving.totalUnitCount > 0 {
                        progress?(min(1, Double(arriving.completedUnitCount) / Double(arriving.totalUnitCount)))
                    }
                })
                task.resume()
            }
        } catch let error as CredValetError {
            throw error
        } catch {
            if (error as? URLError)?.code == .cancelled { throw Self.tooLarge(url) }
            throw Self.unreachable(url, error)
        }

        let status = (response as? HTTPURLResponse)?.statusCode
        let size = ((try? FileManager.default.attributesOfItem(atPath: file.path))?[.size] as? NSNumber)?.int64Value ?? 0
        guard status == 200, size <= limit else {
            try? FileManager.default.removeItem(at: file)
            if status == 404 {
                throw CredValetError.notFound("the release has no \(url.lastPathComponent)")
            }
            guard status == 200 else {
                throw CredValetError.unavailable(
                    "\(url.lastPathComponent) could not be downloaded" + (status.map { " (the answer was \($0))" } ?? ""))
            }
            throw Self.tooLarge(url)
        }
    }

    private static func tooLarge(_ url: URL) -> CredValetError {
        .failed("\(url.lastPathComponent) is larger than a release's file ever is. Nothing was installed.")
    }

    /// Holds on to the observation of a download for as long as it runs.
    private final class Watch: @unchecked Sendable {
        private let lock = NSLock()
        private var observation: NSKeyValueObservation?

        func begin(_ observation: NSKeyValueObservation) {
            lock.withLock { self.observation = observation }
        }

        func end() {
            lock.withLock {
                observation?.invalidate()
                observation = nil
            }
        }
    }
}
