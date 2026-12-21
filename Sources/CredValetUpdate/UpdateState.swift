import Foundation
import CredValetCore

/// What is known about newer releases, and whether to look for them.
///
/// Kept in a file next to the vault, so that the app, the command line
/// tool and the daemon in the background go by the same: one look a day
/// between them, and one switch that turns it off.
///
/// Any program running as the person can write that file. It can hold a
/// version that does not exist, or switch the look off. Neither installs
/// anything: an update goes by what GitHub answers at that moment and by
/// the signature of what it downloads, never by this file.
public struct UpdateState: Codable, Equatable, Sendable {
    /// Whether the programs look for a newer release by themselves.
    public var automatic = true
    /// When GitHub was last asked, whatever came of it.
    public var attemptedAt: Date?
    /// When it last answered.
    public var checkedAt: Date?
    /// The newest release it named. Read through `latestVersion`: this is
    /// text from a file.
    public var latest: String?
    /// The version the person has put the app's notice away for.
    public var dismissed: String?
    /// When the command line tool last said that there is a newer release.
    public var noticedAt: Date?
    /// The version the daemon in the background has told the person about.
    public var announced: String?

    public init() {}

    /// How long after a look the next one is due, in seconds.
    public static let interval: TimeInterval = 24 * 3600
    /// How long after a look that got no answer the next one is due.
    public static let retry: TimeInterval = 3600

    /// A field that cannot be read is left as if it were not there, so
    /// that a damaged file does not switch the look back on.
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        automatic = (try? values.decodeIfPresent(Bool.self, forKey: .automatic)) ?? true
        attemptedAt = try? values.decodeIfPresent(Date.self, forKey: .attemptedAt)
        checkedAt = try? values.decodeIfPresent(Date.self, forKey: .checkedAt)
        latest = try? values.decodeIfPresent(String.self, forKey: .latest)
        dismissed = try? values.decodeIfPresent(String.self, forKey: .dismissed)
        noticedAt = try? values.decodeIfPresent(Date.self, forKey: .noticedAt)
        announced = try? values.decodeIfPresent(String.self, forKey: .announced)
    }

    /// The newest release that is known of, if what is written is a version.
    public var latestVersion: ReleaseVersion? { latest.flatMap(ReleaseVersion.init) }

    /// The release to tell the person about: the newest one known, if it
    /// is newer than `current`.
    public func newer(than current: ReleaseVersion = .current) -> ReleaseVersion? {
        guard let latest = latestVersion, latest > current else { return nil }
        return latest
    }

    /// Whether it is time to ask GitHub again.
    public func isDue(now: Date = Date()) -> Bool {
        guard automatic else { return false }
        guard let attemptedAt else { return true }
        let answered = checkedAt.map { $0 >= attemptedAt } ?? false
        let since = now.timeIntervalSince(attemptedAt)
        // A clock that was set back must not put the next look off for good.
        return since < 0 || since >= (answered ? Self.interval : Self.retry)
    }
}

/// The file `UpdateState` is kept in.
public struct UpdateStore: Sendable, Equatable {
    public let file: URL

    public init(file: URL) {
        self.file = file
    }

    public init(paths: CredValetPaths = .resolve()) {
        self.init(file: paths.updateState)
    }

    /// More than this is not the file these programs wrote.
    static let largest = 16 * 1024

    /// What the file says. As if nothing were known when there is no file
    /// or it cannot be read.
    public func read() -> UpdateState {
        guard let size = (try? FileManager.default.attributesOfItem(atPath: file.path))?[.size] as? NSNumber,
              size.intValue <= Self.largest,
              let data = try? Data(contentsOf: file),
              let state = try? CredValetJSON.decode(UpdateState.self, from: data) else { return UpdateState() }
        return state
    }

    /// Changes what the file says and returns the result.
    ///
    /// The folder is the vault's, and it is the daemon that makes it: a
    /// vault that was never opened has none, and then nothing is written.
    /// Nor is anything said when the file cannot be written. What is lost
    /// is a look that is made again.
    @discardableResult
    public func change(_ body: (inout UpdateState) -> Void) -> UpdateState {
        var state = read()
        body(&state)
        var isFolder: ObjCBool = false
        guard FileManager.default.fileExists(atPath: file.deletingLastPathComponent().path, isDirectory: &isFolder),
              isFolder.boolValue, let data = try? CredValetJSON.encode(state) else { return state }
        // Written beside it and moved into place, so that whatever is at
        // the name, a link included, is replaced and not written through.
        if (try? data.write(to: file, options: .atomic)) != nil {
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        }
        return state
    }
}

/// Asks GitHub which release is the newest, and writes the answer down.
public struct UpdateCheck: Sendable {
    public var store: UpdateStore
    public var source: ReleaseSource
    public var transport: any ReleaseTransport
    public var now: @Sendable () -> Date

    public init(
        store: UpdateStore = UpdateStore(), source: ReleaseSource = .standard,
        transport: any ReleaseTransport = NetworkTransport(), now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.store = store
        self.source = source
        self.transport = transport
        self.now = now
    }

    /// Asks now.
    ///
    /// What is taken from the answer is a version, read out of the
    /// address GitHub sends on to, and nothing else.
    ///
    /// - Returns: the version of the newest release.
    /// - Throws: `CredValetError.unavailable` if GitHub cannot be reached
    ///   or names no release.
    @discardableResult
    public func run() async throws -> ReleaseVersion {
        let asked = now()
        do {
            let destination = try await transport.destination(of: source.latest)
            guard let version = source.version(at: destination) else {
                throw CredValetError.unavailable("GitHub named no release of \(source.repository)")
            }
            store.change {
                $0.attemptedAt = asked
                $0.checkedAt = asked
                $0.latest = version.description
            }
            return version
        } catch {
            store.change { $0.attemptedAt = asked }
            throw error
        }
    }

    /// Asks if it is time to, and says nothing if that fails: the next
    /// look is an hour away.
    ///
    /// - Returns: what is known afterwards.
    @discardableResult
    public func runIfDue() async -> UpdateState {
        guard store.read().isDue(now: now()) else { return store.read() }
        _ = try? await run()
        return store.read()
    }
}

/// The sentences about a newer release, the same wherever they are said.
public enum UpdateWording {
    /// That there is one.
    public static func available(_ latest: ReleaseVersion, current: ReleaseVersion = .current) -> String {
        "\(Brand.displayName) \(latest) is available. This is \(current)."
    }

    /// What updates an installation from a terminal.
    public static let command = "\(Brand.cli) update"

    /// The line that installs the latest release over what is there, for
    /// when this program cannot do it itself.
    public static func installer(app: Bool, source: ReleaseSource = .standard) -> String {
        "curl -fsSL https://raw.githubusercontent.com/\(source.repository)/main/install.sh | bash"
            + (app ? " -s -- --app" : "")
    }
}
