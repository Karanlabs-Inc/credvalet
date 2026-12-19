import Foundation
import CredValetCore
import CredValetDaemon

/// How the app sets up the daemon it runs.
enum DaemonHost {
    /// How the person shows they are there. `--no-presence` takes the
    /// check away, for development on a machine nobody sits at. The
    /// daemon accepts that only for a vault whose key is in a file.
    static func presence(for options: LaunchOptions) -> any PresenceChecker {
        options.noPresence ? FixedPresence(present: true) : DevicePresence()
    }

    /// Where the master key is kept. The keychain, unless
    /// `--insecure-file-key` asks for a file next to the vault.
    static func keyProvider(for options: LaunchOptions, paths: CredValetPaths) -> any MasterKeyProvider {
        if options.insecureFileKey {
            return FileKeyProvider(file: paths.keyFile)
        }
        return KeychainKeyProvider(vaultPath: paths.vaultFile.path)
    }

    /// Opens the vault and starts serving it.
    ///
    /// Throws what the daemon throws: another daemon already serves this
    /// vault, the vault's key is not where it should be, the directory
    /// cannot be used. Nothing here works around any of that. In
    /// particular a missing key is never replaced by a new one, which
    /// could not open the vault and would only hide what went wrong.
    static func start(
        paths: CredValetPaths, options: LaunchOptions, approver: any Approver, presence: any PresenceChecker,
        log: @escaping @Sendable (String) -> Void
    ) throws -> Daemon {
        let daemon = try Daemon(configuration: DaemonConfiguration(
            paths: paths, keyProvider: keyProvider(for: options, paths: paths), approver: approver,
            presence: presence, log: log))
        try daemon.start()
        return daemon
    }

    /// How long requests that are being answered may take to finish when
    /// the app quits.
    static let stopGrace: TimeInterval = 2

    /// Stops the daemon once the requests under way have their replies.
    ///
    /// The waiting is done off the caller's actor. A request that waits
    /// for a person is refused on the main actor, and the refusal has to
    /// pass through it on its way to the client: a main actor that sat
    /// here waiting would hold up the very thing it waits for.
    static func stop(_ daemon: Daemon, grace: TimeInterval = stopGrace) async {
        await Task.detached { daemon.stop(grace: grace) }.value
    }

    /// Writes a line to standard error, as `credvaletd` does. Never a secret.
    @Sendable static func log(_ message: String) {
        FileHandle.standardError.write(Data("\(Timestamp.string(from: Date())) \(message)\n".utf8))
    }
}
