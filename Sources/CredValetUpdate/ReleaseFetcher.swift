import CryptoKit
import Foundation
import CredValetCore

/// What an installation consists of, and so which file of a release it
/// is updated from. `install.sh` installs one or the other.
public enum InstallKind: String, Sendable, Equatable {
    /// The menu bar app, with the command line tool inside it.
    case app
    /// The command line tool and the daemon, side by side in a folder.
    case programs

    /// The file of a release this is unpacked from.
    public var archive: String {
        switch self {
        case .app: return "\(Brand.displayName).app.zip"
        case .programs: return "\(Brand.cli)-cli.tar.gz"
        }
    }
}

/// A release that was downloaded, unpacked and checked, and waits to be
/// put in place.
public struct StagedRelease: Sendable {
    public let kind: InstallKind
    /// What the command line tool in it says its version is.
    public let version: ReleaseVersion
    /// The folder all of it is in.
    public let work: URL
    /// The app, or the folder with the two programs.
    public let item: URL

    /// Throws it away.
    public func discard() {
        try? FileManager.default.removeItem(at: work)
    }
}

/// Downloads a release and checks it, without touching what is installed.
///
/// The checks are the ones `install.sh` makes, in the same order: the
/// archive against the release's list of checksums, each program against
/// the Developer ID that releases are signed with, the hardened runtime,
/// and that the command line tool runs on this Mac. Two more belong to an
/// update: what was downloaded has to be newer than what is installed,
/// and the version GitHub named.
///
/// The checksums say that the download arrived whole. They come from the
/// same place as the archive, so they say nothing about who made it. The
/// signature does: somebody who can put files into a release, and does
/// not have the Developer ID's key, gets nothing installed. The most they
/// can do is offer an older release of this project's, and one that is
/// not newer than what is installed is refused.
public struct ReleaseFetcher: Sendable {
    /// How far along it is, for whoever shows it.
    public enum Step: Sendable, Equatable {
        /// How much of the archive has arrived, from 0 to 1.
        case downloading(Double)
        /// The checksum, the signatures and the version.
        case checking
    }

    public var transport: any ReleaseTransport
    /// The version that is installed now.
    public var current: ReleaseVersion
    var signature: SignatureCheck

    public init(transport: any ReleaseTransport = NetworkTransport(), current: ReleaseVersion = .current) {
        self.init(transport: transport, current: current, signature: .release)
    }

    init(transport: any ReleaseTransport, current: ReleaseVersion, signature: SignatureCheck) {
        self.transport = transport
        self.current = current
        self.signature = signature
    }

    static let sums = "SHA256SUMS"
    static let largestSums: Int64 = 64 * 1024
    /// Some twenty times what an archive of a release weighs.
    static let largestArchive: Int64 = 512 * 1024 * 1024

    /// Downloads the archive for `kind` from the folder or address
    /// `files`, unpacks it and checks it.
    ///
    /// - Parameters:
    ///   - expecting: the version GitHub named. The programs have to say
    ///     the same.
    ///   - target: what is going to be replaced. The work is done on the
    ///     same disk, so that the last step is a rename.
    /// - Throws: `CredValetError`, with a message for the person. Nothing
    ///   is left behind then.
    public func stage(
        _ kind: InstallKind, from files: URL, expecting: ReleaseVersion? = nil, beside target: URL? = nil,
        progress: (@Sendable (Step) -> Void)? = nil
    ) async throws -> StagedRelease {
        let work = try Self.workFolder(beside: target)
        do {
            let sums = work.appendingPathComponent(Self.sums)
            let archive = work.appendingPathComponent(kind.archive)
            progress?(.downloading(0))
            try await transport.download(
                files.appendingPathComponent(Self.sums), to: sums, limit: Self.largestSums, progress: nil)
            try await transport.download(
                files.appendingPathComponent(kind.archive), to: archive, limit: Self.largestArchive
            ) { progress?(.downloading($0)) }

            progress?(.checking)
            try Self.checkSum(of: archive, against: sums)
            let unpacked = work.appendingPathComponent("unpacked")
            try FileManager.default.createDirectory(at: unpacked, withIntermediateDirectories: false)

            let item: URL
            let tool: URL
            switch kind {
            case .app:
                try Self.unpack(archive, into: unpacked, holding: "\(Brand.displayName).app", called: kind.archive)
                item = unpacked.appendingPathComponent("\(Brand.displayName).app")
                tool = item.appendingPathComponent("Contents/Helpers/\(Brand.cli)")
                guard Self.isFolder(item) else {
                    throw CredValetError.failed("the release has no \(Brand.displayName).app in it")
                }
                guard Self.isProgram(tool) else {
                    throw CredValetError.failed("the app of the release has no \(Brand.cli) in it")
                }
                try signature.check(item, called: "\(Brand.displayName).app")
                try signature.check(tool, called: "\(Brand.cli) inside the app")
                // The signature covers this file, so it is the release's own word.
                let about = NSDictionary(contentsOf: item.appendingPathComponent("Contents/Info.plist"))
                guard about?["CFBundleIdentifier"] as? String == Brand.bundleIdentifier else {
                    throw CredValetError.denied("the app of the release is not \(Brand.displayName). Nothing was installed.")
                }
            case .programs:
                try Self.unpack(archive, into: unpacked, holding: "\(Brand.cli)-cli", called: kind.archive)
                item = unpacked.appendingPathComponent("\(Brand.cli)-cli")
                tool = item.appendingPathComponent(Brand.cli)
                for program in [Brand.cli, "\(Brand.cli)d"] {
                    let file = item.appendingPathComponent(program)
                    guard Self.isProgram(file) else {
                        throw CredValetError.failed("the release has no \(program) in it")
                    }
                    try signature.check(file, called: program)
                }
            }

            // Run only now: it is signed by this project.
            guard let version = Self.version(of: tool) else {
                throw CredValetError.failed(
                    "\(Brand.cli) of the release does not run on this Mac "
                    + "(macOS \(ProcessInfo.processInfo.operatingSystemVersionString)). Nothing was installed.")
            }
            if let expecting, version != expecting {
                throw CredValetError.failed(
                    "the release is \(expecting), and the program in it says it is \(version). Nothing was installed.")
            }
            guard version > current else {
                throw CredValetError.failed(
                    "what was downloaded is \(Brand.displayName) \(version), which is not newer than \(current), "
                    + "the one that is installed. Nothing was installed.")
            }
            return StagedRelease(kind: kind, version: version, work: work, item: item)
        } catch {
            try? FileManager.default.removeItem(at: work)
            throw error
        }
    }

    // MARK: The steps

    /// A folder of this account's own to work in: on the disk of
    /// `target` if the system has a place there, in the temporary folder
    /// otherwise.
    static func workFolder(beside target: URL?) throws -> URL {
        if let target,
           let folder = try? FileManager.default.url(
               for: .itemReplacementDirectory, in: .userDomainMask, appropriateFor: target, create: true) {
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path)
            return folder
        }
        let folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(Brand.cli)-update-\(UUID().uuidString)")
        do {
            try FileManager.default.createDirectory(
                at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        } catch {
            throw CredValetError.storage("cannot make a folder to download into: \(error.localizedDescription)")
        }
        return folder
    }

    /// The SHA-256 the list gives for a file, in lowercase. The lines are
    /// as `shasum` writes them: the sum, then the name, with a star
    /// before it or not.
    static func listedSum(for name: String, in list: String) -> String? {
        for line in list.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: " ", omittingEmptySubsequences: true)
            guard parts.count == 2, parts[1] == name || parts[1] == "*" + name else { continue }
            let sum = parts[0].lowercased()
            guard sum.utf8.count == 64, sum.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) })
            else { return nil }
            return sum
        }
        return nil
    }

    static func sum(of file: URL) throws -> String {
        guard let handle = try? FileHandle(forReadingFrom: file) else {
            throw CredValetError.storage("cannot read \(file.lastPathComponent)")
        }
        defer { try? handle.close() }
        var hash = SHA256()
        while let chunk = try? handle.read(upToCount: 1 << 20), !chunk.isEmpty {
            hash.update(data: chunk)
        }
        return Data(hash.finalize()).hexString
    }

    static func checkSum(of archive: URL, against sums: URL) throws {
        let name = archive.lastPathComponent
        guard let list = try? String(contentsOf: sums, encoding: .utf8),
              let listed = listedSum(for: name, in: list) else {
            throw CredValetError.failed("the release's \(Self.sums) does not list \(name). Nothing was installed.")
        }
        let found = try sum(of: archive)
        guard found == listed else {
            throw CredValetError.failed(
                "\(name) is not the file the release lists (SHA-256 \(found), listed is \(listed)). Nothing was installed.")
        }
    }

    /// More files than a release ever holds: not one.
    static let mostEntries = 5000

    /// Unpacks the archive of a release into `folder`, which was just
    /// made and is empty.
    ///
    /// Nothing says yet who made the archive: the signature is on the
    /// programs inside it, and the list of checksums comes from where the
    /// archive came from. So it is unpacked as something anybody could
    /// have made, in three steps, each of which stops it:
    ///
    /// 1. Its names are read first. Every one of them has to lie in the
    ///    one folder a release holds, `top`, with no `..` in it.
    /// 2. `tar` unpacks it, the zip as well. It reads the names the way
    ///    it read them for step 1, and it refuses what would be written
    ///    outside the folder: a name with `..` in it, and a file that
    ///    would go through a link. Owners, flags, attributes and the
    ///    bits that give a program another account's rights are left out,
    ///    whoever runs this.
    /// 3. What lies there afterwards has to be that one folder, holding
    ///    plain files and folders: no link of either kind, and nothing
    ///    else that is not a file.
    ///
    /// What this does not do is keep the archive from the code that
    /// reads it: `tar` has parsed it by the time anything is refused.
    static func unpack(_ archive: URL, into folder: URL, holding top: String, called name: String) throws {
        let listed = run(["/usr/bin/tar", "-tf", archive.path], timeout: 120, withErrors: false)
        let entries = listed.output.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
        guard listed.status == 0, !entries.isEmpty, entries.count <= mostEntries else {
            throw CredValetError.failed("\(name) is not an archive of a release that can be read. Nothing was installed.")
        }
        if let stray = entries.first(where: { !belongs($0, in: top) }) {
            throw CredValetError.denied(
                "\(name) holds \(Printable.clean(stray, limit: 120)), which is outside of \(top). "
                + "It was not unpacked, and nothing was installed.")
        }

        let result = run([
            "/usr/bin/tar", "-x", "-f", archive.path, "-C", folder.path,
            "--no-same-owner", "--no-same-permissions", "--no-acls", "--no-fflags", "--no-xattrs", "--no-mac-metadata",
        ])
        guard result.status == 0 else {
            throw CredValetError.failed(
                "\(name) could not be unpacked (\(Printable.clean(result.output, limit: 300))). Nothing was installed.")
        }

        guard (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) == [top],
              let walk = FileManager.default.enumerator(atPath: folder.path) else {
            throw CredValetError.denied("\(name) did not unpack to \(top) alone. Nothing was installed.")
        }
        var count = 0
        // The walk does not go through a link to a folder, and what is
        // asked about a link is asked about the link itself.
        for case let inside as String in walk {
            count += 1
            let attributes = try? FileManager.default.attributesOfItem(atPath: folder.appendingPathComponent(inside).path)
            let kind = attributes?[.type] as? FileAttributeType
            if kind == .typeDirectory, count <= mostEntries { continue }
            guard kind == .typeRegular, (attributes?[.referenceCount] as? NSNumber)?.intValue == 1,
                  count <= mostEntries else {
                throw CredValetError.denied(
                    "\(name) holds \(Printable.clean(inside, limit: 120)), which is a link or not a file. "
                    + "Nothing was installed.")
            }
        }
    }

    /// Whether a name in an archive lies in the folder `top`: it starts
    /// there, and no part of it leads up or is empty.
    static func belongs(_ entry: String, in top: String) -> Bool {
        var parts = entry.split(separator: "/", omittingEmptySubsequences: false)
        // A folder is listed with a slash at its end.
        if parts.count > 1, parts.last == "" { parts.removeLast() }
        guard let first = parts.first, first == top else { return false }
        return !parts.contains { $0.isEmpty || $0 == "." || $0 == ".." }
    }

    /// A folder that is one itself, and not a link to one.
    static func isFolder(_ url: URL) -> Bool {
        (try? FileManager.default.attributesOfItem(atPath: url.path))?[.type] as? FileAttributeType == .typeDirectory
    }

    /// A file that is a program of its own, and not a link to something
    /// else.
    static func isProgram(_ url: URL) -> Bool {
        (try? FileManager.default.attributesOfItem(atPath: url.path))?[.type] as? FileAttributeType == .typeRegular
            && FileManager.default.isExecutableFile(atPath: url.path)
    }

    /// What the command line tool at `tool` says its version is. Nil if
    /// it does not run here or says something else.
    static func version(of tool: URL) -> ReleaseVersion? {
        let result = run([tool.path, "--version"], timeout: 20)
        guard result.status == 0 else { return nil }
        return ReleaseVersion(result.output.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    /// Runs a program, the first argument being its full path, and
    /// returns what it printed and how it ended. A program that takes
    /// longer than `timeout` seconds is stopped.
    ///
    /// - Parameter withErrors: whether what it says on standard error is
    ///   part of what is returned. Without it, that is thrown away.
    static func run(
        _ arguments: [String], timeout: TimeInterval = 300, withErrors: Bool = true
    ) -> (status: Int32, output: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: arguments[0])
        process.arguments = Array(arguments.dropFirst())
        let pipe = Pipe()
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = pipe
        process.standardError = withErrors ? pipe : FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            return (127, "cannot run \(arguments[0]): \(error.localizedDescription)")
        }
        let stop = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: stop)
        let said = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        stop.cancel()
        return (process.terminationStatus, String(decoding: said, as: UTF8.self))
    }
}
