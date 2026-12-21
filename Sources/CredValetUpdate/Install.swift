import Darwin
import Foundation
import CredValetCore

/// How this copy was installed, told from where the running program is.
public enum InstalledLayout: Equatable, Sendable {
    /// The app. The program is the app itself, or the command line tool
    /// inside it, however it was reached: `install.sh --app` links to it.
    case app(bundle: URL)
    /// The command line tool and the daemon, in this folder.
    case programs(folder: URL)

    /// - Parameter program: the full path of the running program, with
    ///   every link in it followed.
    public init(program: URL) {
        let folder = program.deletingLastPathComponent()
        let contents = folder.deletingLastPathComponent()
        let bundle = contents.deletingLastPathComponent()
        if contents.lastPathComponent == "Contents", bundle.pathExtension == "app",
           ["MacOS", "Helpers"].contains(folder.lastPathComponent) {
            self = .app(bundle: bundle)
        } else {
            self = .programs(folder: folder)
        }
    }

    public var kind: InstallKind {
        switch self {
        case .app: return .app
        case .programs: return .programs
        }
    }
}

/// Puts a staged app in the place of the installed one.
public enum AppInstall {
    /// Why this program cannot replace the app at `target` itself, or nil
    /// if it can. An app that an administrator installed is replaced by
    /// one: with the installer, which asks for the password.
    public static func obstacle(to target: URL) -> String? {
        let folder = target.deletingLastPathComponent()
        guard access(folder.path, W_OK) == 0 else {
            return "only an administrator may write in \(folder.path)"
        }
        let owner = (try? FileManager.default.attributesOfItem(atPath: target.path))?[.ownerAccountID] as? NSNumber
        guard owner?.uint32Value == getuid() else {
            return "\(target.path) was installed by another account"
        }
        return nil
    }

    /// Where the app that was replaced is kept until the update is over.
    public static func previous(of target: URL) -> URL {
        target.deletingLastPathComponent().appendingPathComponent(".\(target.lastPathComponent).previous")
    }

    /// Puts the staged app at `target`, and what was there beside it.
    ///
    /// Two renames, so there is no moment at which half an app is in
    /// place. The app that runs goes on running from where it was moved
    /// to. If the new one does not arrive whole, the old one is put back.
    ///
    /// - Returns: where the app that was replaced is now. Remove it once
    ///   nothing runs from it: `removePrevious`, or `relaunch`.
    @discardableResult
    public static func replace(_ target: URL, with staged: StagedRelease, signature: SignatureCheck = .release) throws -> URL {
        guard staged.kind == .app else { throw CredValetError.internal("what was staged is not an app") }
        if let obstacle = obstacle(to: target) {
            throw CredValetError.denied(
                "\(Brand.displayName) cannot replace itself: \(obstacle). Update it in a terminal, which asks "
                + "for an administrator's password: \(UpdateWording.installer(app: true))")
        }
        let files = FileManager.default
        let previous = previous(of: target)
        do {
            if files.fileExists(atPath: previous.path) { try files.removeItem(at: previous) }
            try files.moveItem(at: target, to: previous)
        } catch {
            throw CredValetError.storage(
                "cannot move \(target.path) out of the way: \(error.localizedDescription). Nothing was changed.")
        }
        do {
            try files.moveItem(at: staged.item, to: target)
            // Checked again where it is now. What was checked after the
            // download lay in a folder that any program running as the
            // person can write, and may have been swapped since: for
            // another app, or for an older release with the same signature.
            try signature.check(target, called: target.path)
            let tool = target.appendingPathComponent("Contents/Helpers/\(Brand.cli)")
            guard ProgramInstall.version(of: tool) == staged.version else {
                throw CredValetError.denied("it is not the \(staged.version) that was downloaded.")
            }
        } catch {
            try? files.removeItem(at: target)
            try? files.moveItem(at: previous, to: target)
            let reason = (error as? CredValetError)?.message ?? error.localizedDescription
            throw CredValetError.storage(
                "could not put the new \(Brand.displayName) in \(target.deletingLastPathComponent().path): \(reason) "
                + "What was there is back in its place.")
        }
        return previous
    }

    /// Removes what `replace` kept, if it is there. An app does this when
    /// it starts: the one that was replaced has stopped by then.
    public static func removePrevious(of target: URL) {
        let previous = previous(of: target)
        guard FileManager.default.fileExists(atPath: previous.path) else { return }
        try? FileManager.default.removeItem(at: previous)
    }

    /// Opens the app at `target` once the process `leaving` has gone,
    /// and removes what `replace` kept.
    ///
    /// Left to a shell that outlives this program. It waits a minute at
    /// most: an app that does not quit is not started a second time.
    public static func relaunch(_ target: URL, afterExitOf leaving: pid_t) throws {
        try relaunch(target, afterExitOf: leaving, opener: "/usr/bin/open")
    }

    /// - Parameter opener: the program that opens an app. A test hands in
    ///   one that opens nothing.
    static func relaunch(_ target: URL, afterExitOf leaving: pid_t, opener: String) throws {
        let script = """
            tries=0
            while /bin/kill -0 "$1" 2> /dev/null; do
                tries=$((tries + 1))
                [ "$tries" -lt 300 ] || exit 1
                /bin/sleep 0.2
            done
            /bin/rm -rf "$3"
            exec "$4" "$2"
            """
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        // The paths are arguments of the script, never part of its text.
        process.arguments = ["-c", script, "sh", String(leaving), target.path, previous(of: target).path, opener]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            throw CredValetError.failed(
                "the new \(Brand.displayName) is in place, but it could not be started: \(error.localizedDescription). "
                + "Quit \(Brand.displayName) and open it again.")
        }
    }

    /// The processes that run the app at `bundle`.
    public static func processes(running bundle: URL) -> [pid_t] {
        guard let info = NSDictionary(contentsOf: bundle.appendingPathComponent("Contents/Info.plist")),
              let name = info["CFBundleExecutable"] as? String else { return [] }
        let program = bundle.appendingPathComponent("Contents/MacOS/\(name)").path
        let resolved = realpath(program, nil).map { pointer -> String in
            defer { free(pointer) }
            return String(cString: pointer)
        } ?? program

        var ids = [pid_t](repeating: 0, count: Int(proc_listallpids(nil, 0)) + 64)
        let count = Int(proc_listallpids(&ids, Int32(ids.count * MemoryLayout<pid_t>.size)))
        guard count > 0 else { return [] }
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        return ids.prefix(count).filter { id in
            guard id > 0, proc_pidpath(id, &buffer, UInt32(buffer.count)) > 0 else { return false }
            return String(cString: buffer) == resolved
        }
    }
}

/// Puts the staged command line tool and daemon in the place of the
/// installed ones.
public struct ProgramInstall: Sendable {
    var signature: SignatureCheck
    /// Runs a command, the first argument being its full path, as an
    /// administrator, with the file it is given as its input, and says
    /// whether it worked. The command line tool hands in `sudo`. Nil
    /// where nobody can be asked for a password.
    public typealias Elevation = @Sendable (_ command: [String], _ input: FileHandle?) -> Bool
    public var elevate: Elevation?

    public init(elevate: Elevation? = nil) {
        self.init(elevate: elevate, signature: .release)
    }

    init(elevate: Elevation?, signature: SignatureCheck) {
        self.elevate = elevate
        self.signature = signature
    }

    /// The daemon first, as `install.sh` does: the tool that is asked for
    /// its version is the last thing to change.
    public static let programs = ["\(Brand.cli)d", Brand.cli]

    /// Whether writing in `folder` takes an administrator.
    public static func needsAdministrator(for folder: URL) -> Bool {
        access(folder.path, W_OK) != 0
    }

    /// Puts both programs in `folder`.
    ///
    /// Each is copied in under another name, checked there, and only
    /// then renamed. What was checked after the download lies in a folder
    /// that any program running as the person can write, and may have
    /// been swapped since: for another program, or for an older release,
    /// which carries the same signature. So the copy is what is checked,
    /// and in a folder of an administrator's nobody swaps that one.
    /// Neither program is renamed before both have passed, so nothing
    /// changes unless everything does.
    ///
    /// A daemon that is running keeps the file it started from, and so
    /// does the tool that is doing this.
    public func place(_ staged: StagedRelease, in folder: URL) throws {
        guard staged.kind == .programs else { throw CredValetError.internal("what was staged is not the programs") }
        let elevated = Self.needsAdministrator(for: folder)
        if elevated, elevate == nil {
            throw CredValetError.denied(
                "only an administrator may write in \(folder.path). Run this in a terminal: \(UpdateWording.command)")
        }
        func arriving(_ program: String) -> URL { folder.appendingPathComponent(".\(program).installing") }
        func takeBack() {
            for program in Self.programs {
                if elevated {
                    _ = elevate?(["/bin/rm", "-f", arriving(program).path], nil)
                } else {
                    try? FileManager.default.removeItem(at: arriving(program))
                }
            }
        }

        for program in Self.programs {
            let new = staged.item.appendingPathComponent(program)
            let copy = arriving(program)
            if elevated {
                // Opened here, as the person and without following a
                // link, and handed over open. A name would be opened by
                // the administrator, and a link put at it meanwhile could
                // lead to any file on the Mac, whose contents would then
                // lie in this folder for everybody to read.
                let descriptor = open(new.path, O_RDONLY | O_NOFOLLOW)
                guard descriptor >= 0 else {
                    takeBack()
                    throw CredValetError.denied(
                        "\(program) of the release is not a file that can be read any more. Nothing was changed.")
                }
                let input = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
                guard elevate?(["/bin/cp", "/dev/stdin", copy.path], input) == true,
                      elevate?(["/bin/chmod", "0755", copy.path], nil) == true else {
                    takeBack()
                    throw CredValetError.denied(
                        "could not write in \(folder.path) as an administrator. Nothing was changed.")
                }
            } else {
                do {
                    try? FileManager.default.removeItem(at: copy)
                    try FileManager.default.copyItem(at: new, to: copy)
                    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: copy.path)
                } catch {
                    takeBack()
                    throw CredValetError.storage(
                        "cannot write in \(folder.path): \(error.localizedDescription). Nothing was changed.")
                }
            }
            do {
                guard ReleaseFetcher.isProgram(copy) else {
                    throw CredValetError.denied("\(program) is not a program any more. Nothing was installed.")
                }
                try signature.check(copy, called: program)
                guard Self.version(of: copy) == staged.version else {
                    throw CredValetError.denied(
                        "\(program) is not the \(staged.version) that was downloaded. Nothing was installed.")
                }
            } catch {
                takeBack()
                let reason = (error as? CredValetError)?.message ?? error.localizedDescription
                throw CredValetError.denied(
                    "\(program) did not arrive whole in \(folder.path): \(reason) "
                    + "Something changed it after it was checked. What was installed is still in place.")
            }
        }

        for program in Self.programs {
            let copy = arriving(program)
            let installed = folder.appendingPathComponent(program)
            if elevated {
                guard elevate?(["/bin/mv", "-f", copy.path, installed.path], nil) == true else {
                    takeBack()
                    throw CredValetError.denied("could not write \(installed.path) as an administrator")
                }
            } else {
                guard rename(copy.path, installed.path) == 0 else {
                    let reason = String(cString: strerror(errno))
                    takeBack()
                    throw CredValetError.storage("cannot write \(installed.path): \(reason)")
                }
            }
        }
    }

    /// The version a program of ours says it is: the tool says the
    /// number, and the daemon its name before it.
    static func version(of program: URL) -> ReleaseVersion? {
        let result = ReleaseFetcher.run([program.path, "--version"], timeout: 20)
        guard result.status == 0,
              let last = result.output.split(whereSeparator: \.isWhitespace).last else { return nil }
        return ReleaseVersion(String(last))
    }
}
