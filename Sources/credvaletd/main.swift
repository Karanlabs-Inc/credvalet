import Foundation
import CredValetCore
import CredValetDaemon
import CredValetUpdate

// Must come first: when the daemon starts a command for `credvalet run`, it
// re-executes this program, and that copy becomes the command right here.
Trampoline.runIfRequested()

/// `credvaletd`: the daemon without the app. For development, tests, CI and
/// machines without a desktop session.
struct Options {
    var insecureFileKey = false
    var approve: String?
    var home: String?
    var sshAgent = true
    var proxy = true
    var proxyTrust: [String] = []

    static let usage = """
        Usage: \(Brand.cli)d [options]

        Runs the \(Brand.displayName) daemon in the foreground.

        Options:
          --home <dir>           Keep the vault in <dir> (default: $\(Brand.environmentPrefix)_HOME, or
                                 ~/Library/Application Support/\(Brand.name)).
          --approve <mode>       How requests that need a person are answered:
                                   terminal  ask on this terminal (default when there is one).
                                             With the key in the keychain, a yes is then
                                             confirmed with Touch ID or the password.
                                   dialog    ask in a dialog of the system, confirmed in
                                             the same way. For a daemon that runs in the
                                             background: see `\(Brand.cli) service`.
                                   none      refuse them (default otherwise)
                                   all       approve everything. For tests, and only
                                             together with --insecure-file-key.
          --insecure-file-key    Keep the master key in a file next to the vault instead
                                 of the keychain. Any program running as you can read it.
                                 For development and tests.
          --no-ssh-agent         Do not serve SSH keys.
          --no-proxy             Do not start the proxy.
          --proxy-trust <file>   Also accept the certificates in this PEM file for servers
                                 the proxy connects to. For services behind a private
                                 certificate authority. Repeat for several files.
          --version              Print the version.
          -h, --help             Show this help.
        """

    static func parse(_ arguments: [String]) throws -> Options {
        var options = Options()
        var index = 0
        func value(for flag: String) throws -> String {
            index += 1
            guard index < arguments.count else { throw CredValetError.invalid("\(flag) needs a value") }
            return arguments[index]
        }
        while index < arguments.count {
            let argument = arguments[index]
            switch argument {
            case "--insecure-file-key": options.insecureFileKey = true
            case "--approve": options.approve = try value(for: argument)
            case "--home": options.home = try value(for: argument)
            case "--no-ssh-agent": options.sshAgent = false
            case "--no-proxy": options.proxy = false
            case "--proxy-trust": options.proxyTrust.append(try value(for: argument))
            case "--version":
                print("\(Brand.cli)d \(Brand.version)")
                exit(0)
            case "-h", "--help":
                print(usage)
                exit(0)
            default:
                throw CredValetError.invalid("unknown option '\(argument)'")
            }
            index += 1
        }
        return options
    }
}

let log: @Sendable (String) -> Void = { message in
    FileHandle.standardError.write(Data("\(Timestamp.string(from: Date())) \(message)\n".utf8))
}

do {
    let options = try Options.parse(Array(CommandLine.arguments.dropFirst()))
    let paths = options.home.map { CredValetPaths(home: URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath)) }
        ?? CredValetPaths.resolve()

    // Nothing is made on disk here. The daemon makes its folder itself,
    // once it has agreed to serve: a start that is refused leaves nothing.
    let keyProvider: any MasterKeyProvider
    if options.insecureFileKey {
        keyProvider = FileKeyProvider(file: paths.keyFile)
        log("warning: the master key is kept in \(paths.keyFile.path). Any program running as you can read it.")
    } else {
        keyProvider = KeychainKeyProvider(vaultPath: paths.vaultFile.path)
    }

    let approver: any Approver
    let mode = options.approve ?? (TerminalApprover.isAvailable ? "terminal" : "none")
    switch mode {
    case "terminal":
        guard TerminalApprover.isAvailable else {
            throw CredValetError.invalid("--approve terminal needs a terminal to ask on")
        }
        // A yes typed on a terminal is one a program can type: whoever
        // starts the daemon owns its terminal, and an agent can start the
        // daemon. With a key that the keychain keeps from other programs,
        // the yes only counts once a fingerprint or the password has
        // confirmed it.
        approver = keyProvider.guardsKey
            ? PresenceBackedApprover(TerminalApprover(), presence: DevicePresence())
            : TerminalApprover()
    case "dialog":
        // A click on a button is one a program can make, as a line typed
        // on a terminal is. The same holds for it.
        approver = keyProvider.guardsKey
            ? PresenceBackedApprover(DialogApprover(), presence: DevicePresence())
            : DialogApprover()
    case "none":
        approver = FixedApprover(.none)
    case "all":
        // The daemon would refuse this as well. Said here in the words of
        // this program's own options.
        guard !keyProvider.guardsKey else {
            throw CredValetError.invalid(
                "--approve all only works together with --insecure-file-key. "
                + "A vault whose key is in the keychain is never served without asking.")
        }
        approver = FixedApprover(.all)
        log("warning: every request will be approved without asking. Do not use this with real secrets.")
    case let other:
        throw CredValetError.invalid("unknown approval mode '\(other)' (use terminal, dialog, none or all)")
    }

    // In the background there is nobody reading what this program
    // reports. If macOS is about to bring up its password dialog, the
    // reason is said in a dialog first, as the app does.
    if mode == "dialog", Daemon.startAsksForPassword(paths: paths, keyProvider: keyProvider) {
        guard DialogApprover.announceKeyPrompt() else {
            log("not started: the question about the login password was not answered with a yes")
            exit(0)
        }
    }

    var configuration = DaemonConfiguration(
        paths: paths, keyProvider: keyProvider, approver: approver,
        enableSSHAgent: options.sshAgent, enableProxy: options.proxy, log: log)
    configuration.proxyTrustRoots = try options.proxyTrust.map { file in
        guard let text = try? String(contentsOfFile: (file as NSString).expandingTildeInPath, encoding: .utf8) else {
            throw CredValetError.invalid("cannot read the certificates in \(file)")
        }
        return text
    }
    let daemon = try Daemon(configuration: configuration)
    try daemon.start()

    // A daemon that asks in dialogs is the one that was installed to run
    // in the background, with nobody reading what it reports. It looks
    // for a newer release itself, and says so in a dialog, once. Not with
    // the key in a file: that is development and tests, which ask GitHub
    // nothing.
    if mode == "dialog", !options.insecureFileKey {
        let notice = ServiceNotice(
            check: UpdateCheck(store: UpdateStore(paths: paths)), log: log,
            show: { words in
                await withCheckedContinuation { continuation in
                    // Off the threads that serve requests: this waits for
                    // as long as the dialog is up.
                    Thread.detachNewThread {
                        let pressed = Result {
                            try DialogApprover.tell(
                                title: words.title, text: words.text, buttons: words.buttons, stay: ServiceNotice.stay)
                        }
                        switch pressed {
                        case .success(let index?): continuation.resume(returning: .button(index))
                        case .success(nil): continuation.resume(returning: .closed)
                        case .failure: continuation.resume(returning: .notShown)
                        }
                    }
                }
            },
            open: { page in
                let opener = Process()
                opener.executableURL = URL(fileURLWithPath: "/usr/bin/open")
                opener.arguments = [page.absoluteString]
                try? opener.run()
            })
        Task.detached(priority: .utility) { await notice.run() }
    }

    // Stop cleanly on Ctrl-C and on `kill`, removing the socket file.
    signal(SIGINT, SIG_IGN)
    signal(SIGTERM, SIG_IGN)
    var sources: [DispatchSourceSignal] = []
    for number in [SIGINT, SIGTERM] {
        let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
        source.setEventHandler {
            log("stopping")
            daemon.stop()
            // A dialog stays on screen after the program that asked has
            // gone. Nobody would hear the answer.
            DialogApprover.takeDownAll()
            exit(0)
        }
        source.resume()
        sources.append(source)
    }
    dispatchMain()
} catch {
    FileHandle.standardError.write(Data("\(Brand.cli)d: \(error)\n".utf8))
    exit(1)
}
