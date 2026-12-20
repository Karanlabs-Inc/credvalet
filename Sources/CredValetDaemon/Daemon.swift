import Foundation
import CredValetCore

/// How a daemon is set up.
public struct DaemonConfiguration: Sendable {
    public var paths: CredValetPaths
    public var keyProvider: any MasterKeyProvider
    public var approver: any Approver
    /// How the daemon makes sure the person is there before it shows or
    /// copies a value in the app, and before it changes the vault for
    /// them. Not used for anything on the socket: there the approver
    /// answers.
    public var presence: any PresenceChecker
    /// The program the daemon re-executes to start commands for `run`. It
    /// must call `Trampoline.runIfRequested()` first thing. Both `credvaletd` and
    /// the app do, so the default is the running executable.
    public var trampolineExecutable: String
    public var enableSSHAgent: Bool
    public var enableProxy: Bool
    /// Certificates, in PEM, that the proxy accepts for the servers it
    /// connects to, in addition to the system's. For services behind a
    /// private certificate authority, and for tests with a local server.
    public var proxyTrustRoots: [String] = []
    /// How often, in seconds, the daemon looks whether the vault file and
    /// the stored key are still its own. Zero or less: only before each
    /// write. See `VaultState.checkStorage`.
    public var storageCheckInterval: TimeInterval = Daemon.storageCheckInterval
    /// Receives diagnostic lines. Never called with secret values.
    public var log: @Sendable (String) -> Void

    public init(
        paths: CredValetPaths, keyProvider: any MasterKeyProvider, approver: any Approver,
        presence: any PresenceChecker = DevicePresence(),
        trampolineExecutable: String? = nil, enableSSHAgent: Bool = true, enableProxy: Bool = true,
        log: @escaping @Sendable (String) -> Void = { _ in }
    ) {
        self.paths = paths
        self.keyProvider = keyProvider
        self.approver = approver
        self.presence = presence
        self.trampolineExecutable = trampolineExecutable
            ?? Bundle.main.executablePath ?? CommandLine.arguments.first ?? ""
        self.enableSSHAgent = enableSSHAgent
        self.enableProxy = enableProxy
        self.log = log
    }
}

/// The service that holds the vault.
///
/// It owns the master key and the decrypted vault, answers clients on a
/// Unix socket, and does the work that needs a secret on their behalf. The
/// app runs one inside its own process; `credvaletd` runs one headless.
public final class Daemon: @unchecked Sendable {
    public let configuration: DaemonConfiguration
    let state: VaultState
    let masterKey: MasterKey
    private var server: SocketServer?
    private var lockDescriptor: Int32 = -1
    private let lifecycle = NSLock()
    private var storageTimer: DispatchSourceTimer?
    private let storageQueue = DispatchQueue(label: "\(Brand.bundleIdentifier).storage-watch", qos: .utility)
    var sshAgent: SSHAgentService?
    var proxy: ProxyService?
    /// Commands started for `run`, and who asked for each.
    let commands = CommandRegistry()
    /// The requests from clients that are being answered right now.
    let requestsUnderWay = Tally()
    /// How many requests of each requester wait for a person now. See
    /// `maximumWaitingPerRequester`.
    let waiting = WaitingRequests()
    /// Answers that held the secret they were asked for with, and what
    /// the person has been told about them.
    let maskedAnswers = MaskedAnswers()

    public var paths: CredValetPaths { configuration.paths }

    /// Opens the vault, creating it and its key on first use.
    public init(configuration: DaemonConfiguration) throws {
        // Before the key is touched.
        try Self.checkGuards(configuration)
        self.configuration = configuration
        let paths = configuration.paths
        try paths.ensureHome()
        try paths.validateSocketPaths()

        // First the keys this program is given without anybody being
        // asked. Usually that is the one key in its own place. There can
        // be a second, stored beside an item that another program put in
        // that place: the one that opens the vault is the vault's.
        let keys = configuration.keyProvider
        let vault: Vault
        var personIsAsked = false
        if let opened = Self.openWithoutAsking(paths: paths, keyProvider: keys) {
            (masterKey, vault) = opened
        } else {
            // A look that asks nobody, before the read that may: it says
            // whether macOS is about to bring up its password dialog.
            personIsAsked = Vault.exists(at: paths.vaultFile) && keys.readingAsksPerson
            if personIsAsked { configuration.log(Self.keyPromptExplanation) }

            masterKey = try keys.loadOrCreate(vaultExists: Vault.exists(at: paths.vaultFile))
            vault = try Vault(file: paths.vaultFile, masterKey: masterKey)
            if !Vault.exists(at: paths.vaultFile) { try vault.save() }
        }
        let audit = try AuditLog(file: paths.auditLog, headFile: paths.auditHead, masterKey: masterKey)
        state = VaultState(
            vault: vault, audit: audit, keys: KeyWatch(provider: keys, key: masterKey, log: configuration.log),
            log: configuration.log)
        // Before the first look at the stored key, which would take an
        // item that is given once only for one that was changed.
        if personIsAsked { state.settleKey() }
        state.fillInLastUses()
        // Off the caller's thread: it may hold the state's lock, and
        // whoever listens must be free to read the state.
        state.onChange = {
            DispatchQueue.global(qos: .utility).async {
                NotificationCenter.default.post(name: Daemon.didChangeNotification, object: nil)
            }
        }
    }

    /// Refuses a setup that would let a program stand in for the person
    /// while the key is guarded.
    ///
    /// The keychain hands the key to this program and to no other. That
    /// is worth little if the program can be told to say yes on a
    /// person's behalf: an agent would stop it and start it again with
    /// the switch that does. So an approver that answers by itself and a
    /// presence check that asks nobody are accepted only with a key that
    /// is kept in a file, which every program running as the same user
    /// can read anyway. Nothing is lost there that was not already given
    /// up.
    static func checkGuards(_ configuration: DaemonConfiguration) throws {
        guard configuration.keyProvider.guardsKey else { return }
        let name = configuration.keyProvider.name
        guard configuration.presence.asksPerson else {
            throw CredValetError.invalid(
                "this vault's key is in the \(name), so the check that a person is there stays on. "
                + "It can only be turned off for a vault whose key is kept in a file (--insecure-file-key).")
        }
        guard configuration.approver.confirmsPresence else {
            throw CredValetError.invalid(
                "this vault's key is in the \(name), so a request is only approved by a person who confirms it "
                + "with Touch ID or the password. The approver '\(configuration.approver.name)' does not ask for "
                + "that. It can only be used for a vault whose key is kept in a file (--insecure-file-key).")
        }
    }

    /// How often the daemon looks at what it keeps outside its own
    /// memory, in seconds. Short enough that a vault or a key that was
    /// taken away is back before a person would quit the app over it,
    /// long enough that reading the file and asking the keychain is not
    /// noticed.
    public static let storageCheckInterval: TimeInterval = 30

    /// True if starting a daemon on this vault now would have macOS ask
    /// the person for their login password: there is a vault, and its
    /// key is stored where this program is not given it without asking.
    /// Found out without asking anybody.
    ///
    /// The app asks this before it starts its daemon, so that it can say
    /// why the dialog is coming before it comes.
    public static func startAsksForPassword(paths: CredValetPaths, keyProvider: any MasterKeyProvider) -> Bool {
        guard Vault.exists(at: paths.vaultFile), keyProvider.readingAsksPerson else { return false }
        return openWithoutAsking(paths: paths, keyProvider: keyProvider) == nil
    }

    /// Opens the vault with a key this program is given without anybody
    /// being asked, if one of those opens it.
    ///
    /// Whatever goes wrong here is not an answer yet. The start goes on
    /// to the read that may ask, and says what is wrong from there.
    private static func openWithoutAsking(
        paths: CredValetPaths, keyProvider: any MasterKeyProvider
    ) -> (MasterKey, Vault)? {
        guard Vault.exists(at: paths.vaultFile) else { return nil }
        for key in keyProvider.keysWithoutAsking() {
            if let vault = try? Vault(file: paths.vaultFile, masterKey: key) { return (key, vault) }
        }
        return nil
    }

    /// What a person should know before macOS asks them for their login
    /// password at a start: why it asks, and when not to answer.
    public static let keyPromptExplanation =
        "The vault's key was not stored by this copy of \(Brand.displayName), so macOS is about to ask for your "
        + "login password. That is normal right after you rebuilt or updated \(Brand.displayName) yourself. "
        + "Otherwise do not enter your password."

    /// What the daemon wants to be able to have open at once.
    static let wantedDescriptors: rlim_t = 4096

    /// Raises the number of descriptors this process may have open, as
    /// far as the system lets it.
    ///
    /// A program the system starts may have 256 by default. The daemon
    /// holds a vault, a log, two sockets and a proxy, and each client of
    /// the proxy takes two. With 256, a few hundred idle connections to
    /// the proxy's port, which any program on the machine can open, would
    /// leave nothing for the log, and a use that cannot be recorded is
    /// refused. The limits on connections stand below this.
    static func raiseDescriptorLimit() {
        var limit = rlimit()
        guard getrlimit(RLIMIT_NOFILE, &limit) == 0 else { return }
        let wanted = min(limit.rlim_max, wantedDescriptors)
        guard limit.rlim_cur < wanted else { return }
        limit.rlim_cur = wanted
        _ = setrlimit(RLIMIT_NOFILE, &limit)
    }

    /// Starts serving. Fails if another daemon already serves this vault.
    public func start() throws {
        Self.raiseDescriptorLimit()
        lifecycle.lock()
        defer { lifecycle.unlock() }
        guard server == nil else { return }

        // SIGPIPE would otherwise kill the daemon when a client goes away
        // while its command is still writing output.
        signal(SIGPIPE, SIG_IGN)

        try acquireLock()
        let server = SocketServer(path: paths.socket.path, log: configuration.log) { [weak self] descriptor in
            guard let self else {
                close(descriptor)
                return
            }
            Connection(descriptor: descriptor, daemon: self).serve()
        }
        do {
            try server.start()
        } catch {
            releaseLock()
            throw error
        }
        self.server = server

        if configuration.enableSSHAgent {
            do {
                let service = try SSHAgentService(daemon: self)
                try service.start()
                sshAgent = service
            } catch {
                configuration.log("ssh agent not started: \(error)")
            }
        }
        if configuration.enableProxy {
            do {
                let service = try ProxyService(daemon: self)
                try service.start()
                proxy = service
            } catch {
                configuration.log("proxy not started: \(error)")
            }
        }
        startWatchingStorage()
        configuration.log("serving \(paths.socket.path)")
    }

    /// Looks at the vault file and the stored key at an interval, for as
    /// long as the daemon serves.
    private func startWatchingStorage() {
        state.resumeWatching()
        let interval = configuration.storageCheckInterval
        guard interval > 0 else { return }
        let timer = DispatchSource.makeTimerSource(queue: storageQueue)
        timer.schedule(deadline: .now() + interval, repeating: interval, leeway: .milliseconds(Int(interval * 100)))
        // The state and not the daemon: the timer must not be what keeps
        // a daemon alive, or the place where it ends.
        timer.setEventHandler { [state] in state.checkStorage() }
        timer.resume()
        storageTimer = timer
    }

    /// Stops serving.
    ///
    /// New connections are refused from the start. A request that is
    /// being answered at that moment is another matter: its client waits
    /// for a reply, and a program that ends right after this call would
    /// cut that reply off.
    ///
    /// - Parameter grace: how long, in seconds, to wait for the requests
    ///   under way to be answered. Without it nothing is waited for.
    public func stop(grace: TimeInterval = 0) {
        lifecycle.lock()
        defer { lifecycle.unlock() }
        server?.stop()
        server = nil
        if grace > 0, !requestsUnderWay.waitUntilNone(timeout: grace) {
            configuration.log("stopping while a request is still under way")
        }
        sshAgent?.stop()
        sshAgent = nil
        proxy?.stop()
        proxy = nil
        // A look that is under way finishes first. After this nothing is
        // put back: whoever stopped the daemon may remove its folder.
        storageTimer?.cancel()
        storageTimer = nil
        storageQueue.sync {}
        state.stopWatching()
        releaseLock()
    }

    deinit {
        stop()
    }

    /// Takes an exclusive lock so two daemons never write the same vault.
    private func acquireLock() throws {
        let descriptor = open(paths.lockFile.path, O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else {
            throw CredValetError.storage("cannot open \(paths.lockFile.path): \(String(cString: strerror(errno)))")
        }
        guard flock(descriptor, LOCK_EX | LOCK_NB) == 0 else {
            close(descriptor)
            throw CredValetError.unavailable(
                "another \(Brand.name) daemon is already serving \(paths.home.path): the app, `\(Brand.cli)d` in a "
                + "terminal, or the background service (`\(Brand.cli) service status`). One vault has one daemon.")
        }
        lockDescriptor = descriptor
    }

    private func releaseLock() {
        if lockDescriptor >= 0 {
            flock(lockDescriptor, LOCK_UN)
            close(lockDescriptor)
            lockDescriptor = -1
        }
    }

    // MARK: Asking a person

    /// How long the daemon waits for an answer before treating it as "no".
    static let approvalTimeout: TimeInterval = 300

    /// The most lines of detail a prompt carries.
    static let maximumPromptDetails = 30

    /// The longest line of detail. A longer one goes on in the next line.
    static let maximumPromptLine = 400

    /// The longest first line of a prompt: a command line, a request, the
    /// name of a change.
    static let maximumPromptAction = 2000

    /// Text a client had a hand in, as a prompt shows it: nothing in it
    /// can redraw the prompt or make an empty stretch that hides the rest.
    static func promptText(_ text: String) -> String {
        Printable.clean(text, showingBlanks: true)
    }

    /// Details as a prompt shows them: cleaned, and whole.
    ///
    /// A prompt that left lines out, or cut one short, would have a person
    /// say yes to what they were not shown: a new host for a key behind
    /// thirty harmless lines. So a line that is too long goes on in the
    /// next one, and what does not fit is not asked about at all.
    ///
    /// - Throws: `CredValetError.invalid` if the details do not fit.
    static func promptDetails(_ details: [String]) throws -> [String] {
        var lines: [String] = []
        for detail in details {
            // Measured in code points, the unit every window and terminal
            // that shows the line limits it in. One visible character can
            // be made of thousands of them, and a line counted in visible
            // characters would be cut again where it is shown.
            var rest = Substring.UnicodeScalarView(promptText(detail).unicodeScalars)
            var first = true
            repeat {
                let room = first ? maximumPromptLine : maximumPromptLine - 2
                lines.append((first ? "" : "… ") + String(String.UnicodeScalarView(rest.prefix(room))))
                rest = rest.dropFirst(room)
                first = false
                // No point in going on, and no unbounded work for a
                // client that sends a megabyte.
            } while !rest.isEmpty && lines.count <= maximumPromptDetails
            guard lines.count <= maximumPromptDetails else { break }
        }
        guard lines.count <= maximumPromptDetails else {
            throw CredValetError.invalid(
                "there is more here than one approval prompt can show in full "
                + "(it has room for \(maximumPromptDetails) lines). Ask for it in smaller steps.")
        }
        return lines
    }

    /// The first line of a prompt as it is shown: cleaned, and whole.
    ///
    /// - Throws: `CredValetError.invalid` if it is too long to show.
    static func promptAction(_ action: String) throws -> String {
        let text = promptText(action)
        let length = text.unicodeScalars.count
        guard length <= maximumPromptAction else {
            throw CredValetError.invalid(
                "this is too long to show in full in an approval prompt "
                + "(\(length) characters, and \(maximumPromptAction) fit)")
        }
        return text
    }

    /// The reason given when a person says no, by every approver.
    public static let declined = "declined"

    /// The reason a request is refused for when the one who made it is no
    /// longer there to get the answer.
    public static let requesterGone = "the requester went away"

    /// How many requests of one requester may wait for a person at once.
    /// One more is refused right away, without the person seeing it.
    ///
    /// A program that asks faster than a person answers would otherwise
    /// fill the screen with one prompt after another, each of them good
    /// for five minutes, and hold a thread of the daemon for every one. An
    /// agent that works on several things at once has a handful waiting.
    /// Sixteen is well above that, and an eighth of the connections the
    /// daemon takes (`SocketServer.maximumConnections`), so one requester
    /// cannot use them all up on prompts.
    ///
    /// Requesters are told apart the way approvals are, by
    /// `Requester.scope`. A program that makes itself look like many gets
    /// a count for each, so this keeps a careless program in check and not
    /// one that means harm.
    static let maximumWaitingPerRequester = 16

    /// What a requester is told that has that many waiting already.
    static var tooManyWaiting: String {
        "\(maximumWaitingPerRequester) requests from this program are already waiting for an answer. "
            + "Try again when some of them have been answered."
    }

    /// How often a thread that waits for a person looks whether the one it
    /// waits for is still there. A request is taken back within about this
    /// long after its client has gone.
    static let departureCheckInterval: TimeInterval = 0.25

    /// Asks the approver, from a plain thread.
    ///
    /// The thread waits here for as long as a person takes. In that time
    /// it keeps an eye on the client it works for (`ClientLink.current`).
    /// If the client goes away, the question is taken back: the approver's
    /// task is cancelled, which is its cue to take the prompt off the
    /// screen, and the answer is a no with `requesterGone` as the reason.
    /// A yes that arrives when the client has just gone is not taken
    /// either. The callers write the refusal to the audit log as they do
    /// for any other.
    func ask(_ request: ApprovalRequest) -> ApprovalDecision {
        // The action and details quote what a client sent: a command line,
        // a URL, field values. They must not be able to redraw the prompt,
        // and none of it may go missing on the way to the person. Callers
        // refuse what cannot be shown before they get here, with words
        // that fit the case. This is what holds if one of them does not.
        var request = request
        do {
            request.action = try Self.promptAction(request.action)
            request.details = try Self.promptDetails(request.details)
        } catch {
            return .denied(reason: "it could not be shown in full in an approval prompt")
        }
        request.rememberScope = Printable.clean(request.rememberScope, limit: 200, showingBlanks: true)
        // The daemon's own words, with a record's name in them.
        request.notice = request.notice.map { Printable.clean($0, limit: 600, showingBlanks: true) }
        let approver = configuration.approver
        let link = ClientLink.current
        guard let place = takePlace(for: request.requester, with: approver) else {
            return .denied(reason: Self.tooManyWaiting)
        }
        defer { place.giveBack() }

        let result = Mailbox<ApprovalDecision>()
        let asking = Task.detached { result.put(await approver.decide(request)) }
        let decision: ApprovalDecision
        switch result.take(timeout: Self.approvalTimeout, every: Self.departureCheckInterval, unless: { link?.isGone ?? false }) {
        case .value(let answer):
            decision = answer
        case .timedOut:
            // Nobody is going to hear the answer, so the question goes too.
            asking.cancel()
            decision = .denied(reason: "nobody answered the approval request")
        case .abandoned:
            asking.cancel()
            return .denied(reason: Self.requesterGone)
        }
        if case .approved = decision {
            // The client may have gone in the moment before the answer.
            if link?.isGone == true { return .denied(reason: Self.requesterGone) }
            // A request with a notice is shown to be dismissed. An approver
            // that says yes to everything says yes to it too, and that yes
            // is not taken: the requester hears what a person's no sounds
            // like.
            if request.notice != nil { return .denied(reason: Self.declined) }
        }
        return decision
    }

    /// What came of asking a person to type a value.
    enum TypedValue {
        case value(Data)
        /// The person declined, or nobody answered.
        case nothing
        /// The daemon did not ask, or stopped asking, for the reason given.
        case refused(String)
    }

    /// Asks a person to type a value, from a plain thread. A prompt is
    /// taken back like a question is: see `ask`.
    func promptForSecret(_ prompt: SecretPrompt) -> TypedValue {
        var prompt = prompt
        prompt.field = Printable.clean(prompt.field, limit: 100, showingBlanks: true)
        // A value typed here is a yes to what the details say.
        guard let details = try? Self.promptDetails(prompt.details) else { return .nothing }
        prompt.details = details
        prompt.notice = prompt.notice.map { Printable.clean($0, limit: 600, showingBlanks: true) }
        let approver = configuration.approver
        let link = ClientLink.current
        guard let place = takePlace(for: prompt.requester, with: approver) else {
            return .refused(Self.tooManyWaiting)
        }
        defer { place.giveBack() }

        let result = Mailbox<Data?>()
        let asking = Task.detached { result.put(await approver.promptForSecret(prompt)) }
        let typed: Data?
        switch result.take(timeout: Self.approvalTimeout, every: Self.departureCheckInterval, unless: { link?.isGone ?? false }) {
        case .value(let value):
            typed = value
        case .timedOut:
            asking.cancel()
            typed = nil
        case .abandoned:
            asking.cancel()
            return .refused(Self.requesterGone)
        }
        // Whatever comes back from a prompt that said nothing would be
        // stored, nothing is.
        guard let typed, prompt.notice == nil else { return .nothing }
        // Typed for a client that went away in the moment before.
        if link?.isGone == true { return .refused(Self.requesterGone) }
        return .value(typed)
    }

    /// A place among the requests of this requester that wait for a
    /// person, or nil if it has `maximumWaitingPerRequester` waiting.
    ///
    /// An approver that answers by itself keeps nobody waiting, and a
    /// burst of requests to it is not what the limit is for.
    private func takePlace(for requester: Requester, with approver: any Approver) -> WaitingRequests.Place? {
        if approver.answersByItself { return WaitingRequests.Place() }
        return waiting.enter(requester.scope, limit: Self.maximumWaitingPerRequester)
    }

    /// Waits for the person to show they are there, from a plain thread.
    /// Throws `CredValetError.denied` if they did not.
    ///
    /// Never call this on the main thread of an app: it waits for as long
    /// as a person takes to reach the sensor.
    func confirmPresence(reason: String) throws {
        enum Outcome: Sendable {
            case confirmed
            case failed(String)
        }
        let presence = configuration.presence
        let reason = Printable.clean(reason, limit: 200)
        let result = Mailbox<Outcome>()
        let check = Task.detached {
            do {
                try await presence.confirm(reason: reason)
                result.put(.confirmed)
            } catch {
                result.put(.failed(CredValetError.wrap(error).message))
            }
        }
        switch result.take(timeout: Self.approvalTimeout) {
        case .confirmed:
            return
        case .failed(let message):
            throw CredValetError.denied(message)
        case nil:
            // Takes the system's dialog down with it.
            check.cancel()
            throw CredValetError.denied("nobody confirmed that they are here")
        }
    }
}

/// The commands the daemon has running, by process id.
///
/// A process that descends from one of them is treated as the requester
/// that asked for the command. See `ProcessInspector.requester`.
final class CommandRegistry: @unchecked Sendable {
    private let lock = NSLock()
    private var requesters: [pid_t: Requester] = [:]

    func add(_ pid: pid_t, requester: Requester) {
        lock.lock()
        requesters[pid] = requester
        lock.unlock()
    }

    func remove(_ pid: pid_t) {
        lock.lock()
        requesters[pid] = nil
        lock.unlock()
    }

    func requester(for pid: pid_t) -> Requester? {
        lock.lock()
        defer { lock.unlock() }
        return requesters[pid]
    }
}

/// Counts what is under way, and lets a thread wait until nothing is.
final class Tally: @unchecked Sendable {
    private let condition = NSCondition()
    private var count = 0

    func enter() {
        condition.lock()
        count += 1
        condition.unlock()
    }

    func leave() {
        condition.lock()
        count -= 1
        if count == 0 { condition.broadcast() }
        condition.unlock()
    }

    /// Waits until nothing is under way, for at most `timeout` seconds.
    /// False if something still was when the time ran out.
    func waitUntilNone(timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock()
        defer { condition.unlock() }
        while count > 0 {
            if !condition.wait(until: deadline) { return count == 0 }
        }
        return true
    }
}

/// Carries one value from an async task to a waiting thread.
final class Mailbox<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var value: Value?

    /// How a wait that can be given up ended.
    enum Taken {
        case value(Value)
        case timedOut
        /// Whoever the value was for is no longer there.
        case abandoned
    }

    func put(_ value: Value) {
        lock.lock()
        self.value = value
        lock.unlock()
        semaphore.signal()
    }

    func take(timeout: TimeInterval) -> Value? {
        guard semaphore.wait(timeout: .now() + timeout) == .success else { return nil }
        lock.lock()
        defer { lock.unlock() }
        return value
    }

    /// Waits for the value for at most `timeout` seconds, and gives up
    /// earlier if `abandoned` turns true. It is asked every `interval`
    /// seconds, on the waiting thread.
    func take(timeout: TimeInterval, every interval: TimeInterval, unless abandoned: () -> Bool) -> Taken {
        let deadline = DispatchTime.now() + timeout
        while true {
            let step = min(DispatchTime.now() + interval, deadline)
            if semaphore.wait(timeout: step) == .success {
                lock.lock()
                defer { lock.unlock() }
                // Put before the semaphore was signalled, so it is there.
                return value.map(Taken.value) ?? .timedOut
            }
            if abandoned() { return .abandoned }
            if DispatchTime.now() >= deadline { return .timedOut }
        }
    }
}

/// The client a thread of the daemon is working for, and whether it is
/// still there.
///
/// A thread that serves a request sets this for as long as it does
/// (`current`), and the code that waits for a person reads it. That way a
/// request is taken back when its client goes away, without every function
/// in between having to pass the connection along. Where nothing is set,
/// as for what the app does itself, nothing is ever taken back.
final class ClientLink: @unchecked Sendable {
    /// The link of the request this thread is serving. Set with
    /// `$current.withValue`, which also works on a plain thread.
    @TaskLocal static var current: ClientLink?

    private let lock = NSLock()
    private var gone = false
    private let socket: Int32?

    /// For a client on a socket this thread reads requests from. The
    /// socket has to stay open for as long as the link is in use.
    init(socket: Int32) {
        self.socket = socket
    }

    /// For a client somebody else watches, who calls `markGone`.
    init() {
        socket = nil
    }

    func markGone() {
        lock.lock()
        gone = true
        lock.unlock()
    }

    /// True once the client has closed its connection, or was reported
    /// gone.
    ///
    /// Nobody reads from the socket while a request is being served, so
    /// this asks the system instead, without reading and without waiting.
    /// A socket whose other end is closed reports that it was hung up. One
    /// whose other end only stopped sending does not: such a client is
    /// still there to hear the answer.
    var isGone: Bool {
        lock.lock()
        defer { lock.unlock() }
        if gone { return true }
        guard let socket else { return false }
        var watched = pollfd(fd: socket, events: Int16(POLLOUT), revents: 0)
        guard poll(&watched, 1, 0) > 0 else { return false }
        if Int32(watched.revents) & (POLLHUP | POLLERR | POLLNVAL) != 0 { gone = true }
        return gone
    }
}

extension ClientLink {
    /// Runs `work` on a thread of its own and returns what it returns, for
    /// async code that serves a client of its own: the SSH agent and the
    /// proxy.
    ///
    /// The work may wait for a person, which must not hold up one of the
    /// few threads async code shares. Both servers cancel the task of a
    /// request when the program that made it closes its connection, and
    /// that is passed on here: the thread runs with a link that is marked
    /// gone, and a wait for a person ends.
    static func onOwnThread<Value: Sendable>(
        named name: String, _ work: @escaping @Sendable () -> Value
    ) async -> Value {
        let link = ClientLink()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let thread = Thread {
                    continuation.resume(returning: ClientLink.$current.withValue(link) { work() })
                }
                thread.name = name
                thread.start()
            }
        } onCancel: {
            link.markGone()
        }
    }
}

/// Counts, for each requester, the requests that wait for a person.
final class WaitingRequests: @unchecked Sendable {
    private let lock = NSLock()
    private var counts: [String: Int] = [:]

    /// One request's place in the count. Given back once.
    struct Place {
        fileprivate var release: (() -> Void)?

        /// A place that is not counted.
        init() {}

        func giveBack() { release?() }
    }

    /// Takes a place for a requester, or returns nil if it has `limit`
    /// already.
    func enter(_ scope: String, limit: Int) -> Place? {
        lock.lock()
        defer { lock.unlock() }
        let count = counts[scope, default: 0]
        guard count < limit else { return nil }
        counts[scope] = count + 1
        var place = Place()
        place.release = { [self] in
            lock.lock()
            defer { lock.unlock() }
            let left = counts[scope, default: 1] - 1
            counts[scope] = left > 0 ? left : nil
        }
        return place
    }
}

/// Listens on a Unix socket and hands each connection to a handler on its
/// own thread.
final class SocketServer: @unchecked Sendable {
    private let path: String
    private let log: @Sendable (String) -> Void
    private let handler: @Sendable (Int32) -> Void
    private var listener: Int32 = -1
    private let lock = NSLock()
    private var active = 0

    /// Enough for many agents at once, few enough that a runaway client
    /// cannot exhaust the daemon's threads.
    static let maximumConnections = 128

    init(path: String, log: @escaping @Sendable (String) -> Void, handler: @escaping @Sendable (Int32) -> Void) {
        self.path = path
        self.log = log
        self.handler = handler
    }

    func start() throws {
        // A socket file left by a daemon that died is removed. One that
        // still answers belongs to a live daemon and is left alone.
        if FileManager.default.fileExists(atPath: path) {
            if let existing = try? UnixSocket.connect(to: path) {
                close(existing)
                throw CredValetError.unavailable("a daemon is already listening on \(path)")
            }
            unlink(path)
        }

        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else {
            throw CredValetError.unavailable("cannot create a socket: \(String(cString: strerror(errno)))")
        }
        UnixSocket.configure(descriptor)

        // Create the socket file owner-only from the start, so there is no
        // moment at which another user could connect.
        let previousMask = umask(0o177)
        let bound = try UnixSocket.withAddress(path) { address, length in bind(descriptor, address, length) }
        umask(previousMask)
        guard bound == 0 else {
            let reason = String(cString: strerror(errno))
            close(descriptor)
            throw CredValetError.unavailable("cannot bind \(path): \(reason)")
        }
        chmod(path, 0o600)
        guard listen(descriptor, 64) == 0 else {
            let reason = String(cString: strerror(errno))
            close(descriptor)
            unlink(path)
            throw CredValetError.unavailable("cannot listen on \(path): \(reason)")
        }
        listener = descriptor

        let thread = Thread { [weak self] in self?.acceptLoop(descriptor) }
        thread.name = "credvalet.accept"
        thread.start()
    }

    func stop() {
        lock.lock()
        let descriptor = listener
        listener = -1
        lock.unlock()
        guard descriptor >= 0 else { return }
        // Closing the listener makes the blocked accept return.
        shutdown(descriptor, SHUT_RDWR)
        close(descriptor)
        unlink(path)
    }

    private func acceptLoop(_ descriptor: Int32) {
        while true {
            let client = accept(descriptor, nil, nil)
            if client < 0 {
                if errno == EINTR { continue }
                lock.lock()
                let stopped = listener != descriptor
                lock.unlock()
                if stopped { return }
                if errno == EMFILE || errno == ENFILE {
                    // Out of descriptors. Back off instead of spinning.
                    usleep(100_000)
                    continue
                }
                return
            }
            UnixSocket.configure(client)

            lock.lock()
            let accepted = active < Self.maximumConnections
            if accepted { active += 1 }
            lock.unlock()
            guard accepted else {
                close(client)
                continue
            }

            let thread = Thread { [weak self] in
                self?.handler(client)
                self?.lock.lock()
                self?.active -= 1
                self?.lock.unlock()
            }
            thread.name = "credvalet.connection"
            thread.stackSize = 1 << 20
            thread.start()
        }
    }
}
