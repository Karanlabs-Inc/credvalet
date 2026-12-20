import Foundation
import CredValetCore
import CredValetDaemon
import Observation

/// Everything the daemon is waiting on a person for, one request at a time.
///
/// This is the part of the app that decides. It has no window: the panel
/// shows `current` and calls `deny`, `allow` and `submitSecret`. Keeping it
/// apart makes the rules testable, and they are few:
///
/// - Requests are answered in the order they arrived, one on screen at a
///   time.
/// - Nothing is approved and no value is stored until the presence check
///   has passed. A click is not enough, and neither is typing: a program
///   can do both.
/// - An answer names the request it is for, and counts only while that
///   request is the one on screen.
/// - Every request gets exactly one answer. One that is not answered in
///   time is refused, shortly before the daemon would give up on it.
/// - A request the daemon takes back leaves at once, from the screen or
///   from the queue behind it, and the system's dialog goes with it. The
///   daemon does that when the client that asked has gone: it cancels the
///   task that waits here.
@MainActor
@Observable
final class ApprovalCenter {
    /// One request, as it waits for its answer.
    struct Pending: Identifiable {
        enum Content {
            /// Yes or no.
            case decision(ApprovalRequest)
            /// A value to type.
            case secret(SecretPrompt)
        }

        let id: UUID
        let content: Content
        let arrived: Date

        var requester: Requester {
            switch content {
            case .decision(let request): return request.requester
            case .secret(let prompt): return prompt.requester
            }
        }
    }

    enum Stage: Equatable {
        /// The buttons are live.
        case asking
        /// An answer was chosen that needs a person behind it. The system
        /// is asking for a fingerprint or the password, and nothing is
        /// approved or stored until it has one.
        case confirming
    }

    /// The request on screen.
    private(set) var current: Pending?
    /// The requests behind it, oldest first.
    private(set) var waiting: [Pending] = []
    private(set) var stage: Stage = .asking
    /// Why the last attempt to allow did not go through.
    private(set) var notice: String?

    var waitingCount: Int { waiting.count }

    /// True if a yes given here was confirmed by something only a person
    /// can give. False when the presence check is a stand-in.
    nonisolated let confirmsPresence: Bool

    /// Called after the request on screen changes or goes away, so the
    /// panel can follow.
    @ObservationIgnored var onChange: (@MainActor () -> Void)?

    /// How long before the daemon gives up the panel is taken down.
    nonisolated static let margin: TimeInterval = 5

    /// How long a request may wait for its answer.
    nonisolated static var defaultTimeout: TimeInterval {
        max(1, OwnerAccess.approvalTimeout - margin)
    }

    private enum Answer {
        case decision(CheckedContinuation<ApprovalDecision, Never>)
        case secret(CheckedContinuation<Data?, Never>)
    }

    private enum Outcome {
        case approved(remember: Bool)
        case refused(String)
        case value(Data)
    }

    @ObservationIgnored private let presence: any PresenceChecker
    @ObservationIgnored private let timeout: TimeInterval
    @ObservationIgnored private var answers: [UUID: Answer] = [:]
    @ObservationIgnored private var deadlines: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored private var presenceCheck: Task<Void, Never>?
    @ObservationIgnored private var isShutDown = false

    /// - Parameters:
    ///   - presence: how the person shows they are there before a yes
    ///     counts.
    ///   - timeout: how long a request may wait. Shorter in tests.
    init(presence: any PresenceChecker, timeout: TimeInterval = ApprovalCenter.defaultTimeout) {
        self.presence = presence
        self.timeout = timeout
        confirmsPresence = presence.asksPerson
    }

    // MARK: What the daemon asks

    /// Waits for a person to answer `request`, or for the task this runs
    /// in to be cancelled, which takes the request back.
    func decide(_ request: ApprovalRequest) async -> ApprovalDecision {
        guard !isShutDown else { return .denied(reason: ApprovalWording.quitting) }
        let id = UUID()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                // Taken back before it got here: it is never shown.
                guard !Task.isCancelled else {
                    return continuation.resume(returning: .denied(reason: ApprovalWording.withdrawn))
                }
                enqueue(id, .decision(request), answer: .decision(continuation))
            }
        } onCancel: {
            // Called from whichever thread cancels. The request is in the
            // queue by the time this gets its turn here, or it never was.
            Task { @MainActor [weak self] in self?.withdraw(id) }
        }
    }

    /// Waits for a person to type a value. Nil if they declined, or if
    /// the prompt was taken back the way a request is.
    func promptForSecret(_ prompt: SecretPrompt) async -> Data? {
        guard !isShutDown else { return nil }
        let id = UUID()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                guard !Task.isCancelled else { return continuation.resume(returning: nil) }
                enqueue(id, .secret(prompt), answer: .secret(continuation))
            }
        } onCancel: {
            Task { @MainActor [weak self] in self?.withdraw(id) }
        }
    }

    /// Takes a request off the screen, or out of the queue, that the
    /// daemon no longer wants answered. If the system is asking for a
    /// fingerprint for it, that dialog is taken down, and a confirmation
    /// that arrives all the same finds no request to approve.
    private func withdraw(_ id: UUID) {
        resolve(id, .refused(ApprovalWording.withdrawn))
    }

    // MARK: What the person answers

    // Every answer names the request it is for. The panel passes the one
    // its buttons were drawn for. A request can leave the screen at any
    // moment: it times out, and the next one takes its place while the
    // pointer is already on its way down. An answer that arrives for a
    // request that is no longer on screen is dropped. It must never land
    // on the one that took its place, which the person has not read.

    /// Refuses a request. Always possible, also while the system is asking
    /// for a fingerprint.
    func deny(_ id: UUID) {
        guard current?.id == id else { return }
        resolve(id, .refused(ApprovalWording.declined))
    }

    /// Refuses the request on screen and every request behind it.
    func denyAll() {
        let all = [current?.id].compactMap { $0 } + waiting.map(\.id)
        for id in all { resolve(id, .refused(ApprovalWording.declined)) }
    }

    /// Approves a request, once the person has shown they are there.
    ///
    /// A request that carries a notice cannot be approved: the panel shows
    /// no button for it, and a call that comes anyway is dropped.
    ///
    /// - Parameter remember: also allow later uses for a while. Ignored
    ///   unless the request offers it.
    func allow(_ id: UUID, remember: Bool) {
        guard let pending = current, pending.id == id, stage == .asking,
              case .decision(let request) = pending.content, request.notice == nil else { return }
        let remember = remember && request.rememberable
        confirm(
            pending, reason: ApprovalWording.presenceReason(for: request, remember: remember),
            then: .approved(remember: remember))
    }

    /// Stores what the person entered for a prompt, once they have shown
    /// they are there.
    ///
    /// A value entered here is the consent to a change: it creates the
    /// record the requester described, or replaces a secret that was
    /// there. It is confirmed like any other yes.
    ///
    /// - Parameters:
    ///   - fromClipboard: the value was taken from the clipboard and not
    ///     typed. The system's dialog says which.
    ///   - handedOver: runs once the value is on its way into the vault.
    ///     Not run if the person does not confirm.
    func submitSecret(
        _ value: Data, for id: UUID, fromClipboard: Bool = false, then handedOver: (@MainActor () -> Void)? = nil
    ) {
        // No value is taken for a prompt that says none will be stored.
        guard let pending = current, pending.id == id, stage == .asking,
              case .secret(let prompt) = pending.content, prompt.notice == nil, !value.isEmpty else { return }
        confirm(
            pending, reason: ApprovalWording.presenceReason(for: prompt, fromClipboard: fromClipboard),
            then: .value(value), afterwards: handedOver)
    }

    /// Asks the person to show they are there, and gives `pending` the
    /// answer `outcome` if they do.
    private func confirm(
        _ pending: Pending, reason: String, then outcome: Outcome, afterwards: (@MainActor () -> Void)? = nil
    ) {
        stage = .confirming
        notice = nil
        onChange?()

        let presence = self.presence
        // One system dialog at a time. A check started for a request that
        // has since been answered may still be on its way out; its result
        // counts for nothing, and this one waits its turn.
        let earlier = presenceCheck
        presenceCheck = Task { [weak self] in
            await earlier?.value
            guard let self, self.isConfirming(pending.id) else { return }
            do {
                try await presence.confirm(reason: reason)
            } catch {
                self.presenceFailed(for: pending.id, message: CredValetError.wrap(error).message)
                return
            }
            // Refused or timed out while the system's dialog was up: the
            // confirmation arrives for a request that no longer exists.
            guard self.isConfirming(pending.id) else { return }
            self.resolve(pending.id, outcome)
            afterwards?()
        }
    }

    /// Refuses everything, now and from here on. Called when the app quits,
    /// so no client is left waiting for the daemon's own timeout.
    func shutDown() {
        isShutDown = true
        for id in Array(answers.keys) { resolve(id, .refused(ApprovalWording.quitting)) }
        presenceCheck?.cancel()
    }

    // MARK: Internals

    private func enqueue(_ id: UUID, _ content: Pending.Content, answer: Answer) {
        let pending = Pending(id: id, content: content, arrived: Date())
        answers[id] = answer

        let timeout = self.timeout
        deadlines[id] = Task { [weak self] in
            try? await Task.sleep(for: .seconds(timeout))
            guard !Task.isCancelled else { return }
            self?.resolve(id, .refused(ApprovalWording.unanswered))
        }

        if current == nil {
            present(pending)
        } else {
            waiting.append(pending)
        }
        onChange?()
    }

    private func present(_ pending: Pending) {
        current = pending
        stage = .asking
        notice = nil
    }

    private func isConfirming(_ id: UUID) -> Bool {
        current?.id == id && stage == .confirming
    }

    private func presenceFailed(for id: UUID, message: String) {
        guard isConfirming(id), let current else { return }
        var storing = false
        if case .secret = current.content { storing = true }
        stage = .asking
        notice = ApprovalWording.presenceFailure(message, storing: storing)
        onChange?()
    }

    /// Gives a request its one answer and moves the queue on.
    private func resolve(_ id: UUID, _ outcome: Outcome) {
        guard let answer = answers.removeValue(forKey: id) else { return }
        deadlines.removeValue(forKey: id)?.cancel()

        switch answer {
        case .decision(let continuation):
            switch outcome {
            case .approved(let remember): continuation.resume(returning: .approved(remember: remember))
            case .refused(let reason): continuation.resume(returning: .denied(reason: reason))
            case .value: continuation.resume(returning: .denied(reason: ApprovalWording.declined))
            }
        case .secret(let continuation):
            if case .value(let data) = outcome {
                continuation.resume(returning: data)
            } else {
                continuation.resume(returning: nil)
            }
        }

        if current?.id == id {
            if stage == .confirming {
                // Answered while the system was still asking, by a timeout
                // or a refusal. Its dialog now decides nothing: take it
                // down. When the check itself brought the answer, this
                // cancels a task that is about to end anyway.
                presenceCheck?.cancel()
            }
            current = nil
            stage = .asking
            notice = nil
            if !waiting.isEmpty { present(waiting.removeFirst()) }
        } else {
            waiting.removeAll { $0.id == id }
        }
        onChange?()
    }
}

/// The daemon's way to reach a person, when the daemon runs in the app.
struct AppApprover: Approver {
    let name = "app"
    let center: ApprovalCenter
    var confirmsPresence: Bool { center.confirmsPresence }
    /// Receives one line when a request arrives and one when it is
    /// answered. Never the action text, which a client wrote.
    var log: @Sendable (String) -> Void = { _ in }

    func decide(_ request: ApprovalRequest) async -> ApprovalDecision {
        let summary = "\(request.kind.rawValue) by \(Shown.line(request.requester.summary, limit: 80))"
            + (request.records.isEmpty ? "" : " for \(ApprovalWording.recordList(request.records, limit: 5))")
        log("approval asked: \(summary)")
        let decision = await center.decide(request)
        // The daemon took the request back, and nobody answered it.
        guard !Task.isCancelled else {
            log("approval withdrawn: \(summary)")
            return decision
        }
        switch decision {
        case .approved(let remember):
            log("approval answered: approved\(remember ? ", remembered" : "") (\(summary))")
        case .denied(let reason):
            log("approval answered: denied, \(reason) (\(summary))")
        }
        return decision
    }

    func promptForSecret(_ prompt: SecretPrompt) async -> Data? {
        let summary = "'\(prompt.field)' of \(prompt.ref.path) by \(Shown.line(prompt.requester.summary, limit: 80))"
        log("value asked: \(summary)")
        let value = await center.promptForSecret(prompt)
        guard !Task.isCancelled else {
            log("value prompt withdrawn: \(summary)")
            return nil
        }
        log("value \(value == nil ? "not entered" : "entered"): \(summary)")
        return value
    }
}
