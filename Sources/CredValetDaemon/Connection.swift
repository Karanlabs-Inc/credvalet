import Foundation
import CredValetCore

/// One client connection: reads requests, routes them, writes replies.
final class Connection {
    let descriptor: Int32
    let daemon: Daemon
    let requester: Requester

    init(descriptor: Int32, daemon: Daemon) {
        self.descriptor = descriptor
        self.daemon = daemon
        if let peer = ProcessInspector.peer(of: descriptor) {
            // By the token and not by the number alone: a connection can
            // wait to be accepted for longer than its process lives.
            requester = ProcessInspector.requester(
                for: peer.pid, token: peer.token, startedByDaemon: { daemon.commands.requester(for: $0) })
        } else {
            requester = Requester(label: "unknown", isAgent: true, processID: 0, rootProcessID: 0)
        }
    }

    func serve() {
        defer { close(descriptor) }
        // The socket file is owner-only, so this should always hold. It is
        // checked anyway: the vault belongs to one user.
        guard let peer = ProcessInspector.peer(of: descriptor), peer.uid == getuid() else { return }

        while true {
            let frame: (payload: Data, descriptors: [Int32])
            do {
                guard let received = try Wire.receive(on: descriptor) else { return }
                frame = received
            } catch {
                return
            }
            // Under way until the reply is written. `Daemon.stop` can
            // wait for that.
            daemon.requestsUnderWay.enter()
            // Whatever waits for a person on this thread can see whether
            // this client is still there, and stops waiting if it is not.
            let keepOpen = ClientLink.$current.withValue(ClientLink(socket: descriptor)) {
                handle(frame.payload, descriptors: frame.descriptors)
            }
            daemon.requestsUnderWay.leave()
            if !keepOpen { return }
        }
    }

    /// Routes one request. Returns false if the connection should close.
    private func handle(_ payload: Data, descriptors: [Int32]) -> Bool {
        let name: String
        do {
            name = try CredValetJSON.decode(RequestHeader.self, from: payload).op
        } catch {
            for descriptor in descriptors { close(descriptor) }
            send(ReplyEnvelope<Empty>(error: .invalid("malformed request")))
            return false
        }

        // Only `run` takes descriptors. Anything else that arrives with
        // some has them closed right away.
        if name != Run.name {
            for descriptor in descriptors { close(descriptor) }
        }

        switch name {
        case Status.name: respond(Status.self, payload) { _ in self.daemon.status(for: self.requester) }
        case Find.name: respond(Find.self, payload) { try self.daemon.find($0) }
        case Describe.name: respond(Describe.self, payload) { RecordInfo(try self.daemon.visibleRecord($0.ref)) }
        case ListGrants.name: respond(ListGrants.self, payload) { _ in .init(grants: self.daemon.state.activeGrantsForClients()) }
        case ReadAudit.name:
            respond(ReadAudit.self, payload) { request in
                let limit = min(max(request.limit ?? 50, 1), 10_000)
                return .init(entries: self.daemon.state.auditEntriesForClients(limit: limit, ref: request.ref?.path))
            }
        case VerifyAudit.name: respond(VerifyAudit.self, payload) { _ in self.daemon.state.verifyAuditForClients() }
        case ListRules.name: respond(ListRules.self, payload) { _ in .init(rules: self.daemon.state.read { $0.contents.settings.rules }) }
        case Add.name: respond(Add.self, payload) { try self.daemon.add($0, requester: self.requester) }
        case SetSecret.name: respond(SetSecret.self, payload) { try self.daemon.setSecret($0, requester: self.requester) }
        case ImportRecords.name: respond(ImportRecords.self, payload) { try self.daemon.importRecords($0, requester: self.requester) }
        case Edit.name: respond(Edit.self, payload) { try self.daemon.edit($0, requester: self.requester) }
        case Remove.name: respond(Remove.self, payload) { try self.daemon.remove($0, requester: self.requester) }
        case RevokeGrants.name:
            respond(RevokeGrants.self, payload) { request in
                let count = self.daemon.revokeApprovals(id: request.id)
                self.daemon.recordChange(requester: self.requester, operation: "revokeGrants", records: [], detail: "\(count) revoked")
                return .init(revoked: count)
            }
        case StartSession.name: respond(StartSession.self, payload) { try self.daemon.startSession($0, requester: self.requester) }
        case AddRule.name: respond(AddRule.self, payload) { try self.daemon.addRule($0, requester: self.requester) }
        case RemoveRule.name: respond(RemoveRule.self, payload) { try self.daemon.removeRule($0, requester: self.requester) }
        case Check.name: respond(Check.self, payload) { try self.daemon.check($0, requester: self.requester) }
        case SSHInfo.name: respond(SSHInfo.self, payload) { try self.daemon.sshInfo($0) }
        case HTTPCall.name: respond(HTTPCall.self, payload) { try HTTPBroker(daemon: self.daemon).perform($0, requester: self.requester) }
        case Run.name:
            runCommand(payload, descriptors: descriptors)
            // A command owns its connection. When it ends, so does the
            // connection.
            return false
        default:
            send(ReplyEnvelope<Empty>(error: .invalid("unknown operation '\(name)'")))
        }
        return true
    }

    private func respond<Op: Request>(_ type: Op.Type, _ payload: Data, _ body: (Op) throws -> Op.Reply) {
        let request: Op
        do {
            request = try CredValetJSON.decode(RequestEnvelope<Op>.self, from: payload).args
        } catch {
            send(ReplyEnvelope<Op.Reply>(error: .invalid("malformed '\(Op.name)' request: \(Self.describe(error))")))
            return
        }
        do {
            send(ReplyEnvelope(result: try body(request)))
        } catch {
            send(ReplyEnvelope<Op.Reply>(error: CredValetError.wrap(error)))
        }
    }

    private func runCommand(_ payload: Data, descriptors: [Int32]) {
        let request: Run
        do {
            request = try CredValetJSON.decode(RequestEnvelope<Run>.self, from: payload).args
        } catch {
            for descriptor in descriptors { close(descriptor) }
            send(ReplyEnvelope<Run.Reply>(error: .invalid("malformed 'run' request: \(Self.describe(error))")))
            return
        }
        do {
            let broker = RunBroker(daemon: daemon, connection: self)
            let reply = try broker.run(request, descriptors: descriptors, requester: requester)
            send(ReplyEnvelope(result: reply))
        } catch {
            send(ReplyEnvelope<Run.Reply>(error: CredValetError.wrap(error)))
        }
    }

    func send<Result: Codable>(_ reply: ReplyEnvelope<Result>) {
        guard let data = try? CredValetJSON.encode(reply) else { return }
        try? Wire.send(data, on: descriptor)
    }

    /// A decoding error, without echoing the request back.
    private static func describe(_ error: Error) -> String {
        switch error {
        case DecodingError.keyNotFound(let key, _): return "missing '\(key.stringValue)'"
        case DecodingError.typeMismatch(_, let context), DecodingError.valueNotFound(_, let context):
            return "wrong type at '\(context.codingPath.map(\.stringValue).joined(separator: "."))'"
        case DecodingError.dataCorrupted(let context): return context.debugDescription
        default: return "not understood"
        }
    }
}
