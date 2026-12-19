import Foundation

/// Message numbers of the ssh-agent protocol
/// (draft-ietf-sshm-ssh-agent, formerly draft-miller-ssh-agent).
enum SSHAgentMessage {
    static let failure: UInt8 = 5
    static let requestIdentities: UInt8 = 11
    static let identitiesAnswer: UInt8 = 12
    static let signRequest: UInt8 = 13
    static let signResponse: UInt8 = 14
}

/// Bounds the server puts on what clients may make it hold and do.
struct SSHAgentLimits: Sendable {
    /// Largest message accepted or sent, counting the type byte and not the
    /// length prefix. OpenSSH uses the same 256 KiB on both sides.
    var maximumMessageLength = 256 * 1024

    /// Connections served at once. Further ones are closed as they arrive,
    /// so that a process opening sockets in a loop cannot use up the file
    /// descriptors of the daemon.
    var maximumClients = 64

    /// Requests handled for one connection before the others get a turn.
    var requestsPerTurn = 16

    /// Connections accepted before the others get a turn.
    var acceptsPerTurn = 16

    /// Bytes buffered per connection: one message of the largest size.
    var inputBufferLimit: Int { 4 + maximumMessageLength }
}

/// A request from a client, parsed from the body of one message.
enum SSHAgentRequest: Equatable {
    /// `SSH_AGENTC_REQUEST_IDENTITIES`
    case requestIdentities
    /// `SSH_AGENTC_SIGN_REQUEST`
    case sign(publicKeyBlob: Data, data: Data, flags: UInt32)
    /// Any other message type, extensions included. Answered with failure.
    case unsupported(type: UInt8)

    /// Parses a message body: the type byte and what follows it.
    ///
    /// - Throws: `SSHWireError` when a message of a known type is truncated
    ///   or has bytes left over.
    init(body: Data) throws {
        var reader = SSHWireReader(body)
        let type = try reader.readByte()
        switch type {
        case SSHAgentMessage.requestIdentities:
            try reader.expectEnd()
            self = .requestIdentities
        case SSHAgentMessage.signRequest:
            let publicKeyBlob = try reader.readString()
            let data = try reader.readString()
            let flags = try reader.readUInt32()
            try reader.expectEnd()
            guard !publicKeyBlob.isEmpty else {
                throw SSHWireError.truncated
            }
            self = .sign(publicKeyBlob: publicKeyBlob, data: data, flags: flags)
        default:
            self = .unsupported(type: type)
        }
    }
}

/// Replies, each as a complete message: length prefix, type byte, contents.
enum SSHAgentReply {
    /// `SSH_AGENT_FAILURE`. Says nothing about the reason.
    static let failure: [UInt8] = [0, 0, 0, 1, SSHAgentMessage.failure]

    /// `SSH_AGENT_IDENTITIES_ANSWER` listing `identities`. Each comment is
    /// sent as a single line.
    ///
    /// Clients refuse replies above their own message limit, and a partial
    /// list would hide keys without saying so. A list that does not fit is
    /// therefore answered with failure.
    static func identities(_ identities: [SSHAgentIdentity], maximumLength: Int) -> [UInt8] {
        // The size is added up before anything is copied, so that a backend
        // returning something huge costs nothing. Putting a comment on one
        // line never makes it longer, so this is an upper bound.
        var length = 1 + 4
        for identity in identities {
            let fields = [identity.publicKeyBlob.count, identity.comment.utf8.count]
            for field in fields {
                let (sum, overflow) = length.addingReportingOverflow(4 + field)
                guard !overflow, sum <= maximumLength else {
                    return failure
                }
                length = sum
            }
        }
        guard length <= maximumLength, let count = UInt32(exactly: identities.count) else {
            return failure
        }
        var body = SSHWireWriter()
        body.writeByte(SSHAgentMessage.identitiesAnswer)
        body.writeUInt32(count)
        for identity in identities {
            body.writeString(identity.publicKeyBlob)
            // One line, whatever the backend passed. `ssh-add -L` prints the
            // comment as it is, and its output is what `ssh-copy-id` appends
            // to authorized_keys: a line break in a comment would be a way
            // to add a key there.
            body.writeText(SSHKeyComment.singleLine(identity.comment))
        }
        guard let messageLength = UInt32(exactly: body.count) else {
            return failure
        }
        var writer = SSHWireWriter()
        writer.writeUInt32(messageLength)
        writer.writeBytes(body.bytes)
        return writer.bytes
    }

    /// `SSH_AGENT_SIGN_RESPONSE` carrying a signature blob, or failure when
    /// it would not fit in a message.
    static func signature(_ signature: Data, maximumLength: Int) -> [UInt8] {
        let (length, overflow) = signature.count.addingReportingOverflow(1 + 4)
        guard !overflow, length <= maximumLength, let messageLength = UInt32(exactly: length)
        else {
            return failure
        }
        var writer = SSHWireWriter()
        writer.writeUInt32(messageLength)
        writer.writeByte(SSHAgentMessage.signResponse)
        writer.writeString(signature)
        return writer.bytes
    }
}

/// Collects bytes from one connection and cuts them into messages.
///
/// A message is a `uint32` length followed by that many bytes, the first
/// of which is the message type.
struct SSHAgentFrameBuffer {
    enum Next: Equatable {
        /// The body of the next message: type byte and contents.
        case message(Data)
        /// More bytes are needed.
        case incomplete
        /// The announced length is zero or above the limit. The connection
        /// cannot be trusted to be in step any more and has to be dropped.
        case invalid
    }

    private var storage: [UInt8] = []
    /// Index of the first byte not handed out yet.
    private var head = 0

    /// Number of bytes held.
    var count: Int { storage.count - head }

    mutating func append(_ bytes: UnsafeRawBufferPointer) {
        // Consumed bytes are dropped here, in one go, and not after each
        // message: a peer that sends thousands of tiny messages in one
        // write must not make us move the rest of the buffer every time.
        if head == storage.count {
            storage.removeAll(keepingCapacity: true)
            head = 0
        } else if head >= 4096, head >= storage.count / 2 {
            storage.removeFirst(head)
            head = 0
        }
        storage.append(contentsOf: bytes)
    }

    /// Takes the next message off the buffer if it is complete.
    ///
    /// The length is judged as soon as its four bytes are there, before
    /// the message itself has arrived.
    mutating func next(maximumLength: Int) -> Next {
        guard count >= 4 else {
            return .incomplete
        }
        var announced: UInt32 = 0
        for offset in 0..<4 {
            announced = (announced << 8) | UInt32(storage[head + offset])
        }
        guard announced > 0, let length = Int(exactly: announced), length <= maximumLength else {
            return .invalid
        }
        guard count - 4 >= length else {
            return .incomplete
        }
        let start = head + 4
        let body = Data(storage[start..<start + length])
        head = start + length
        return .message(body)
    }
}
