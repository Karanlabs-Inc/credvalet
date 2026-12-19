import Foundation

/// A process that connected to the agent socket.
public struct SSHAgentPeer: Sendable {
    /// Process ID of the peer, as the kernel reported it when the
    /// connection was accepted (`LOCAL_PEERPID`). Nil if the kernel did not
    /// say, which happens when the peer has already gone away.
    ///
    /// Good for labelling a prompt or a log entry. A process ID can be
    /// reused after its process exits, so it is no proof of identity.
    public let processIdentifier: pid_t?

    /// The kernel's token for the peer, taken when the connection was
    /// accepted (`LOCAL_PEERTOKEN`). Unlike the process ID it is not given
    /// out again: it tells whether the process that connected is the one
    /// running under that ID now. A connection to the agent can stay open
    /// long after the program that made it has gone.
    public let auditToken: audit_token_t?

    /// Creates a peer. The server does this for every connection; the
    /// initializer is public so that a backend can be tested without one.
    public init(processIdentifier: pid_t?, auditToken: audit_token_t? = nil) {
        self.processIdentifier = processIdentifier
        self.auditToken = auditToken
    }
}

/// A key an agent offers to a client.
public struct SSHAgentIdentity: Sendable {
    /// The public key in SSH wire format.
    public let publicKeyBlob: Data
    /// The label shown next to the key, for example by `ssh-add -l`.
    ///
    /// The server lists it as a single line: line breaks and other control
    /// characters are sent as spaces.
    public let comment: String

    /// Creates an identity from a public key blob, such as
    /// `SSHPrivateKey.publicKeyBlob`, and a label.
    public init(publicKeyBlob: Data, comment: String) {
        self.publicKeyBlob = publicKeyBlob
        self.comment = comment
    }
}

/// Supplied by the daemon. Decides which keys a peer sees and performs
/// signatures after its own approval checks.
///
/// Both methods are called from a task of their own, one request at a time
/// per connection and any number of connections at once. They may take as
/// long as an approval takes: other clients are served meanwhile. If the
/// client disconnects or the server stops while a call is running, its task
/// is cancelled, so a prompt can be withdrawn with
/// `withTaskCancellationHandler`. The result of a cancelled call is dropped.
public protocol SSHAgentBackend: Sendable {
    /// The keys to list for `peer`.
    func identities(for peer: SSHAgentPeer) async -> [SSHAgentIdentity]

    /// Returns the SSH signature blob, or throws to refuse.
    ///
    /// The server passes on whatever key blob the client sent. It does not
    /// check that the key was listed to this peer; that is for the backend
    /// to decide. `SSHPrivateKey.signature(for:flags:)` produces the blob.
    ///
    /// Whatever is thrown, the client only learns that the agent refused.
    func sign(data: Data, publicKeyBlob: Data, flags: UInt32, peer: SSHAgentPeer) async throws -> Data
}
