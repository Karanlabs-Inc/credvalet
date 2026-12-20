import Foundation

/// What the proxy knows about the client connection a request arrived on.
public struct ProxyConnection: Sendable {
    /// Password of the `Proxy-Authorization` header, which identifies the
    /// `credvalet run` session. Nil if absent.
    ///
    /// For a `CONNECT` tunnel this is read once, from the `CONNECT` request,
    /// and applies to every request inside the tunnel. For a plain `http://`
    /// request it is read from that request. The user name is ignored.
    public let sessionToken: String?

    public init(sessionToken: String?) {
        self.sessionToken = sessionToken
    }
}

/// The head of a request the proxy is about to forward.
///
/// `scheme`, `host` and `port` describe where the request will be sent. They
/// come from the `CONNECT` target (or from the absolute URL of a plain
/// `http://` request) and cannot be changed by a policy: the proxy reads them
/// from its own record of the connection, never from a returned head.
public struct ProxyRequestHead: Sendable {
    /// Request method, for example `GET`.
    public var method: String
    /// `"https"` for an intercepted tunnel, `"http"` for a plain request.
    public let scheme: String
    /// Lowercased DNS name, or an IP address in its canonical text form
    /// (IPv6 without brackets).
    public let host: String
    public let port: Int
    /// Request target in origin-form, including the query.
    public var path: String
    /// Header fields in the order they were received. `Proxy-Authorization`
    /// and `Proxy-Connection` are never included.
    public var headers: [(name: String, value: String)]

    public init(
        method: String,
        scheme: String,
        host: String,
        port: Int,
        path: String,
        headers: [(name: String, value: String)]
    ) {
        self.method = method
        self.scheme = scheme
        self.host = host
        self.port = port
        self.path = path
        self.headers = headers
    }
}

/// Answer to a `CONNECT` request.
public enum ProxyConnectDecision: Sendable {
    /// Terminate TLS with a certificate from the proxy's authority and show
    /// every request to ``ProxyPolicy/evaluate(_:connection:)``.
    case intercept
    /// Relay bytes in both directions without looking at them.
    case tunnel
    /// Refuse. `reason` is sent to the client as a plain-text body, so it must
    /// not contain anything secret. A status of 407 makes the proxy add a
    /// `Proxy-Authenticate` header.
    case deny(status: Int, reason: String)
}

/// A check the policy wants made on the origin connection of one request,
/// before the request is written to it.
///
/// It is for a destination whose name does not say who answers: a
/// plain-http port on the machine itself belongs to whichever program
/// holds it, on each loopback address separately. A policy that looked at
/// who holds it names the address it looked at, and is shown the
/// connection that came of it.
public struct ProxyOriginCheck: Sendable {
    /// The IP address the connection is made to, in place of looking up
    /// the request's host. The port stays the request's own, and so does
    /// the `Host` header.
    public let address: String
    /// Says what was checked. A connection that passed is used for a later
    /// request only if that request's verdict carries a check with the
    /// same identity.
    public let identity: String
    /// Called once the connection stands and before anything is written
    /// to it, with the address and the port it has on the proxy's side.
    /// False closes it unused, and the client gets `502`.
    ///
    /// Called on a thread of its own. It may wait.
    public let confirm: @Sendable (_ localAddress: [UInt8], _ localPort: Int) -> Bool

    public init(
        address: String, identity: String,
        confirm: @escaping @Sendable (_ localAddress: [UInt8], _ localPort: Int) -> Bool
    ) {
        self.address = address
        self.identity = identity
        self.confirm = confirm
    }
}

/// Answer to one intercepted request.
public enum ProxyRequestVerdict: Sendable {
    /// Forward this head. Byte strings in `redact` are removed from the
    /// response before it reaches the client.
    ///
    /// The proxy takes `method`, `path` and `headers` from the returned head.
    /// It keeps the destination, the `Host` header and the body framing
    /// (`Content-Length`, `Transfer-Encoding`) of the request it received.
    ///
    /// A WebSocket upgrade request (`Upgrade: websocket` with `Connection:
    /// upgrade`) is offered to the origin only if `redact` is empty and the
    /// returned head still carries both headers. If the origin agrees,
    /// ``ProxyPolicy/completed(_:status:connection:)`` is called with status
    /// 101 and the connection becomes a blind relay to that origin: nothing
    /// sent over it afterwards is evaluated or redacted. To refuse an
    /// upgrade, deny the request or remove the `Upgrade` header.
    ///
    /// With a `check`, the connection is made to the address the check
    /// names, and the request is written only after the check has seen
    /// the connection and agreed. See ``ProxyOriginCheck``.
    ///
    /// `found` is called when byte strings of `redact` have turned up in
    /// the response and been replaced, with their positions in `redact`.
    /// A service that sends back what it was sent is something a policy
    /// may want to know about, and the response alone no longer shows it.
    /// Each position is reported once for the request, the first time its
    /// byte string is found, and before the part of the response that
    /// held it is passed on: the rest of the response may still be on its
    /// way. A header value replaced as a whole because it could not be
    /// read reports nothing. Called on an I/O thread: it must return
    /// quickly and must not block.
    case forward(
        ProxyRequestHead, redact: [Data], check: ProxyOriginCheck? = nil,
        found: (@Sendable ([Int]) -> Void)? = nil)
    /// Refuse. `reason` is sent to the client as a plain-text body, so it must
    /// not contain anything secret.
    case deny(status: Int, reason: String)
}

/// Supplied by the daemon. Holds all knowledge of records and rules; the
/// proxy is mechanism only.
public protocol ProxyPolicy: Sendable {
    /// Called once for every `CONNECT`. `host` is validated and canonical (see
    /// ``ProxyRequestHead/host``).
    func decideConnect(host: String, port: Int, connection: ProxyConnection) async -> ProxyConnectDecision

    /// Called for every request inside an intercepted tunnel and for every
    /// plain `http://` request, before anything is sent to the origin. The
    /// task is cancelled if the client goes away while the policy is deciding.
    func evaluate(_ head: ProxyRequestHead, connection: ProxyConnection) async -> ProxyRequestVerdict

    /// Called exactly once for every call of `evaluate`, after `evaluate` has
    /// returned and the exchange is over, whatever the verdict was.
    ///
    /// `head` is the head that was passed to `evaluate`, not the rewritten
    /// one. `status` is the status code of the origin's final response, or
    /// nil if none was received: the request was denied, the origin could
    /// not be reached or its certificate not verified, a timeout ran out, or
    /// the client went away first.
    ///
    /// Requests the proxy refuses before it asks the policy (a malformed
    /// request, a `Host` header for another host) are not reported here.
    ///
    /// Called on an I/O thread: it must return quickly and must not block.
    /// The one exception is a verdict that `evaluate` returns after the
    /// proxy has been stopped: that request is completed, with a nil status,
    /// on the thread `evaluate` returned on.
    func completed(_ head: ProxyRequestHead, status: Int?, connection: ProxyConnection)
}
