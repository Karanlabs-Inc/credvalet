import Foundation

/// Settings of an ``InterceptingProxy``.
///
/// There is deliberately no setting that turns off verification of the
/// origin's certificate.
public struct ProxyConfiguration: Sendable {
    /// Address to listen on. Must be a loopback IP address literal
    /// (`127.0.0.0/8` or `::1`); ``InterceptingProxy/start()`` refuses anything
    /// else.
    public var listenAddress: String = "127.0.0.1"

    /// Port to listen on. Zero lets the system choose; `start()` returns the
    /// port that was bound.
    public var port: Int = 0

    /// Certificates, in PEM, that are trusted as roots for origin servers in
    /// addition to the system trust store. For tests that run their own
    /// origin; leave empty otherwise.
    public var additionalTrustRootsPEM: [String] = []

    /// How long connecting to an origin may take, TLS handshake included.
    /// Running out answers `504`.
    public var connectTimeout: TimeInterval = 15

    /// How long an origin connection may stay silent in both directions while
    /// a request is in flight. Running out answers `504` if no response has
    /// started, and cuts the connection otherwise. Generous by default
    /// because a non-streaming model call can think for minutes.
    public var originIdleTimeout: TimeInterval = 600

    /// How long a client connection may sit between two requests before the
    /// proxy closes it.
    public var clientIdleTimeout: TimeInterval = 300

    /// Receives connection-level events for diagnostics. Never called with
    /// request or response headers or bodies. Called on I/O threads; must
    /// return quickly.
    public var eventHandler: (@Sendable (ProxyEvent) -> Void)?

    public init() {}
}

/// A connection-level event, for diagnostics. Carries a host, a port and an
/// outcome, and nothing from a request or a response beyond its status code.
public enum ProxyEvent: Sendable, Equatable {
    /// A `CONNECT` was answered.
    case connect(host: String, port: Int, outcome: ConnectOutcome)
    /// A forwarded request finished. `status` is nil if the origin sent none.
    case request(host: String, port: Int, status: Int?)
    /// The proxy answered a request itself: a policy denial, a malformed
    /// request, or an origin failure.
    case rejected(host: String?, port: Int?, status: Int)

    public enum ConnectOutcome: Sendable, Equatable {
        case intercepted
        case tunnelled
        case denied(status: Int)
        case failed(status: Int)
    }
}

/// Errors thrown by ``InterceptingProxy``.
public enum ProxyError: Error, Sendable, Equatable {
    /// ``ProxyConfiguration/listenAddress`` is not a loopback IP address.
    case listenAddressNotLoopback(String)
    /// `start()` was called on a proxy that is running or was stopped.
    case alreadyStarted
    /// An entry of ``ProxyConfiguration/additionalTrustRootsPEM`` holds no
    /// certificate.
    case invalidTrustRoot
}
