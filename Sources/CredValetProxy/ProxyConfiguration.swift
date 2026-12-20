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

    /// Seconds that connecting to an origin may take, TLS handshake
    /// included. Running out answers `504`. Zero or less leaves only the
    /// system's own connect timeout.
    public var connectTimeout: TimeInterval = 15

    /// Seconds an origin connection may stay silent in both directions.
    /// Running out answers `504` if no response has started, and cuts the
    /// connection otherwise. Generous by default because a non-streaming
    /// model call can think for minutes. Zero or less turns it off.
    public var originIdleTimeout: TimeInterval = 600

    /// Seconds a client connection may sit without a request, before the
    /// first one or between two, before the proxy closes it. Zero or less
    /// turns it off. There is deliberately no limit on how long the policy
    /// may take to decide: a decision can wait for a person.
    public var clientIdleTimeout: TimeInterval = 300

    /// Seconds a new connection has to send its first request. Any program
    /// on the machine can connect to the proxy's port, and a connection
    /// that says nothing costs a descriptor all the same, so this is much
    /// shorter than the wait between two requests. The shorter of the two
    /// applies. Zero or less leaves it to ``clientIdleTimeout``.
    public var firstRequestTimeout: TimeInterval = 30

    /// The most client connections held at once. One that arrives beyond
    /// that is closed at once. The proxy lives in a process that also
    /// keeps a vault and a log, and those must not run out of descriptors
    /// because somebody opened connections here. Zero or less turns the
    /// limit off.
    public var maximumClientConnections: Int = 256

    /// What a value is replaced with where the policy asked for it to be
    /// taken out of a response. A host that takes values out of other
    /// output as well sets its own marker here, so that whoever reads the
    /// output meets one marker and not two.
    public var redactionMarker: String = StreamRedactor.marker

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
    /// A request the policy was asked about is over. `status` is the status
    /// of the origin's response, nil if there was none (the policy denied
    /// the request, the origin could not be reached, the client left).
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
    /// A connection arrived while
    /// ``ProxyConfiguration/maximumClientConnections`` were open. It is
    /// closed, and nobody is told.
    case tooManyConnections
}
