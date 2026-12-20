# CredValetProxy

A forward proxy for the commands started by `credvalet run`. A command gets a
placeholder instead of a secret, and environment variables that route its
traffic through this proxy. For the hosts a record is bound to, the proxy
opens the TLS connection, shows each request to a policy, and forwards it
with whatever the policy put in place of the placeholder. Everything else is
tunnelled without being opened.

The module is mechanism only. It knows nothing about records, rules or
approvals: the daemon supplies a `ProxyPolicy`. It does not import
`CredValetCore`.

## Using it

```swift
let authority = try CertificateAuthority(store: store)   // creates the CA on first use
let proxy = InterceptingProxy(authority: authority, policy: policy)
let port = try await proxy.start()                       // 127.0.0.1, port chosen by the system
// child environment: HTTPS_PROXY=http://credvalet:<session token>@127.0.0.1:<port>
//                    a CA bundle file containing authority.certificatePEM
try await proxy.stop()
```

The session token travels as the password of `Proxy-Authorization: Basic`.
The user name is ignored. The proxy does not judge the token; it hands it to
the policy, which may answer a `CONNECT` without one with status 407.

The authority is never added to a trust store. Only a program that was
pointed at `certificatePEM` accepts the proxy's certificates.

## The path of a request

1. **Listener** (`InterceptingProxy`). Binds a loopback address and refuses
   any other. Each connection starts with an HTTP/1.1 parser and a
   `ConnectHandler`.
2. **First request** (`ConnectHandler`). It decides what the connection
   becomes.
   - `CONNECT host:port`: the target is validated (`ProxyHost`,
     `ProxyTarget`), the token is read, and `decideConnect` is asked.
     - `.deny`: the status and reason are sent, and the connection is closed.
     - `.tunnel`: the target is dialled, `200` is sent, and two linked
       `TunnelHandler`s relay bytes. Nothing is parsed from here on.
     - `.intercept`: `200` is sent, the HTTP handlers are replaced by a TLS
       server handler with a leaf certificate for the host (ALPN `http/1.1`
       only), a new HTTP/1.1 parser and an `ExchangeHandler`.
   - Anything else is a plain `http://` request in absolute form. An
     `ExchangeHandler` in plain mode takes it and all that follow.
3. **Each request** (`ExchangeHandler`), one at a time per connection:
   1. The destination is fixed: for an intercepted connection it is the
      `CONNECT` target, for a plain request the authority of its URL. A
      `Host` header that names another host or port is answered with `400`.
   2. The body framing is checked: no body, one `Content-Length`, or exactly
      `Transfer-Encoding: chunked`. Anything else is answered with `400`.
   3. `evaluate` is called with a `ProxyRequestHead`. `Proxy-Authorization`
      and `Proxy-Connection` are not in it.
   4. `.deny`: the status and reason are sent. `.forward`: the head that goes
      to the origin is built from the returned head (see below).
   5. The origin connection of this client connection is opened, or reused
      if it is still there and nothing has gone wrong on it
      (`OriginConnection`). For `https` it carries SNI and the certificate
      is verified before a byte of the request leaves. If the verdict
      carries a check, the connection is made to the address the check
      names and shown to the check before the request is written (see
      "A check on the origin connection").
   6. Request and response bodies are relayed as they arrive. Each side is
      read only while the other can take more.
   7. If the verdict carries byte strings to redact, they are removed from
      the response head, body and trailers (`StreamRedactor`). The verdict's
      `found` is told which of them turned up.
   8. `completed` is called with the origin's status, or nil.
4. **After a WebSocket upgrade** the connection is no longer HTTP. See
   below.

## Rules that hold whatever the policy returns

- **Loopback only.** `start()` throws for an address that is not a literal
  in `127.0.0.0/8` or `::1`. Names, `localhost` included, are refused,
  because a name can resolve to anything.
- **A request goes where its connection goes.** `scheme`, `host` and `port`
  of the head a policy returns are ignored, and so is its `Host` header. The
  proxy uses its own record of the `CONNECT` target.
- **The origin's certificate is verified** against the system trust store
  with the host name (or the IP address for an IP target). There is no
  setting that turns this off. `ProxyConfiguration.additionalTrustRootsPEM`
  adds roots, for tests that run their own origin. A failed verification
  answers `502` and the request is not sent.
- **One well-formed request, or none.** From the returned head the proxy
  takes the method, the path and the header fields. It keeps the client's
  body framing: `Content-Length` and `Transfer-Encoding` of the returned
  head are ignored. A returned head with a line break or another control
  character in a value, a name that is not a token, a `CONNECT` method or a
  path that is not origin-form is not sent; the client gets `502`. What the
  origin receives is always serialised by the proxy from parsed parts, never
  copied from the client's bytes.
- **The proxy and its peers agree on where a message ends.** Names and
  values of the protocol are compared and cut byte by byte, with only A to Z
  folded and only space and tab trimmed. Swift's own text functions follow
  Unicode, where the Kelvin sign lowercases to `k` and a no-break space is
  white space, so they are not used for this. A response is passed on only
  if its `Transfer-Encoding` is a plain list with `chunked` at most once and
  last, and its `Content-Length` one plain number. The length goes out as
  the number the proxy read (`010` as `10`) and never next to a
  `Transfer-Encoding`. A body that was announced with a length, in either
  direction, is counted as it is relayed: if it comes out longer or shorter,
  the connections are cut instead.
- **Nothing is buffered or logged.** Bodies are relayed chunk by chunk with
  back-pressure. There is no log statement in the module. The optional
  `ProxyConfiguration.eventHandler` receives a host, a port and an outcome
  or status code, and nothing else.
- **Answers of the proxy say nothing about the request.** A `400`, `502` or
  `504` carries one of a few fixed sentences. Messages of underlying errors
  are never passed on.
- **One origin connection per client connection.** It is opened with the
  first forwarded request and kept while both sides allow it. Connections
  to origins are never shared between clients, so a response can never be
  delivered to a connection other than the one that sent the request.
- **`completed` follows every `evaluate`,** exactly once and after
  `evaluate` has returned, whatever the verdict. The status is the origin's,
  or nil if the origin never answered (denied, unreachable, certificate not
  verified, timed out, client gone).

## A check on the origin connection

A host name does not always say who answers. A plain-http port on the
machine itself belongs to whichever program holds it, on `127.0.0.1` and
on `::1` separately. A policy that has looked at who holds it returns its
verdict with a `ProxyOriginCheck`:

- `address`: the IP address to connect to. The proxy does not look the
  request's host up, so the connection cannot come out at the other of two
  addresses. The port and the `Host` header stay the request's own. An
  `address` that is not an IP address fails with `502`.
- `confirm`: called once the TCP connection stands and before anything of
  the request is written, with the address and port the connection has on
  the proxy's side. That is enough to find the socket on the other end and
  the process that holds it. It runs on a thread of its own and may wait.
  If it returns false, the connection is closed unused and the client gets
  `502` with a fixed sentence.
- `identity`: says what was checked. A kept connection is reused only for
  a request whose verdict carries a check with the same identity, and a
  connection that passed no check is not reused for a request that has
  one.

The time `confirm` takes counts against `connectTimeout`. With `https` the
TLS handshake has begun by the time `confirm` is called; the request has
not. The module does not know what the check looks at.

## Redaction

When a verdict lists byte strings in `redact`:

- The request is sent with `Accept-Encoding: identity` and without `TE`,
  `Range` and `If-Range`, so that the response arrives uncompressed and
  whole.
- Every occurrence in the response's header values, body and trailers is
  replaced by a marker: `[REDACTED]`, or the text set as
  `ProxyConfiguration.redactionMarker`. A header whose *name* contains a
  value is dropped. The body is searched as a stream: a value cut in two by
  a chunk or a read boundary is found, and only a tail that could be the
  beginning of a value is held back, so server-sent events are not delayed.
- A header value reaches the proxy as text, with whatever was not UTF-8 in
  it already replaced (see Limits). A byte string that is itself not UTF-8
  could no longer be found in such a value, so when one is listed, a header
  value that lost bytes is replaced as a whole. Bodies are searched as the
  bytes they are.
- The response is framed anew for the client (`Transfer-Encoding: chunked`),
  because its length changes.
- A response that arrives compressed all the same is not passed on: the
  client gets `502`.

A WebSocket upgrade is not offered to the origin while values have to be
redacted (see below).

A verdict can carry `found`, a function that is told what was taken out.
It gets positions in `redact`, each position at most once for a request,
the first time that byte string is replaced in the response's headers, body
or trailers. It is called before the part of the response that held the
value is passed on to the client, on an I/O thread, so it must be quick. A
header value that was replaced as a whole because it lost bytes names no
position: what stood in it is not known. The proxy does nothing else with
the fact. What an echoed secret means, and what follows from it, is the
policy's to decide: masking tells the client that the value was there, and
a client that wrote a guess into its request learns from the mask whether
the guess was right.

The proxy removes exactly the byte strings it is given. Other encodings of
a secret (URL-encoded, base64) are found only if the policy lists them. An
origin that wants to hand a secret back in a form nobody listed can do so;
redaction is protection against echoes, not against a hostile origin.

## WebSocket upgrades

A request that asks for an upgrade (`Upgrade: websocket` with `Connection:
upgrade`) is shown to the policy like any other. If the verdict is `.forward`
and the origin agrees with `101`, that answer goes to the client, `completed`
is called with status 101, and the HTTP handlers of both connections are
replaced by the same blind relay a tunnel uses. From then on the proxy passes
bytes between this client and this origin and looks at none of them: nothing
is evaluated, nothing is redacted, and no timeout applies.

So that this never happens behind the policy's back, the upgrade headers are
passed on only if all of these hold. Otherwise they are removed, the origin
answers over HTTP, and the client connection is closed after that answer.

- The verdict's `redact` is empty. Behind an upgrade the proxy could not
  redact, and it does not quietly give that up.
- The head the policy returned still has `Upgrade` and `Connection: upgrade`.
  A policy that does not want the upgrade removes either one, or denies.
- The protocol is `websocket` and nothing else. An upgrade to another HTTP
  version (`h2c`) would let a client send requests the policy never sees.
- The request has no body.

A `101` that was not asked for, or that does not name WebSocket, is answered
with `502`.

## What the proxy answers on its own

| Status | When |
| --- | --- |
| the policy's | `.deny`, for a `CONNECT` or a request. Outside 400…599 it becomes 403. With 407 a `Proxy-Authenticate: Basic realm="credvalet"` header is added. |
| 400 | A request that is not well-formed HTTP, a malformed `CONNECT` target, request target or framing, a second `Host` header, a `Host` header for another destination. The policy is not asked. |
| 502 | The origin cannot be reached, its certificate is not verified, the TLS handshake fails, it closes without answering, it sends something that is not HTTP or framing headers that parsers read in different ways, a response cannot be redacted, or the policy returned a head that cannot be sent. |
| 504 | Connecting (TLS handshake included) or waiting for the origin took longer than the configured timeouts. |
| 505 | An HTTP version other than 1.0 or 1.1. |

Once a response has started to reach the client and the origin fails, the
client connection is cut: that is the only way left to say that the response
is incomplete. A request that stops being HTTP after its head, in the middle
of a chunked body for instance, is not answered either: the connection is
closed, and the policy is told that the request completed without a status.

A response body that nothing but the end of the origin's connection
delimits (no `Content-Length`, not chunked) is passed on in chunks to an
HTTP/1.1 client, and the last-chunk is sent only if the origin closed in
good order: for `https`, with the closing message of TLS. If the connection
broke or was cut instead, the client connection is cut too. Without this a
body that someone on the path cut short would reach the client looking
complete. An HTTP/1.0 client cannot be told the difference.

The client connection is also cut, without an answer, when a kept origin
connection turns out to be dead (closed, reset, or ended without the
closing message of TLS) before anything of a response has arrived. The
client's own connection is a kept one too, so it sees what it would see
without a proxy and repeats the request if that is safe. The proxy never
repeats a request itself.

## Timeouts

`ProxyConfiguration` has three, in seconds, and zero turns each one off:
`connectTimeout` (15), `originIdleTimeout` (600) and `clientIdleTimeout`
(300). There is deliberately no limit on how long the policy may take: a
decision can wait for a person. If the client goes away meanwhile, or the
proxy is stopped, the task running `evaluate` or `decideConnect` is
cancelled. `stop()` does not wait for it: a verdict that comes later is not
carried out, and `completed` is called with a nil status all the same, since
the policy was asked.

## Limits

- HTTP/1.1 and 1.0 only, on both sides. HTTP/2 is never negotiated.
- WebSocket is the only protocol upgrade that is relayed, and only without
  redaction. A host that needs another one can be tunnelled.
- Requests on one connection are answered in order. A second request sent
  before the first response has ended waits for it.
- Trailers of a request are dropped, because the policy never sees them.
  Trailers of a response are passed on.
- A client must keep its sending direction open until its response has
  arrived. Inside a tunnel either direction may end first, once the proxy
  has answered the `CONNECT`.
- Header values are handled as UTF-8 text. A value in another encoding is
  forwarded with its invalid bytes replaced.
- The parsers are strict. Among other things, a request target must be
  ASCII: bytes outside it have to be percent-encoded, which `curl` does not
  do on its own. Such a request is answered with `400`.

## Files

| File | Holds |
| --- | --- |
| `ProxyPolicy.swift` | The contract with the daemon. |
| `ProxyConfiguration.swift` | Settings, diagnostic events, errors. |
| `InterceptingProxy.swift` | Listener, loopback check, TLS settings for origins. |
| `ConnectHandler.swift` | The first request of a connection: tunnel, intercept, deny or plain. |
| `ExchangeHandler.swift` | One request at a time: validation, verdict, relaying, failures. |
| `OriginConnection.swift` | The connection to an origin and the classification of its failures. |
| `TunnelHandler.swift` | The blind relay. |
| `StreamRedactor.swift` | Replacing byte strings in a stream. |
| `HTTPWire.swift` | Serialising requests and responses with explicit framing. |
| `ProxyHost.swift` | Validation of host names, addresses and `host:port`. |
| `CertificateAuthority.swift`, `CertificateAuthorityStore.swift` | The root, the leaves and where the root is kept. |

## Tests

`swift test --filter CredValetProxyTests`. They start origins on `127.0.0.1` with
certificates from a throwaway authority, drive the proxy with `/usr/bin/curl`
as a subprocess (and with a raw socket or `openssl s_client` where curl would
not send the bytes needed), and check certificates with `/usr/bin/openssl`.
They use made-up secrets and touch nothing outside the loopback interface
and a temporary directory.
