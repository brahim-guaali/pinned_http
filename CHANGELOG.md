## 0.3.1

* Documentation only: the README states plainly that pinned_http is a
  proposal not yet validated by others, and lists results from three phones
  (Pixel 7 Pro on Android 17, Galaxy S10+ on Android 11, iPhone 14 Pro Max)
  next to the emulator and simulator runs.
* `tool/selftest.sh` takes `PROXY_ADDR`, for a phone reached over
  `adb reverse`.

## 0.3.0

**Breaking.** Migrating from 0.2:

1. **dart:io path (Android, Linux, Windows): normal certificate validation
   runs before the pin**: the system's trust store, the host name and the
   dates. A pinned server that fails it now fails with a
   `HandshakeException`: a self-signed or private-CA certificate, a URL by
   IP address or by a name the certificate does not cover, an old Android
   missing a root (Android 7.0 lacks ISRG Root X1, which Let's Encrypt
   chains to). Pass the root in `extraRootCertificates`, or set
   `pinOnly: true` to keep checking the key instead of validating.
2. **`reportOnly` does not soften step 1**: it lets pin mismatches through,
   never validation failures. To roll 0.3 out safely, ship it to a small
   group first and watch `onPinCheck` for reports with `trusted: false`.
3. **`onPinCheck` also fires for failed handshakes**, with `trusted: false`
   (and `matched` true when the key was right). Code that counted every
   report as a completed connection should check `trusted`.
4. **`preferHttp3` is removed from `PinnedClient`** (it had no effect on
   `URLSession` or dart:io); delete the argument. The Cronet add-on keeps
   its own.

```dart
// A server with a private CA, 0.3:
final client = PinnedClient(
  pins: {'api.internal.example': [current, backup]},
  extraRootCertificates: [privateRootPem],
  onPinCheck: (c) {
    if (!c.trusted) log('validation failed for ${c.host}');
  },
);
```

* iOS and macOS: a pinned host whose chain fails normal validation is
  failed by the package itself (`http.ClientException`), not handed back to
  the system, so an App Transport Security exception cannot let it through.
* A pinned IPv4 address matches however it is written (`127.1`,
  `0x7f000001`, `0177.0.0.1`), so another spelling cannot reach it unpinned.
* dart:io path: normal certificate validation (the system's trust store, the
  host name, the dates) runs first, then the leaf key must match a pin,
  checked on the same socket before the request is written. Proxies from
  `findProxy` are reached through a `CONNECT` tunnel opened by the package,
  so proxied connections get both checks. `findProxy` answers are parsed with
  `HttpClient`'s rules (IPv6 addresses in brackets, a malformed answer throws
  an `HttpException`); a proxy gets 30 seconds to answer `CONNECT`, and
  cancelling a request closes its tunnel.
* dart:io path: requests to pinned hosts use the SDK's own `HttpClient`,
  whatever `HttpOverrides` the app installed, so an override cannot drop the
  pin check; unpinned hosts keep using the override.
* dart:io path: aborting a request while its connection opens fails it at
  once with `RequestAbortedException` and cancels that connection.
* `PinCheck.matched` is about the key: with `pinOnly`, a pinned key on a
  certificate outside its dates reports `matched: true` and fails with a
  `HandshakeException`.
* In debug builds, a pinned host whose key matches but whose certificate
  fails normal validation logs a hint to use `pinOnly` or
  `extraRootCertificates`.
* `pinOnly`: accept a pinned leaf key instead of normal validation (key and
  dates only), for servers without a publicly trusted certificate. Checked
  on the same path as the default (once per connection, proxies through the
  package's tunnel), so each failed request gets its own error.
* `connectionTimeout` (dart:io path): how long opening a connection may take;
  for pinned hosts TCP, proxy tunnel and TLS handshake together, for
  unpinned hosts `HttpClient.connectionTimeout`.
* `pinOnly` with `reportOnly` or `expires` throws an `ArgumentError` on every
  platform.
* `extraRootCertificates`: PEM roots trusted on the dart:io path in addition
  to the system's, for a private CA.
* `expires` (`PinnedClient`, `PinSet`): when the pins stop being enforced.
  Checks still run and are reported (`PinCheck.expired`), mismatches are let
  through, normal validation still applies, and plain `http://` to a pinned
  host stays refused. Not with `pinOnly`.
* `reportOnly`: run and report every check, let mismatches through. Not with
  `pinOnly`.
* `PinCheck.trusted`: `false` when a pinned host's chain failed normal
  validation, reported on both paths with the leaf's key (on dart:io the
  handshake is completed, the leaf read, and the connection closed before
  anything is written).
* README: when not to pin, and when Android's Network Security Config or
  iOS `NSPinnedDomains` is enough, with the emulator and simulator tests
  (`tool/native_config.sh`).

## 0.2.0

The Cronet add-on (`pinned_http_cronet`, HTTP/2 and HTTP/3 on Android) is in
the repository and waits for a `cronet_http` release with `publicKeyPins`
(dart-lang/http#2143) before it is published.

* `onProtocol`: a `PinnedClient` callback called once per completed request
  with a `ProtocolReport` (URL, protocol normalised to `http/1.1`, `h2` or
  `h3`, and the stack). On iOS and macOS it comes from the URLSession task
  metrics; on dart:io it is always `http/1.1`, once per redirect hop.
  Exceptions it throws are ignored.
* `normalizeProtocol`, the mapping `onProtocol` uses (`h3-29` becomes `h3`;
  unknown names pass through).
* `preferHttp3` (default `true`): reserved for the Cronet path. It has no
  effect on URLSession, where `cupertino_http` gives no way to set
  `assumesHTTP3Capable` on its requests, nor on dart:io.
* `PinStack.cronet`, used by the `pinned_http_cronet` add-on.
* `PinnedClient.stack`: which stack the client uses.
* `PinSet.byHost` and `package:pinned_http/stack.dart`
  (`pinnedClientFromStack`), for add-ons that enforce the pins in another
  stack.
* dart:io path: request bodies are streamed instead of buffered (streamed
  uploads, 50 MB uploads in constant memory); the abort trigger of an
  `AbortableRequest` reaches the request; `POST` and other methods follow a
  `303` as a `GET`, like `HttpClient`; `Authorization`, `Cookie` and
  `Proxy-Authorization` are dropped on a cross-origin redirect; responses are
  `IOStreamedResponse`s with `url` and the caller's `request`, also with
  `onProtocol`.
* dart:io path: a certificate whose key is pinned but which is expired or not
  yet valid fails with a `HandshakeException`, not a `PinMismatchException`.
* `send` refusing plain http to a pinned host returns a failed `Future`
  instead of throwing synchronously.
* Tests: the official `http_client_conformance_tests` suite runs on the
  dart:io path (unpinned and, through a local TLS front, pinned) and on the
  URLSession path on macOS; use-case tests cover streaming, big bodies,
  redirects, abort, timeouts, error types, wildcards, rotation, isolates and
  200 concurrent requests. `tool/bench.dart` measures latency.
* Redirects on URLSession and Cronet are now followed by the package, hop by
  hop, with the dart:io rules (`sendFollowingRedirects`): a hop to `http://`
  on a pinned host is refused on iOS too, and `Authorization`, `Cookie` and
  `Proxy-Authorization` are dropped when a hop leaves the origin (Cronet
  forwarded them before).
* iOS and macOS: one `URLSession` per distinct set of pins and another for
  unpinned hosts, so no connection is reused across hosts with other pins; a
  pinned host whose challenge has no server trust fails closed.
* dart:io: only a TLS error can become a `PinMismatchException`; a timeout or
  reset on another request to the same host keeps its own error.
* Cronet: pinning `example.com` and `*.example.com` with different pins throws
  an `ArgumentError` (Cronet would merge them).
* Device matrix (`docs/device-matrix.md`): iOS 26 and 27 on iPhone and iPad,
  Android 7, 13 and 16, with and without Google Play, mitmproxy with a user
  and a system CA, HTTP/3 pinned on Cronet.
* A network test (`dart test -P network`, macOS) checks the URLSession path
  against a public host; it is skipped by default.

## 0.1.0

* First release.
* `PinnedClient`: an `http.Client` that pins SPKI SHA-256 hashes per host
  (exact or `*.example.com`), checked on the connection that carries the
  request: URLSession on iOS and macOS (through `cupertino_http`), `dart:io`
  on Android, Linux and Windows.
* Redirects are pin-checked hop by hop; plain `http://` to a pinned host is
  refused.
* `PinSet` validation: `sha256/<base64>` format, 32-byte hashes, ASCII host
  names, and at least two pins per host (current and backup key).
* `PinMismatchException` (a `ClientException`) and an `onPinCheck` callback
  that reports every check.
* `dart run pinned_http:pins <host>[:port]` and `--file cert.pem` print pins,
  with a warning when the chain is not trusted.
