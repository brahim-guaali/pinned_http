## 0.2.0-dev

Unreleased.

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
<<<<<<< HEAD
* `PinStack.cronet`, used by the `pinned_http_cronet` add-on.
* `PinnedClient.stack`: which stack the client uses.
* `PinSet.byHost` and `package:pinned_http/stack.dart`
  (`pinnedClientFromStack`), for add-ons that enforce the pins in another
  stack.
=======
* `PinStack.cronet`, for the Cronet path to come.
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
>>>>>>> origin/main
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
