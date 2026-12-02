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
* `PinStack.cronet`, used by the `pinned_http_cronet` add-on.
* `PinnedClient.stack`: which stack the client uses.
* `PinSet.byHost` and `package:pinned_http/stack.dart`
  (`pinnedClientFromStack`), for add-ons that enforce the pins in another
  stack.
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
