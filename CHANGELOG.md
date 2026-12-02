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
