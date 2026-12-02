## 0.1.0-dev

Unreleased: needs the `cronet_http` release with
`CronetEngine.build(publicKeyPins:)`.

* `cronetPinnedClient`: a `PinnedClient` that sends through Cronet on
  Android, with the pins enforced by Cronet (whole chain, user-CA bypass
  off), HTTP/2 on, and QUIC with hints for pinned hosts when `preferHttp3`.
  Falls back to the dart:io path when Cronet cannot start, and reports it
  through `onFallback` and `PinnedClient.stack`.
