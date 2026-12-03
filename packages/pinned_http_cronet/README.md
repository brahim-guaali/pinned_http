# pinned_http_cronet

> **You probably don't need this package.** Android's Network Security Config `<pin-set>` pins `cronet_http` with no package: on an Android 13 emulator with an intercepting proxy's CA in the system store, a plain `CronetClient` was blocked by a `<pin-set>` alone (`tool/native_config.sh`, results in the main README). This add-on only adds pins chosen at run time and the same Dart pin list as `pinned_http`. It is not published, and needs a `cronet_http` release with `publicKeyPins` ([dart-lang/http#2143](https://github.com/dart-lang/http/pull/2143)).

Cronet for [`pinned_http`](https://pub.dev/packages/pinned_http) on Android: the same SPKI pins, enforced inside Cronet's own TLS stack, with HTTP/2 and HTTP/3 (QUIC).

It is a separate package because `cronet_http` is a Flutter plugin: depending on it would make `pinned_http` itself need Flutter, and its pure-Dart users (servers, CLIs, `dart pub global activate`) would lose it.

```dart
import 'package:pinned_http_cronet/pinned_http_cronet.dart';

WidgetsFlutterBinding.ensureInitialized(); // cronet_http needs it
final client = cronetPinnedClient(
  pins: {
    'api.example.com': [
      'sha256/FgTQKWduJzm+EU9DWM6ND0SAfAZX/4FkKyqoM34Nqzw=', // current key
      'sha256/Az4eIYs4b+DZ4hAyx128UVuxLxXXrmj1BlF+135CQLY=', // backup key
    ],
  },
  onProtocol: (r) => log('${r.protocol} via ${r.stack.name}'),
  onFallback: (e) => log('Cronet unavailable, using dart:io: $e'),
);
```

It returns a `PinnedClient`. On iOS, macOS and desktop it is exactly `PinnedClient(...)`.

## On Android

- **Engine:** `CronetEngine.build` with every pin, `enableHttp2: true`, and `enablePublicKeyPinningBypassForLocalTrustAnchors: false`: Cronet's default skips pins for chains that end at a user-installed CA, which matters when the app trusts user CAs (Android 7 and later don't, by default).
- **HTTP/3:** with `preferHttp3` (the default), `enableQuic: true` and a QUIC hint `(host, 443, 443)` for every exact pinned host, so the first request can already go over h3.
- **Pin mapping:** an exact host pins that host only. `*.example.com` becomes `example.com` with `includeSubdomains: true`, which is stricter than `pinned_http` (the apex and deeper names are pinned too). If both `example.com` and `*.example.com` are pinned, they must carry the same pins (Cronet gets one entry for both); different pins throw an `ArgumentError`. Pins expire at `expires` when it is given, or ten years ahead.
- **Failures:** Cronet's `ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN` (net error -150) becomes a `PinMismatchException` with empty `presentedPins`: Cronet does not report the keys it saw. `onPinCheck` is never called on Cronet.
- **Redirects:** followed in Dart, hop by hop, with `pinned_http`'s rules (`GET` and `HEAD` follow every redirect, other methods only a `303`, as a `GET`), so a redirect to `http://` on a pinned host is refused before anything is sent.
- **Options of `PinnedClient` not available here:** `reportOnly`, `pinOnly`, `extraRootCertificates` and `connectionTimeout`. Cronet enforces the pins inside its own TLS stack and reports no checks (`onPinCheck` is never called), so none of them can apply; the dart:io fallback is built without them too.
- **Protocol:** `onProtocol` gets Cronet's negotiated protocol per hop.
- **Proxy:** Cronet follows the system proxy; `findProxy` only applies after a fallback.

## Without Google Play Services (Huawei and others)

By default `cronet_http` loads Cronet from Google Play Services. Where it is missing, the engine cannot be built and `cronetPinnedClient` falls back to `pinned_http`'s dart:io path (HTTP/1.1, leaf key, still pinned). `onFallback` gets the reason once and `client.stack` is `PinStack.dartIo`.

To have Cronet everywhere, bundle it in the app (it adds a few MB per ABI):

```sh
flutter build apk --dart-define=cronetHttpNoPlay=true
```

## Status

Needs `CronetEngine.build(publicKeyPins:)`, which is not in a `cronet_http` release yet; until it is, `pubspec.yaml` overrides `cronet_http` with a local branch, and this package is not published.
