# pinned_http

[![pub package](https://img.shields.io/pub/v/pinned_http.svg)](https://pub.dev/packages/pinned_http)
[![CI](https://github.com/brahim-guaali/pinned_http/actions/workflows/ci.yml/badge.svg)](https://github.com/brahim-guaali/pinned_http/actions/workflows/ci.yml)
[![Project page](https://img.shields.io/badge/site-project%20page-0a7)](https://brahim-guaali.github.io/pinned_http/)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

Your app's traffic stays between your app and your server, even on hotel Wi-Fi or behind a proxy whose certificate was installed on the phone.

![An unpinned client leaks the bearer token to a proxy; PinnedClient is blocked](https://raw.githubusercontent.com/brahim-guaali/pinned_http/main/docs/diagrams/before-after.svg)

`pinned_http` pins your server's **public key** for [`package:http`](https://pub.dev/packages/http) and checks it **on the connection that carries the request**: `URLSession` on iOS and macOS, `dart:io` on Android, Linux and Windows.

## Install

```sh
dart pub add pinned_http
```

Requires Dart 3.10 (Flutter 3.38) or later.

## Getting started

**1. Get your server's pin.** Run this from your app's folder:

```sh
dart run pinned_http:pins api.example.com
```

```text
Pins for api.example.com:443 (leaf first)

leaf  sha256/FgTQKWduJzm+EU9DWM6ND0SAfAZX/4FkKyqoM34Nqzw=
      CN=api.example.com  (expires 2027-02-27)
ca 1  sha256/s/tdAOmUzd8syaTuqfgGvFcn6DzA5Cmb+Vby1ST+U3Y=
      C=US, O=Let's Encrypt, CN=YE2
```

Use the `leaf` line. Better still, compute it from your own key file (see [Getting pins safely](#getting-pins-safely)).

**2. Make a backup key and get its pin.** Keep `backup.key` offline, somewhere safe.

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out backup.key
openssl pkey -in backup.key -pubout -outform der | openssl dgst -sha256 -binary | base64
```

**3. Pin both.**

```dart
import 'package:pinned_http/pinned_http.dart';

final client = PinnedClient(pins: {
  'api.example.com': [
    'sha256/FgTQKWduJzm+EU9DWM6ND0SAfAZX/4FkKyqoM34Nqzw=', // current key
    'sha256/Az4eIYs4b+DZ4hAyx128UVuxLxXXrmj1BlF+135CQLY=', // backup key
  ],
});

final response = await client.get(Uri.parse('https://api.example.com/me'));
```

`PinnedClient` is an `http.Client`, so it works wherever you already pass one, including packages that accept a client.

Keys of the map are **host names only**: no scheme, no port. `*.example.com` covers one level of subdomains (`a.example.com`) but not `example.com` itself; list both if you need both. Internationalized names go in punycode (`xn--…`).

## Why

A TLS connection is trusted when its certificate chains to any of the roughly 150 certificate authorities the device trusts. Anyone who can add one more can read and change your app's traffic: a debugging proxy whose CA was installed, a corporate proxy, a mis-issued certificate. Pinning narrows "any trusted CA" down to "these keys".

Pinning in Flutter has had two common weaknesses:

- **The check runs on a different connection.** Some packages open a separate connection to look at the certificate, then send the request on another. An attacker can let the check through and intercept the real request.
- **The whole certificate is hashed.** Every renewal (every 90 days with Let's Encrypt) breaks the app unless a new pin ships first.


![Check-then-send uses two connections and leaks; pinned_http checks the one that carries the request](https://raw.githubusercontent.com/brahim-guaali/pinned_http/main/docs/diagrams/separate-vs-same-connection.svg)

`pinned_http` checks the certificate of the connection that carries the request, and pins the **public key** (the SPKI, the part of the certificate that holds it). The key survives renewals as long as the server reuses it.

![Certificate to SubjectPublicKeyInfo to SHA-256 to a sha256/ pin; a renewal with the same key keeps the pin](https://raw.githubusercontent.com/brahim-guaali/pinned_http/main/docs/diagrams/what-gets-hashed.svg)


## How it works

![iOS: URLSession, system trust, then a pin anywhere in the chain. Android: dart:io, leaf key check](https://raw.githubusercontent.com/brahim-guaali/pinned_http/main/docs/diagrams/platform-paths.svg)


| | iOS, macOS | Android with [Cronet](#android-with-cronet) | Android (default, and fallback without Google Play), Linux, Windows |
|---|---|---|---|
| Stack | `URLSession` via [`cupertino_http`](https://pub.dev/packages/cupertino_http) ≥ 3.2.0 | Cronet via [`cronet_http`](https://pub.dev/packages/cronet_http) | `dart:io` `HttpClient` |
| Normal CA validation | Yes, first (trust store, hostname, expiry) | Yes, first | No, for pinned hosts: the pin replaces it |
| Which certificate must match | Any in the chain (leaf, intermediate or root) | Any in the chain | **The leaf only** |
| When the check runs | Each trust challenge (about once per session and host) | Every verified connection, inside Cronet | Every new TLS connection |
| Validity dates | Checked by the system | Checked by Cronet | Checked |
| HTTP versions | HTTP/1.1, HTTP/2, HTTP/3 | HTTP/1.1, HTTP/2, HTTP/3 | HTTP/1.1 |
| Cookies, cache | In memory, per session (ephemeral) | Cronet's, in memory | None |
| Proxy | System settings | System settings | `findProxy` (environment variables by default; the Android system proxy is not read) |

**Pin the leaf key** (plus its offline backup). It is the only pin all three stacks accept. An intermediate pin passes on iOS and Cronet but fails on the dart:io path, which is what Android devices without Google Play (Huawei) fall back to.

All stacks:

- Hosts that are not in `pins` get normal certificate validation, exactly as with a plain client.
- Plain `http://` requests to a pinned host are refused.
- Redirects are followed by the package, one hop at a time, with the same rules everywhere: `GET` and `HEAD` follow every redirect, other methods follow only `303` (as a `GET` without a body) and get other 3xx responses back. A hop to `http://` on a pinned host is refused, a hop into a pinned host is pin-checked even when it starts from an unpinned host, and `Authorization`, `Cookie` and `Proxy-Authorization` are dropped when a hop leaves the origin. Other custom credential headers (`X-Api-Key`) are not dropped.
- On iOS and macOS, each distinct set of pins gets its own `URLSession`, and unpinned hosts another one, so a connection checked for one host is never reused for a host with other pins.
- A failed check throws `PinMismatchException`. Other failures keep their usual type: DNS, refused or reset connections and timeouts, and on dart:io a certificate whose key is pinned but whose dates are wrong (a `HandshakeException`, as a plain client gives).

On the dart:io path, the certificate's name is not compared with the host. The pins are looked up by the host in the request URL, and a match proves the server's identity: the TLS handshake fails unless the server holds the private key behind the pinned public key. This does mean your keys, including the offline backup, are now as sensitive as a certificate authority's.

To run the dart:io path on a Mac (in tests, or to reproduce Android behavior), pass `forceDartIo: true`.

## Backup pins (required)

Every host needs at least **two different pins**. `PinnedClient` throws `ArgumentError` otherwise.

If you pin one key and it is lost, leaked or rotated, every installed copy of your app stops talking to your server until users update, and some never do.

**Rotating keys:**

![Key A live with backup B pinned; the server switches to B; the next release pins B and a new C](https://raw.githubusercontent.com/brahim-guaali/pinned_http/main/docs/diagrams/key-rotation.svg)

1. Today: the server uses key A; the app pins A and B (B kept offline).
2. Rotation: switch the server to key B. Apps already in users' hands keep working.
3. Next release: pin B and a new backup C. Keep the server on B until almost all users have updated.

Make sure your server or CDN renews certificates **with the same key** (for example `certbot --reuse-key`). If your CDN rotates keys on its own and you cannot control it, pinning the leaf will break your app; do not pin such hosts.

## Getting pins safely

The `pins` command trusts whatever server it reaches. It warns when this machine does not trust the chain (you may be behind an intercepting proxy), but the safest pins come from your own key files:

```sh
openssl x509 -in cert.pem -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | base64
```

`dart run pinned_http:pins --file cert.pem` does the same for every certificate in a PEM file.

The `ca` lines are for reference. An intermediate or root pin works on iOS and macOS only. Intermediates rotate without notice, and a root pin accepts every certificate that CA issues, to anyone.

## Handling failures

```dart
try {
  await client.get(url);
} on PinMismatchException catch (e) {
  // e.host, e.presentedPins
  // Tell the user the connection can't be verified (another network may
  // help), log it, and do NOT retry with an unpinned client.
}
```

`PinMismatchException` is an `http.ClientException`, so existing `catch` blocks keep working. `presentedPins` holds the checked keys: the whole chain on iOS and macOS, the leaf on dart:io.

To log every check (for metrics, or to compare pins before you rely on them):

```dart
PinnedClient(pins: pins, onPinCheck: (check) => log('$check'));
```

## Which HTTP version was used

`onProtocol` is called once per completed request with the protocol it used, normalised to `http/1.1`, `h2` or `h3` (a name the package does not know is passed through as is), and the stack that sent it:

```dart
PinnedClient(
  pins: pins,
  onProtocol: (r) => log('${r.url.host} ${r.protocol} via ${r.stack.name}'),
);
```

- **iOS and macOS:** the protocol `URLSession` reports in the request's metrics (the last transaction). Requests that fail before a response (a pin mismatch, for example) are not reported.
- **Cronet** ([`pinned_http_cronet`](#android-with-cronet)): the protocol Cronet negotiated (`h3`, `h2`, `http/1.1`, or `unknown` when Cronet reports none), once per redirect hop, when that hop's response body has been read.
- **dart:io:** always `http/1.1`, once per redirect hop, when that hop's response body has been read.

Exceptions thrown by `onProtocol` are ignored, like `onPinCheck`.

`preferHttp3` (default `true`) asks the stack to try HTTP/3 first for pinned hosts. **It only has an effect on Cronet** ([`pinned_http_cronet`](#android-with-cronet)), where it turns QUIC on and gives Cronet a QUIC hint for every exact pinned host, so even the first request can be h3. On iOS and macOS it does nothing: Apple's switch (`assumesHTTP3Capable`) is set per `URLRequest`, `cupertino_http` builds those requests itself without a way to change them, and `URLSessionConfiguration` has no HTTP/3 setting. `URLSession` still moves to h3 on its own when a server advertises it with an `Alt-Svc` header, on a later connection, not the one that received the header; until then it uses h2. On dart:io it does nothing either: `HttpClient` speaks HTTP/1.1 only.

## Android with Cronet

`PinnedClient` stays pure Dart, so it uses `dart:io` on Android (HTTP/1.1, leaf key). For Cronet, with HTTP/2 and HTTP/3, add the Flutter add-on [`pinned_http_cronet`](packages/pinned_http_cronet) and build the client with `cronetPinnedClient`, which takes the same arguments:

```dart
WidgetsFlutterBinding.ensureInitialized(); // cronet_http needs it
final client = cronetPinnedClient(
  pins: pins,
  onFallback: (e) => log('Cronet unavailable, using dart:io: $e'),
);
log('stack: ${client.stack.name}'); // cronet, or dartIo after a fallback
```

- Cronet checks the pins itself, against the whole verified chain (leaf, intermediate or root), with the bypass for user-installed CAs **off**, so an intercepting proxy whose CA the user installed is still stopped.
- `*.example.com` becomes `example.com` with subdomains in Cronet, which is **stricter**: the apex and deeper names are pinned too.
- A pin failure is a `PinMismatchException` with empty `presentedPins` (Cronet does not say which keys it saw), and `onPinCheck` is not called.
- Where Cronet cannot start (no Google Play Services, as on Huawei devices), the client falls back to the `dart:io` path, still pinned; `client.stack` says which one runs. To ship Cronet inside the app instead, build with `--dart-define=cronetHttpNoPlay=true` (embedded Cronet, a few MB per ABI).

`PinnedClient.stack` tells which stack a client uses on every platform.

## What pinning does not protect against

- **It stops network attackers**, including ones whose CA the device trusts: public Wi-Fi, a proxy with an installed CA, a mis-issued certificate.
- **It does not stop someone who controls the device.** On a rooted or jailbroken phone, hooking tools can patch the check out of the running app in minutes. Pinning raises the cost of looking at your traffic. **Never put secrets in the app that you would not want users to read.**
- It does not replace normal TLS hygiene on your server, and it does nothing on the web.

## FAQ

**Does it work with dio?** Not directly: dio has its own adapters. `PinnedClient` is for `package:http` and anything that accepts an `http.Client`.

**Does it support the web?** No. Browsers do not let pages pin; `PinnedClient` throws `UnsupportedError` there.

**HTTP/2 and HTTP/3?** On iOS and macOS, `URLSession` uses them as usual (see [Which HTTP version was used](#which-http-version-was-used) to check). On Android, `PinnedClient` uses `dart:io` (HTTP/1.1); [`pinned_http_cronet`](#android-with-cronet) adds Cronet, with HTTP/2 and HTTP/3.

**How do I turn pinning off in debug builds?** Build a plain `http.Client` in debug and a `PinnedClient` in release. Don't ship a switch that turns pinning off.

**What happens behind a corporate proxy that inspects TLS?** Requests to pinned hosts fail with `PinMismatchException`. That is pinning doing its job; tell those users why.

**How do I test it?** Run [`example/`](example) with mitmproxy: the unpinned client is intercepted, `PinnedClient` is blocked. `tool/selftest.sh` runs the full check on a simulator or emulator.

## Limits and roadmap

Found by two independent reviews (a production engineer and a security auditor) and the [device matrix](docs/device-matrix.md). Help is welcome on any of them.

- **No pin expiry, report-only mode or remote switch yet.** A pinned app depends on the server keeping its key (or rotating to the backup). To change pins remotely today, fetch your pin config, build a new `PinnedClient` and swap it in. Cronet pins are given a ten-year expiry.
- **Settings a real app may need are not exposed yet:** timeouts and connection limits on dart:io (no connect timeout: the operating system's applies), user agent, client certificates (mTLS), iOS background sessions. Set per-request timeouts with `.timeout()` meanwhile.
- **iOS runs the system trust check in the challenge callback**, on the Dart thread. Measure it on a device if you send many first requests at once.
- **Errors differ by stack.** On dart:io and Cronet a captive portal or TLS-inspecting proxy gives `PinMismatchException`; on iOS the system rejects it first with its usual error. Cronet does not report the keys it saw (`presentedPins` is empty, `onPinCheck` is not called).
- **The CLI reads one certificate.** A server with both RSA and ECDSA certificates may show your app the other key: pin from your key files.
- **Cronet** needs a `cronet_http` release with `publicKeyPins` ([dart-lang/http#2143](https://github.com/dart-lang/http/pull/2143)); until then `pinned_http_cronet` is unpublished. On Android 7.0, Cronet rejects chains its old trust store lacks before it checks pins (see the device matrix).
- `findProxy` applies to the dart:io path only.
- No Flutter web: browsers give pages no access to certificates. `PinnedClient` throws `UnsupportedError` there.
- HarmonyOS NEXT is not Android and is not covered.

## Contributing

pinned_http is young, and help is welcome, from a typo fix to the Cronet path.

- **Start here:** issues labelled [good first issue](https://github.com/brahim-guaali/pinned_http/labels/good%20first%20issue) are small and well described.
- **Bigger pieces:** [help wanted](https://github.com/brahim-guaali/pinned_http/labels/help%20wanted), such as pinning over Cronet (HTTP/2 and HTTP/3 on Android) and a report-only mode.
- **Using it in production?** Share how you rotate keys in [Discussions](https://github.com/brahim-guaali/pinned_http/discussions). Real setups decide what comes next.

Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Security issues go privately through [SECURITY.md](SECURITY.md).

## Words used here

- **SPKI** (SubjectPublicKeyInfo): the public key inside a certificate, with its algorithm.
- **Pin:** `sha256/` followed by the base64 SHA-256 hash of an SPKI.
- **Leaf:** the server's own certificate, as opposed to the intermediate and root certificates that vouch for it.

## License

BSD-3-Clause. Security issues: see [SECURITY.md](SECURITY.md).
