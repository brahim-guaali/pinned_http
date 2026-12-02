# pinned_http

[![pub package](https://img.shields.io/pub/v/pinned_http.svg)](https://pub.dev/packages/pinned_http)
[![CI](https://github.com/brahim-guaali/pinned_http/actions/workflows/ci.yml/badge.svg)](https://github.com/brahim-guaali/pinned_http/actions/workflows/ci.yml)
[![Project page](https://img.shields.io/badge/site-project%20page-0a7)](https://brahim-guaali.github.io/pinned_http/)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

Your app talks only to servers that hold the keys you pinned, even when a certificate authority the device trusts vouches for someone else.

![An unpinned client leaks the bearer token to a proxy; PinnedClient is blocked](https://raw.githubusercontent.com/brahim-guaali/pinned_http/main/docs/diagrams/before-after.svg)

`pinned_http` pins your server's **public key** for [`package:http`](https://pub.dev/packages/http) and checks it **on the connection that carries the request**, after the platform's normal certificate checks: `URLSession` on iOS and macOS, `dart:io` on Android, Linux and Windows.

## Do you need this?

Most apps should not pin. Google and Apple both advise against it: normal validation, with [Certificate Transparency](https://developer.android.com/privacy-and-security/security-config) on Android and [required CT](https://support.apple.com/en-us/103214) on Apple platforms, already catches mis-issued certificates, and a pin you can't update can lock every installed copy of your app out of your server. Pin when you must: [OWASP MASVS-NETWORK-2](https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-2/) asks for identity pinning on endpoints you control, and security audits of banking, health and payment apps check it.

If you must pin, look at what your app actually sends requests with:

| Your HTTP client | Platform config that pins it | Do you need `pinned_http`? |
|---|---|---|
| `cronet_http` (Android) | Network Security Config [`<pin-set>`](https://developer.android.com/privacy-and-security/security-config#CertificatePinning) | No. Tested: with a `<pin-set>`, an intercepting proxy whose CA is in the **system** store is blocked; [see below](#tested-what-the-platform-configs-cover). |
| `ok_http` (Android) | Network Security Config `<pin-set>` | No: OkHttp uses the same platform trust manager (not tested here). |
| `cupertino_http` (iOS, macOS) | [`NSPinnedDomains`](https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity/nspinneddomains) in `Info.plist` | No, if the pins can be fixed at build time. |
| **`dart:io`**: `package:http`'s default `IOClient`, dio's default adapter, on Android, Linux and Windows | **None.** Network Security Config does not reach `dart:io` ([flutter#96722](https://github.com/flutter/flutter/issues/96722); tested below), and there is no SPKI pinning in `SecurityContext` ([dart-lang/sdk#35981](https://github.com/dart-lang/sdk/issues/35981), open since 2019) | **Yes.** This is the gap `pinned_http` fills. |

`pinned_http` also helps when you want **one pin list in Dart for every platform**, or pins you can change at run time (build a new `PinnedClient` from a config you fetch), which the XML and `Info.plist` configs can't do.

### Tested: what the platform configs cover

On an Android 13 emulator with mitmproxy's CA installed as a **system** CA (the case a user-installed CA can't reach: Android 7+ ignores user CAs unless the app opts in), plain clients, no `pinned_http`, `tool/native_config.sh`:

| Network Security Config | `dart:io` `IOClient` through mitmproxy | `cronet_http` through mitmproxy | Both, direct |
|---|---|---|---|
| none | intercepted (200, token visible) | intercepted (200, token visible) | 200 |
| `<pin-set>` for the host | **intercepted** (200, token visible) | **blocked** (`ERR_CERT_AUTHORITY_INVALID`) | 200 |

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

A TLS connection is trusted when its certificate chains to any of the roughly 150 certificate authorities the device trusts. Pinning narrows "any trusted CA" down to "these keys", against a CA that issues a certificate for your domain by mistake or under pressure, and against an extra CA put in the system store (a managed device, a rooted test phone, malware with root). On iOS, a CA profile the user installs and trusts counts as a system CA too.

Pinning in Flutter has had three common weaknesses:

- **The check runs on a different connection.** Some packages open a separate connection to look at the certificate, then send the request on another. An attacker can let the check through and intercept the real request.
- **The whole certificate is hashed.** Every renewal (every 90 days with Let's Encrypt) breaks the app unless a new pin ships first.
- **The pin replaces normal validation.** The common `dart:io` recipe (`SecurityContext(withTrustedRoots: false)` and a `badCertificateCallback` that compares the key) drops the chain, host name, Certificate Transparency and revocation checks. A leaked key then works for any host that pins it, from any server.


![Check-then-send uses two connections and leaks; pinned_http checks the one that carries the request](https://raw.githubusercontent.com/brahim-guaali/pinned_http/main/docs/diagrams/separate-vs-same-connection.svg)

`pinned_http` runs normal validation first, then checks the key of the certificate on the connection that carries the request, before the request is written to it. It pins the **public key** (the SPKI, the part of the certificate that holds it). The key survives renewals as long as the server reuses it.

![Certificate to SubjectPublicKeyInfo to SHA-256 to a sha256/ pin; a renewal with the same key keeps the pin](https://raw.githubusercontent.com/brahim-guaali/pinned_http/main/docs/diagrams/what-gets-hashed.svg)


## How it works

| | iOS, macOS | Android, Linux, Windows |
|---|---|---|
| Stack | `URLSession` via [`cupertino_http`](https://pub.dev/packages/cupertino_http) ≥ 3.2.0 | `dart:io` `HttpClient` |
| Normal validation (trust store, host name, dates) | Yes, first, by the system | Yes, first, by BoringSSL against the system store (plus `extraRootCertificates`); off only with `pinOnly` |
| Which certificate must match a pin | Any in the chain (leaf, intermediate or root) | **The leaf only** (`dart:io` exposes no chain) |
| When the pin is checked | Each trust challenge (about once per session and host) | Every new TLS connection, before the request is written |
| HTTP versions | HTTP/1.1, HTTP/2, HTTP/3 | HTTP/1.1 |
| Cookies, cache | In memory, per session (ephemeral) | None |
| Proxy | System settings | `findProxy` (environment variables by default; the Android system proxy is not read). The `CONNECT` tunnel is opened by `pinned_http`, so proxied connections get the same checks. |

**Pin the leaf key** (plus its offline backup). It is the only pin both stacks accept. An intermediate pin passes on iOS but fails on the dart:io path.

All stacks:

- Hosts that are not in `pins` get normal certificate validation, exactly as with a plain client.
- Plain `http://` requests to a pinned host are refused.
- Redirects are followed by the package, one hop at a time, with the same rules everywhere: `GET` and `HEAD` follow every redirect, other methods follow only `303` (as a `GET` without a body) and get other 3xx responses back. A hop to `http://` on a pinned host is refused, a hop into a pinned host is pin-checked even when it starts from an unpinned host, and `Authorization`, `Cookie` and `Proxy-Authorization` are dropped when a hop leaves the origin. Other custom credential headers (`X-Api-Key`) are not dropped.
- On iOS and macOS, each distinct set of pins gets its own `URLSession`, and unpinned hosts another one, so a connection checked for one host is never reused for a host with other pins.
- A failed check throws `PinMismatchException`. Other failures keep their usual type: DNS, refused or reset connections and timeouts, and on dart:io a certificate whose key is pinned but whose dates are wrong (a `HandshakeException`, as a plain client gives).

### Servers without a publicly trusted certificate

For a private CA, pass its certificate: the chain and host name are still checked, then the pin.

```dart
PinnedClient(pins: pins, extraRootCertificates: [privateCaPem]);
```

For a self-signed server, `pinOnly: true` accepts a pinned leaf key **instead of** normal validation: only the key and the dates are checked, not the host name, a chain, Certificate Transparency or revocation. Your keys, including the offline backup, then become as sensitive as a certificate authority's. Both settings apply to the dart:io path; on iOS and macOS the system's validation always runs.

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
- **dart:io:** always `http/1.1`, once per redirect hop, when that hop's response body has been read.

Exceptions thrown by `onProtocol` are ignored, like `onPinCheck`.

`preferHttp3` is for stack add-ons built on `package:pinned_http/stack.dart`; it has no effect on `URLSession` or `dart:io`. `URLSession` moves to h3 on its own when a server advertises it with an `Alt-Svc` header (on a later connection), and `HttpClient` speaks HTTP/1.1 only.

## Android with Cronet or OkHttp

Use Android's own Network Security Config `<pin-set>` with `cronet_http` or `ok_http`: it pins them with no package (see [the test above](#tested-what-the-platform-configs-cover)). Mind its limits: pins are fixed at build time, and Cronet checks Android's trust store before the pins, so on Android 7.0, which lacks the ISRG Root X1 that Let's Encrypt chains to, it fails even with the right pin ([device matrix](docs/device-matrix.md)). `PinnedClient` on `dart:io` is the alternative when you need run-time pins.

`PinnedClient.stack` tells which stack a client uses.

## What pinning does not protect against

- **It stops a network attacker whose certificate the device trusts**: a certificate mis-issued for your domain, or a CA added to the system store (a managed or rooted device; on iOS, a CA profile the user trusted). A plain attacker on public Wi-Fi is already stopped by normal validation, pinned or not.
- **It does not stop someone who controls the device.** On a rooted or jailbroken phone, hooking tools can patch the check out of the running app in minutes. Pinning raises the cost of looking at your traffic. **Never put secrets in the app that you would not want users to read.**
- It does not replace normal TLS hygiene on your server, and it does nothing on the web (see the FAQ).

## FAQ

**Does it work with dio?** Not directly: dio has its own adapters. `PinnedClient` is for `package:http` and anything that accepts an `http.Client`.

**Does it support the web?** No, and nothing can: a page never sees the certificate, and browsers removed HTTP Public Key Pinning in 2018. `PinnedClient` throws `UnsupportedError` there, so a web build fails loudly instead of running unpinned. On Flutter web, use `package:http`'s `BrowserClient` behind a conditional import, and rely on what the browser enforces: normal validation, Certificate Transparency (Chrome and Safari require it), and HSTS on your domain (preloaded if you can).

**HTTP/2 and HTTP/3?** On iOS and macOS, `URLSession` uses them as usual (see [Which HTTP version was used](#which-http-version-was-used) to check). On Android, `PinnedClient` uses `dart:io` (HTTP/1.1); for HTTP/2 and HTTP/3, use `cronet_http` with a Network Security Config `<pin-set>` ([above](#android-with-cronet-or-okhttp)).

**Isn't this 20 lines of `dart:io`?** The well-known 20 lines (`SecurityContext(withTrustedRoots: false)` plus a key check in `badCertificateCallback`) turn normal validation off. Checking the key *after* normal validation, before the request is written, needs `HttpClient.connectionFactory`, and then `HttpClient`'s own proxy tunnel skips the check, so the tunnel has to be opened by hand. The rest is what the [tests](test/) cover: redirects that leave or enter a pinned host (dart:io's own redirect handling would skip the check, and credentials must be dropped), plain `http://` to a pinned host, at least one backup pin, wildcards, telling a pin mismatch from an expired certificate, and the full `package:http` conformance suite.

**How do I turn pinning off in debug builds?** Build a plain `http.Client` in debug and a `PinnedClient` in release. Don't ship a switch that turns pinning off.

**What happens behind a corporate proxy that inspects TLS?** Requests to pinned hosts fail with `PinMismatchException`. That is pinning doing its job; tell those users why.

**How do I test it?** Run [`example/`](example) with mitmproxy: the unpinned client is intercepted, `PinnedClient` is blocked. `tool/selftest.sh` runs the full check on a simulator or emulator.

## Limits and roadmap

Found by two independent reviews (a production engineer and a security auditor) and the [device matrix](docs/device-matrix.md). Help is welcome on any of them.

- **No pin expiry, report-only mode or remote switch yet.** A pinned app depends on the server keeping its key (or rotating to the backup). To change pins remotely today, fetch your pin config, build a new `PinnedClient` and swap it in.
- **Settings a real app may need are not exposed yet:** timeouts and connection limits on dart:io (no connect timeout: the operating system's applies), user agent, client certificates (mTLS), iOS background sessions. Set per-request timeouts with `.timeout()` meanwhile.
- **iOS runs the system trust check in the challenge callback**, on the Dart thread. Measure it on a device if you send many first requests at once.
- **What a mismatch reports differs by stack.** A certificate the system does not trust (a captive portal, a TLS-inspecting proxy whose CA is not installed) fails normal validation first on both stacks, with the platform's usual error. `PinMismatchException.presentedPins` holds the whole chain on iOS and the leaf on dart:io.
- **The CLI reads one certificate.** A server with both RSA and ECDSA certificates may show your app the other key: pin from your key files.
- **The dart:io path checks the leaf only:** `dart:io` gives no access to the rest of the chain.
- `findProxy` applies to the dart:io path only.
- No Flutter web: browsers give pages no access to certificates. `PinnedClient` throws `UnsupportedError` there.
- HarmonyOS NEXT is not Android and is not covered.

## Contributing

pinned_http is young, and help is welcome, from a typo fix to a report-only mode.

- **Start here:** issues labelled [good first issue](https://github.com/brahim-guaali/pinned_http/labels/good%20first%20issue) are small and well described.
- **Bigger pieces:** [help wanted](https://github.com/brahim-guaali/pinned_http/labels/help%20wanted), such as pin expiry and a report-only mode.
- **Using it in production?** Share how you rotate keys in [Discussions](https://github.com/brahim-guaali/pinned_http/discussions). Real setups decide what comes next.

Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Security issues go privately through [SECURITY.md](SECURITY.md).

## Words used here

- **SPKI** (SubjectPublicKeyInfo): the public key inside a certificate, with its algorithm.
- **Pin:** `sha256/` followed by the base64 SHA-256 hash of an SPKI.
- **Leaf:** the server's own certificate, as opposed to the intermediate and root certificates that vouch for it.

## License

BSD-3-Clause. Security issues: see [SECURITY.md](SECURITY.md).
