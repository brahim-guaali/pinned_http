# pinned_http

[![pub package](https://img.shields.io/pub/v/pinned_http.svg)](https://pub.dev/packages/pinned_http)
[![CI](https://github.com/brahim-guaali/pinned_http/actions/workflows/ci.yml/badge.svg)](https://github.com/brahim-guaali/pinned_http/actions/workflows/ci.yml)
[![Project page](https://img.shields.io/badge/site-project%20page-0a7)](https://brahim-guaali.github.io/pinned_http/)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

Your app talks only to servers that hold the keys you pinned, even when a certificate authority the device trusts vouches for someone else.

![An unpinned client leaks the bearer token to a proxy; PinnedClient is blocked](https://raw.githubusercontent.com/brahim-guaali/pinned_http/main/docs/diagrams/before-after.svg)

`pinned_http` pins your server's **public key** for [`package:http`](https://pub.dev/packages/http) and checks it **on the connection that carries the request**, after the platform's normal certificate checks: `URLSession` on iOS and macOS, `dart:io` on Android, Linux and Windows.

> **Status: a proposal, not yet validated by others.** pinned_http has had five independent code reviews and runs on emulators, simulators and three phones, with raw logs in [the device matrix](docs/device-matrix.md). It has not had an outside security audit, nobody else has used it in an app yet, and one person maintains it. If you try it, tell me what broke or what was missing in [Discussions](https://github.com/brahim-guaali/pinned_http/discussions) or an issue. That feedback decides what it becomes.

## Do you need this?

Most apps should not pin. Google calls pinning ["not recommended for Android apps"](https://developer.android.com/privacy-and-security/security-ssl), and Apple says that ["in most cases, pinning is not necessary and should be avoided"](https://developer.apple.com/news/?id=g9ejcf8y): a pin you can't update can lock every installed copy of your app out of your server. Apple platforms also require [Certificate Transparency](https://support.apple.com/en-us/103214) for publicly trusted certificates, which exposes mis-issued ones. Pin when you must: [OWASP MASVS-NETWORK-2](https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-2/) asks for identity pinning on endpoints you control, and security audits of banking, health and payment apps check it.

Certificate Transparency does less on Android: the platform checks it only from Android 16, off by default until Android 17 ([Network Security Config](https://developer.android.com/privacy-and-security/security-config)), and `dart:io` does not check it at all. On the `dart:io` path a mis-issued certificate for your domain passes normal validation; a pin is what stops it.

If you pin, Google's advice is backup pins "and a sufficiently short expiration period". `PinnedClient` requires a backup pin for every host, takes an `expires` date, and has a `reportOnly` mode for rolling pins out ([Rolling out and expiry](#rolling-out-and-expiry)).

If you must pin, look at what your app actually sends requests with:

| Your HTTP client | Platform config that pins it | Do you need `pinned_http`? |
|---|---|---|
| `cronet_http` (Android) | Network Security Config [`<pin-set>`](https://developer.android.com/privacy-and-security/security-config#CertificatePinning) | No. Tested: with a `<pin-set>`, an intercepting proxy whose CA is in the **system** store is blocked; [see below](#tested-what-the-platform-configs-cover). |
| `ok_http` (Android) | Network Security Config `<pin-set>` | No: OkHttp uses the same platform trust manager (not tested here). |
| `cupertino_http`, and `dart:io` on iOS | [`NSPinnedDomains`](https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity/nspinneddomains) in `Info.plist` | No, if the pins can be fixed at build time. Tested: it blocked both `cupertino_http` and a plain `dart:io` `IOClient` ([see below](#tested-what-the-platform-configs-cover)). |
| **`dart:io`**: `package:http`'s default `IOClient`, dio's default adapter, on Android, Linux and Windows | **None.** Network Security Config does not reach `dart:io` ([flutter#96722](https://github.com/flutter/flutter/issues/96722); tested below), and there is no SPKI pinning in `SecurityContext` ([dart-lang/sdk#35981](https://github.com/dart-lang/sdk/issues/35981), open since 2019) | **Yes**, or move the app's requests to `cronet_http` with a `<pin-set>`. This is the gap `pinned_http` fills: pinning while staying on `dart:io`. |

dio is not covered: it sends through its own adapters, not an `http.Client`. dio's own `validateCertificate` runs after the request has been sent ([cfug/dio#2418](https://github.com/cfug/dio/issues/2418)). `native_dio_adapter` routes dio through `cronet_http` and `cupertino_http`, so the platform configs above apply to it.

If you control the server's certificate authority, there is one more option without any package: a `SecurityContext(withTrustedRoots: false)` that trusts only your own CA's root. dart:io then still checks the chain, the host name and the dates, and no public CA can stand in. It pins the CA rather than the server's key.

`pinned_http` also helps when you want **one pin list in Dart for every platform**, reports of every check (`onPinCheck`), or pins you can change at run time (build a new `PinnedClient` from a config you fetch), which the XML and `Info.plist` configs can't do.

### Tested: what the platform configs cover

On an Android 13 emulator with mitmproxy's CA installed as a **system** CA (the case a user-installed CA can't reach: Android 7+ ignores user CAs unless the app opts in), plain clients, no `pinned_http`, `tool/native_config.sh` ([raw output](docs/device-matrix/android-33-google-system-ca-native-config.txt), with mitmproxy's own log):

| Network Security Config | `dart:io` `IOClient` through mitmproxy | `cronet_http` through mitmproxy | Both, direct |
|---|---|---|---|
| none | intercepted (200, token visible) | intercepted (200, token visible) | 200 |
| `<pin-set>` for the host | **intercepted** (200, token visible) | **blocked** (`ERR_CERT_AUTHORITY_INVALID`) | 200 |

On an iOS 27 simulator with mitmproxy's CA as a trusted root, the same plain clients ([raw output](docs/device-matrix/ios-27-native-config.txt)):

| `NSPinnedDomains` | `dart:io` `IOClient` through mitmproxy | `cupertino_http` through mitmproxy |
|---|---|---|
| none | intercepted (200) | intercepted (200) |
| the host pinned to other keys | **blocked** (`HandshakeException`) | **blocked** (`NSURLErrorDomain -1200`) |
| same app, a host not in `NSPinnedDomains` | 200 | 200 |

`dart:io` on iOS evaluates the chain with the system's trust evaluation, which applies `NSPinnedDomains`; on Android it uses its own BoringSSL and the system store, which the Network Security Config does not reach.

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

Use the `leaf` line. The `ca` lines are for reference only: the dart:io path checks the leaf, so a CA pin fails there. Better still, compute it from your own key file (see [Getting pins safely](#getting-pins-safely)).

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

Keys of the map are **host names only**: no scheme, no port. `*.example.com` covers exactly one level of subdomains (`a.example.com`): not `example.com` itself and not `a.b.example.com`, which get normal validation only. List each level you need. This is narrower than Android's `includeSubdomains` and iOS's `NSIncludesSubdomains`, which cover every level; the Cronet add-on maps a wildcard to Cronet's every-level form. IPv4 addresses are matched whatever way they are written (`127.1` is `127.0.0.1`). Internationalized names go in punycode (`xn--…`).

## Why

A TLS connection is trusted when its certificate chains to any certificate authority the device trusts. Pinning narrows "any trusted CA" down to "these keys", against a CA that issues a certificate for your domain by mistake or under pressure, and against an extra CA put in the system store (a managed device, a rooted test phone, malware with root). On iOS, a CA profile the user installs and trusts counts as a system CA too.

Pinning in Flutter has had three common weaknesses:

- **The check runs on a different connection.** Some packages open a separate connection to look at the certificate, then send the request on another. An attacker can let the check through and intercept the real request.
- **The whole certificate is hashed.** Every renewal (every 90 days with Let's Encrypt) breaks the app unless a new pin ships first.
- **The pin replaces normal validation.** The common `dart:io` recipe (`SecurityContext(withTrustedRoots: false)` and a `badCertificateCallback` that compares the key) drops the chain and host name checks. A leaked key then works for any host that pins it, from any server.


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
| Proxy | System settings | `findProxy` (environment variables by default; the Android system proxy is not read), parsed with `HttpClient`'s rules. The `CONNECT` tunnel is opened by `pinned_http` (30-second limit on the proxy's answer), so proxied connections get the same checks. A proxy that asks for credentials (`407`) fails the request; put them in the `findProxy` answer (`PROXY user:password@host:port`). |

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

The same applies when the device's own store is missing a root: Android 7.0 and 7.1 lack ISRG Root X1, which Let's Encrypt certificates chain to, so a pinned Let's Encrypt server fails normal validation there even with the right pin. Pass [ISRG Root X1](https://letsencrypt.org/certs/isrgrootx1.pem) in `extraRootCertificates` (tested on Android 7.0, [device matrix](docs/device-matrix.md)).

For a self-signed server, `pinOnly: true` accepts a pinned leaf key **instead of** normal validation: only the key and the dates are checked, not the host name or a chain. Your keys, including the offline backup, then become as sensitive as a certificate authority's. Both settings apply to the dart:io path; on iOS and macOS the system's validation always runs.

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

## Rolling out and expiry

**Report first.** `reportOnly: true` runs every check and reports it through `onPinCheck`, but lets mismatches through (normal validation still applies). Ship it, count the mismatches by network and country, then enforce.

```dart
PinnedClient(
  pins: pins,
  reportOnly: true,
  onPinCheck: (c) {
    if (!c.matched || !c.trusted) analytics.log('pin', '$c');
  },
);
```

`PinCheck.trusted` is `false` when a pinned host's chain failed normal validation (an intercepting proxy whose CA the device does not trust, a broken certificate); that connection fails whatever the mode.

**Set an expiry.** `expires` is when the pins stop being enforced. From then on, checks still run and are reported with `PinCheck.expired`, a mismatch is let through, normal validation still applies, and plain `http://` to a pinned host stays refused. It caps how long a copy of the app that is never updated can be locked out by a lost key. It reads the device clock, so a clock set far ahead ends enforcement early: watch for `expired` reports in your logs. Not available with `pinOnly`. Pick a date a few months after your next planned release, and move it with each release.

```dart
PinnedClient(pins: pins, expires: DateTime.utc(2027, 9, 1));
```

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

`PinMismatchException` is an `http.ClientException`, so existing `catch` blocks keep working for pin mismatches. A pinned host whose certificate fails normal validation fails as it would without pinning: a `HandshakeException` on dart:io, an `http.ClientException` on iOS and macOS. `presentedPins` holds the checked keys: the whole chain on iOS and macOS, the leaf on dart:io.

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

**Counting checks.** `onPinCheck` runs once per new TLS connection on dart:io, and once per trust challenge on `URLSession`, which reuses its trust result across connections to the same host. Compare mismatch rates within one stack, not across stacks.

Exceptions thrown by `onProtocol` are ignored, like `onPinCheck`.

`URLSession` moves to h3 on its own when a server advertises it with an `Alt-Svc` header (on a later connection), and `HttpClient` speaks HTTP/1.1 only.

## Android with Cronet or OkHttp

Use Android's own Network Security Config `<pin-set>` with `cronet_http` or `ok_http`: it pins them with no package (see [the test above](#tested-what-the-platform-configs-cover)). Mind its limits: pins are fixed at build time, and Cronet checks Android's trust store before the pins, so on Android 7.0, which lacks the ISRG Root X1 that Let's Encrypt chains to, it fails even with the right pin ([device matrix](docs/device-matrix.md)). `PinnedClient` on `dart:io` is the alternative when you need run-time pins.

`PinnedClient.stack` tells which stack a client uses.

## What pinning does not protect against

- **It stops a network attacker whose certificate the device trusts**: a certificate mis-issued for your domain, or a CA added to the system store (a managed or rooted device; on iOS, a CA profile the user trusted). A plain attacker on public Wi-Fi is already stopped by normal validation, pinned or not.
- **It does not stop someone who controls the device.** On a rooted or jailbroken phone, hooking tools can patch the check out of the running app in minutes. Pinning raises the cost of looking at your traffic. **Never put secrets in the app that you would not want users to read.**
- It does not replace normal TLS hygiene on your server, and it does nothing on the web (see the FAQ).

## FAQ

**Does it work with dio?** Not directly: dio has its own adapters. `PinnedClient` is for `package:http` and anything that accepts an `http.Client`.

**What if my app sets `HttpOverrides`?** Requests to unpinned hosts go through your override as usual. Requests to pinned hosts always use the SDK's own `HttpClient`, so an override cannot drop the pin check. In Flutter widget tests, which block the network with an override, give the widget a fake `http.Client` instead of a `PinnedClient`.

**Does it support the web?** No, and nothing can: a page never sees the certificate, and browsers removed HTTP Public Key Pinning in 2018. `PinnedClient` throws `UnsupportedError` there, so a web build fails loudly instead of running unpinned. On Flutter web, use `package:http`'s `BrowserClient` behind a conditional import, and rely on what the browser enforces: normal validation, Certificate Transparency (Chrome and Safari require it), and HSTS on your domain (preloaded if you can).

**HTTP/2 and HTTP/3?** On iOS and macOS, `URLSession` uses them as usual (see [Which HTTP version was used](#which-http-version-was-used) to check). On Android, `PinnedClient` uses `dart:io` (HTTP/1.1); for HTTP/2 and HTTP/3, use `cronet_http` with a Network Security Config `<pin-set>` ([above](#android-with-cronet-or-okhttp)).

**Isn't this 20 lines of `dart:io`?** The well-known 20 lines (`SecurityContext(withTrustedRoots: false)` plus a key check in `badCertificateCallback`) turn normal validation off. Checking the key *after* normal validation, before the request is written, needs `HttpClient.connectionFactory`, and then `HttpClient`'s own proxy tunnel skips the check, so the tunnel has to be opened by hand. The rest is what the [tests](test/) cover: redirects that leave or enter a pinned host (dart:io's own redirect handling would skip the check, and credentials must be dropped), plain `http://` to a pinned host, at least one backup pin, wildcards, telling a pin mismatch from an expired certificate, and `package:http`'s conformance suite on both paths (bodyless-request cases skipped).

**How do I turn pinning off in debug builds?** Build a plain `http.Client` in debug and a `PinnedClient` in release. Don't ship a switch that turns pinning off.

**What happens behind a corporate proxy that inspects TLS?** Requests to pinned hosts fail with `PinMismatchException`. That is pinning doing its job; tell those users why.

**How do I test it?** Run [`example/`](example) with mitmproxy: the unpinned client is intercepted, `PinnedClient` is blocked. `tool/selftest.sh` runs the full check on a simulator, an emulator or a phone (`PROXY_ADDR` for a phone over `adb reverse`). Results from a Pixel 7 Pro (Android 17), a Galaxy S10+ (Android 11) and an iPhone 14 Pro Max are in the [device matrix](docs/device-matrix.md#physical-devices).

## Limits and roadmap

Found by independent reviews and the [device matrix](docs/device-matrix.md). Help is welcome on any of them.

- **No remote pin updates built in.** To change pins remotely, fetch your pin config (over a channel you trust), build a new `PinnedClient` and swap it in. `expires` caps the damage of a lost key in the meantime.
- **Settings a real app may need are not exposed yet:** connection limits and idle timeouts on dart:io, user agent, client certificates (mTLS), iOS background sessions. `connectionTimeout` limits how long a dart:io connection may take to open, and aborting a request (`AbortableRequest`) while its connection opens fails it at once. A TLS handshake already under way when either fires runs on in the background until the server answers or closes: dart:io gives no handle to stop it, as with a plain `HttpClient`. Set whole-request timeouts with `.timeout()`.
- **iOS runs the system trust check in the challenge callback**, on the Dart thread. Measure it on a device if you send many first requests at once.
- **What a mismatch reports differs by stack.** A certificate the system does not trust (a captive portal, a TLS-inspecting proxy whose CA is not installed) fails normal validation first on both stacks, with the platform's usual error. `PinMismatchException.presentedPins` holds the whole chain on iOS and the leaf on dart:io.
- **The CLI reads one certificate.** A server with both RSA and ECDSA certificates may show your app the other key: pin from your key files.
- **The dart:io path checks the leaf only:** `dart:io` gives no access to the rest of the chain.
- `findProxy` applies to the dart:io path only.
- No Flutter web: browsers give pages no access to certificates. `PinnedClient` throws `UnsupportedError` there.
- HarmonyOS NEXT is not Android and is not covered.

## Contributing

pinned_http is a proposal looking for feedback. Help is welcome, from a typo fix to a dio adapter.

- **Start here:** issues labelled [good first issue](https://github.com/brahim-guaali/pinned_http/labels/good%20first%20issue) are small and well described.
- **Bigger pieces:** [help wanted](https://github.com/brahim-guaali/pinned_http/labels/help%20wanted), such as a dio adapter and connection limits on dart:io.
- **Tried it?** Say what worked and what didn't in [Discussions](https://github.com/brahim-guaali/pinned_http/discussions), even if you decided not to use it. Reviews of the pin check itself are the most useful of all.

Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Security issues go privately through [SECURITY.md](SECURITY.md).

## Words used here

- **SPKI** (SubjectPublicKeyInfo): the public key inside a certificate, with its algorithm.
- **Pin:** `sha256/` followed by the base64 SHA-256 hash of an SPKI.
- **Leaf:** the server's own certificate, as opposed to the intermediate and root certificates that vouch for it.

## License

BSD-3-Clause. Security issues: see [SECURITY.md](SECURITY.md).
