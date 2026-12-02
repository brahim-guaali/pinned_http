# pinned_http

Certificate pinning by public key (SPKI) for [`package:http`](https://pub.dev/packages/http), checked by the same HTTP stack that sends your requests.

```dart
import 'package:pinned_http/pinned_http.dart';

final client = PinnedClient(pins: {
  'api.example.com': [
    'sha256/FgTQKWduJzm+EU9DWM6ND0SAfAZX/4FkKyqoM34Nqzw=', // current key
    'sha256/Az4eIYs4b+DZ4hAyx128UVuxLxXXrmj1BlF+135CQLY=', // backup key, kept offline
  ],
});

final response = await client.get(Uri.parse('https://api.example.com/me'));
```

`PinnedClient` is an `http.Client`, so it drops in wherever you already use one, including packages that accept a client.

## Why

A TLS connection is trusted when its certificate chains to any of the ~150 certificate authorities the device trusts. Anyone who can add one more (a corporate proxy, a debugging proxy whose CA was installed, a compromised or coerced CA) can read and change your app's traffic. Pinning narrows "any trusted CA" down to "these specific keys".

Pinning in Flutter has had two problems:

- Packages that pin often open a **separate** connection to check the certificate, then send the request on another one. An attacker can let the check through and intercept the real request.
- Many hash the **whole certificate**, so every renewal (every 90 days with Let's Encrypt) breaks the app unless it ships a new pin first.

`pinned_http` checks the certificate of the connection that carries the request, and pins the **public key**, which survives renewals as long as the key is reused.

## How it works

| Platform | Stack | What is checked |
|---|---|---|
| iOS, macOS | `URLSession`, through [`cupertino_http`](https://pub.dev/packages/cupertino_http) ≥ 3.2.0 | The system's normal trust evaluation runs first (trust store, hostname, expiry). Then one certificate in the chain (leaf, intermediate or root) must have a pinned key. |
| Android, Linux, Windows | `dart:io` `HttpClient` | The leaf certificate's key must be pinned and the leaf must be within its validity dates. For pinned hosts no CA is consulted: the pin replaces CA trust. |
| Web | — | Not supported. Browsers do not let pages pin; `PinnedClient` throws `UnsupportedError`. |

Hosts that are not in `pins` get normal certificate validation, exactly as with a plain client.

On the dart:io path, the check runs for **every new TLS connection** (a reused keep-alive connection is not checked again, because it was checked when it opened). The pins are looked up by the host in the request URL; the name inside the certificate is not compared. Matching the key is what proves the server's identity: the TLS handshake fails unless the server holds the private key behind the pinned public key.

## Getting your pins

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

It also reads a PEM file: `dart run pinned_http:pins --file cert.pem`. The whole chain needs `openssl` on your `PATH`; without it you get the leaf only.

You can check a pin with openssl alone:

```sh
openssl x509 -in cert.pem -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | base64
```

## Backup pins (required)

Every host needs **at least two different pins**, and `PinSet` throws `ArgumentError` otherwise. If you pin one key and it is lost, leaked or rotated, every installed copy of your app stops talking to your server until users update, and some never do.

1. Pin the key your server uses today (the leaf).
2. Generate a second key pair now, store it offline, and pin its hash too. When you rotate, the server switches to the backup key and the next app release adds a new backup.

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out backup.key
openssl pkey -in backup.key -pubout -outform der | openssl dgst -sha256 -binary | base64
```

Make sure your server or CDN renews certificates **with the same key** (for example `certbot --reuse-key`), or pin the backup you will rotate to before you rotate.

Pinning an intermediate or root key works on iOS and macOS only; on Android the leaf must be pinned. Pin the leaf, plus a backup, on every platform.

## Handling failures

```dart
try {
  await client.get(url);
} on PinMismatchException catch (e) {
  // e.host, e.presentedPins: someone (or something) is in the middle,
  // or your server's key changed. Do not retry on another client.
}
```

`PinMismatchException` is an `http.ClientException`, so existing `catch` blocks keep working. To log every check (for metrics, or to compare pins before you enforce them):

```dart
PinnedClient(pins: pins, onPinCheck: (check) => log('$check'));
```

## What pinning does not protect against

Be honest with yourself about the threat model:

- **It stops network attackers**, including ones whose CA the device trusts: public Wi-Fi, a proxy with an installed CA, a mis-issued certificate.
- **It does not stop someone who controls the device.** On a rooted or jailbroken phone, tools like Frida can patch the check out of the running app in minutes. Pinning raises the cost of looking at your traffic; it is not a secret-keeping mechanism. Never put secrets in the app that you would not want users to read.
- **It does not replace normal TLS hygiene** on your server, and it does nothing on the web.

## Limits of v0.1

- Android uses `dart:io`, so HTTP/1.1 only. Pinning over Cronet (with HTTP/2 and HTTP/3) needs a public-key-pins API in `cronet_http`; that is the next step.
- On the dart:io path a redirect from a pinned host to an unpinned host fails (the pinned connection trusts no CA). Same-host redirects work.
- `findProxy` applies to the dart:io path only. `URLSession` uses the system proxy settings.
- No pin expiry dates and no report-only mode yet.

## Example

[`example/`](example) sends the same request through an unpinned client and a `PinnedClient` and shows both results. Run it with a proxy such as mitmproxy to watch one get intercepted and the other refuse.

## License

BSD-3-Clause.
