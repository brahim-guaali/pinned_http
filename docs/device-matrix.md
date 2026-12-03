# Device matrix

Run on 2026-12-02 with `tool/selftest.sh`, one emulator or simulator at a time, against mitmproxy 12 (`--mode regular@8080 --mode reverse:https://httpbin.org@8443`). Raw output of each run is in [`device-matrix/`](device-matrix/).

**How the attacker's CA was trusted.** Android 7 and later ignore user-installed CAs unless the app opts in, and `dart:io` reads only the system store. So, except on the rooted Android 13 image (mitmproxy as a real **system** CA), the attack cases needed help: the unpinned `dart:io` client was given mitmproxy's CA in its own `SecurityContext`, and Cronet trusted the user store through the example's `debug-overrides`. Those rows show that pinning blocks a CA the app trusts; they do not show a release app trusting a user CA. On iOS, a trusted root in the simulator's keychain is what a CA profile the user installs and trusts becomes.

**Which dart:io behaviour.** Rows marked `pinOnly` ran with the pin standing in for normal validation. The row marked *default* ran the default dart:io path: normal validation against the system store, then the pin, with the proxy tunnel opened by the package. Only a CA in the **system** store can pass the first step, so the default path was run on the rooted Android 13 image, where mitmproxy is a system CA; there the attack cases fail on the pin (`PinMismatchException`), not on validation. The local TLS tests in `test/` cover the rest of the default path: a `CONNECT` proxy, an untrusted chain with the right key, a trusted chain with another key, a name the certificate does not cover.

## What each case does

| Case | What | Expected |
|---|---|---|
| 1a / 1c | Unpinned client through mitmproxy (reverse / CONNECT proxy), mitmproxy's CA trusted | PASS: the attack works without pinning |
| 1b / 1d | Same, with `httpbin.org` pinned | BLOCKED |
| 2a | Direct, the current leaf pin | PASS |
| 2b | Direct, only the backup slot matches (rotation) | PASS |
| 2c | Direct, no pin matches | BLOCKED |
| 2d | Only the intermediate CA pinned | dart:io BLOCKED (leaf only); URLSession and Cronet PASS (whole chain) |
| C1a / C1b | Cronet through mitmproxy, unpinned / pinned | PASS / BLOCKED |
| C2a–C2d | Cronet direct: current pin, backup, no match, intermediate | PASS, PASS, BLOCKED, PASS |
| C3 / C3b | Cronet to an HTTP/3 host (cloudflare-quic.com), right pin / no match | PASS over h3 / BLOCKED |

## Results

| Device | Stack | Attacker's CA | Result |
|---|---|---|---|
| iPhone 18 Pro, iOS 27.0 (simulator), 0.3.0 | URLSession | simulator keychain root | 6 / 6 ([raw](device-matrix/ios-27-iphone18pro-0.3.0.txt)) |
| iPhone 18 Pro, iOS 27.0 (simulator) | URLSession | simulator keychain root | 6 / 6 ([raw](device-matrix/ios-27-iphone18pro.txt)) |
| iPad Pro 11" (M5), iOS 27.0 | URLSession | simulator keychain root | 6 / 6 ([raw](device-matrix/ios-27-ipadpro11.txt)) |
| iPhone 17 Pro, iOS 26.0 | URLSession | simulator keychain root | 6 / 6 ([raw](device-matrix/ios-26-iphone17pro.txt)) |
| iPad Pro 11" (M5), iOS 26.0 | URLSession | simulator keychain root | 6 / 6 ([raw](device-matrix/ios-26-ipadpro11.txt)) |
| Android 16 (API 36), Google Play, 0.3.0 | dart:io (*default*) + Cronet (Play Services) | user CA: dart:io blocks it on normal validation, Cronet via `debug-overrides` | 16 / 16, h3 pinned ([raw](device-matrix/android-36-play-0.3.0-default.txt)) |
| Android 7.0 (API 24), no Google Play, 0.3.0 | dart:io (*default*) | added to the unpinned client | 6 / 8: the right pin fails normal validation, the system store lacks ISRG Root X1 ([raw](device-matrix/android-24-aosp-0.3.0-default.txt)); each failure is reported with `trusted: false` and the leaf's key, `matched: true` for the right pin ([raw](device-matrix/android-24-aosp-0.3.0-untrusted-leaf.txt)) |
| Android 7.0 (API 24), no Google Play, 0.3.0, ISRG Root X1 in `extraRootCertificates` | dart:io (*default*) | added to the unpinned client | 8 / 8 ([raw](device-matrix/android-24-aosp-0.3.0-isrg-root.txt)) |
| Android 16 (API 36), Google Play | dart:io (`pinOnly`) + Cronet (Play Services) | dart:io: added to the unpinned client; Cronet: user CA via `debug-overrides` | 16 / 16, h3 pinned ([raw](device-matrix/android-36-play.txt)) |
| Android 16 (API 36), no Google Play (as on Huawei) | dart:io (`pinOnly`); Cronet unavailable | added to the unpinned client | 8 / 8 ([raw](device-matrix/android-36-aosp.txt)) |
| Android 16 (API 36), no Google Play, Cronet bundled (`cronetHttpNoPlay=true`) | Cronet | user CA via `debug-overrides` | 16 / 16, h3 pinned (`h3, h3, h3`) ([raw](device-matrix/android-36-aosp-bundled-cronet.txt)) |
| Android 13 (API 33), Google APIs, rooted | dart:io (*default*) + Cronet | **system** CA | 16 / 16 ([raw](device-matrix/android-33-google-system-ca-default.txt)) |
| Android 13 (API 33), Google APIs, rooted | dart:io (`pinOnly`) + Cronet | **system** CA | 16 / 16 ([raw](device-matrix/android-33-google-system-ca.txt)) |
| Android 7.0 (API 24), no Google Play | dart:io (`pinOnly`) | added to the unpinned client | 8 / 8 ([raw](device-matrix/android-24-aosp.txt)) |
| Android 7.0 (API 24), Cronet bundled | Cronet | none | see below ([raw](device-matrix/android-24-aosp-bundled-cronet.txt)) |

### Android 7.0 with Cronet bundled

Cronet checks the OS trust store before the pins. Android 7.0 does not ship ISRG Root X1, which `httpbin.org` chains to, so every Cronet request to it fails with `ERR_CERT_AUTHORITY_INVALID` even with the right pin (the wrong pin is still refused). The default dart:io path validates against the same system store, so it needs that root too: pass it as `extraRootCertificates`. The `pinOnly` run passed all cases there because it consults no root. QUIC also did not come up on that emulator (`h2, h2, h2` to the h3 host).

### Physical devices

0.3.0, default settings, `tool/selftest.sh` (Android over USB with `PROXY_ADDR=127.0.0.1:8080` and `adb reverse`; iPhone from a release build, results read from the app's `tmp/selftest.txt`). The phones' own stores were left as they are: mitmproxy's CA was not installed on them.

| Device | Stack | Attack cases (1a–1d) | Direct cases (2a–2d) | Checks per connection (3) | Cronet (C2–C3) |
|---|---|---|---|---|---|
| Google Pixel 7 Pro, Android 17 (API 37), Google Play | dart:io (*default*) and Cronet | unpinned client intercepted, pinned client blocked (by validation) | 4 / 4 | 3 for 3 new connections | 6 / 6, h3 pinned ([raw](device-matrix/android-37-pixel7pro-physical.txt)) |
| Samsung Galaxy S10+, Android 11 (API 30), Google Play | dart:io (*default*) and Cronet | unpinned client intercepted, pinned client blocked (by validation) | 4 / 4 | 3 for 3 new connections | 6 / 6, h3 pinned ([raw](device-matrix/android-30-samsung-s10plus-physical.txt)) |
| iPhone 14 Pro Max, iOS 27.2.1 | URLSession | not run (needs mitmproxy's profile trusted on the phone) | 4 / 4 | 1 for 3 new connections (URLSession checks once per session) | — ([raw](device-matrix/ios-iphone14promax-physical.txt)) |

On both Android phones, Cronet's two proxy cases (C1a/C1b) fail on normal validation before the pins, because the phone does not trust mitmproxy's CA; the emulator rows above cover them with the CA trusted.

## Platform pin configs, no package

`tool/native_config.sh` builds plain clients, no `pinned_http`, with the platform's own pin config.

**Android, Network Security Config `<pin-set>`.** Rooted Android 13 image, mitmproxy as a system CA ([raw](device-matrix/android-33-google-system-ca-native-config.txt), with mitmproxy's log of what it decrypted):

| Network Security Config | `dart:io` through mitmproxy | `cronet_http` through mitmproxy | Both, direct |
|---|---|---|---|
| none | intercepted (200) | intercepted (200) | 200 |
| `<pin-set>` for `httpbin.org` | **intercepted (200)** | **blocked** (`ERR_CERT_AUTHORITY_INVALID`) | 200 |

The platform config pins Cronet with no package, and does not reach `dart:io`, which uses its own BoringSSL and the system store directly. `ok_http` uses the platform's TLS stack, which applies the Network Security Config; it was not run.

**iOS, `NSPinnedDomains`.** iPhone 18 Pro simulator, iOS 27, mitmproxy's CA as a trusted root, mitmproxy in reverse mode ([raw](device-matrix/ios-27-native-config.txt)):

| `NSPinnedDomains` | `dart:io` through mitmproxy | `cupertino_http` through mitmproxy |
|---|---|---|
| none | intercepted (200) | intercepted (200) |
| host pinned, mitmproxy's key not in the pins | **blocked** (`HandshakeException`) | **blocked** (`NSURLErrorDomain -1200`) |
| same app, a host that is not pinned | 200 | 200 |

On iOS the platform config pins both stacks: `dart:io` there evaluates the chain with the system's trust evaluation, which applies `NSPinnedDomains`. So an iOS app with pins fixed at build time is covered by `Info.plist` alone.

**`cronet_http` with `CronetEngine.build(publicKeyPins:)`** ([dart-lang/http#2143](https://github.com/dart-lang/http/pull/2143), no `pinned_http` code, `tool/cronet_pins_probe.sh`, [raw](device-matrix/android-33-cronet-public-key-pins.txt)). Rooted Android 13, `www.google.com`:

| Case | Result |
|---|---|
| Right pin, listed first or as the backup | 204 |
| No pin matches | blocked (`ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN`, -150) |
| Parent host pinned with wrong keys, `includeSubdomains: true` / `false` | blocked / 204 |
| Wrong pins, expiration date passed | 204 (pins not enforced) |
| Intermediate CA pin only | 204 (whole chain checked) |
| Through mitmproxy (system CA), no pins | 204, intercepted |
| Through mitmproxy, real pins, bypass for local trust anchors `false` / default | blocked / blocked (a system-store CA is not a local trust anchor) |

## Not covered

- The attack cases on a physical iPhone, and on physical Android phones with a trusted proxy CA.
- HarmonyOS NEXT (not Android; Flutter support there is a separate port).
- Flutter web (`PinnedClient` throws: browsers give no access to certificates).

## Redirects, sessions and errors

The redirect, session and error rules were run on the iPhone 18 Pro (iOS 27, 6 / 6) and Android 16 with Google Play (16 / 16, h3 pinned), and the URLSession redirect rules were checked against the real network on macOS (`dart test -P network`): a redirect into a host with the wrong pins is blocked, a hop to `http://` on a pinned host is refused, same-origin headers are kept.
