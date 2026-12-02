# Device matrix

Run on 2026-12-02 with `tool/selftest.sh` (branch `cronet`), one emulator or simulator at a time, against mitmproxy 12 (`--mode regular@8080 --mode reverse:https://httpbin.org@8443`). Raw output of each run is in [`device-matrix/`](device-matrix/).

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
| iPhone 18 Pro, iOS 27.0 (simulator) | URLSession | simulator keychain root | 6 / 6 |
| iPad Pro 11" (M5), iOS 27.0 | URLSession | simulator keychain root | 6 / 6 |
| iPhone 17 Pro, iOS 26.0 | URLSession | simulator keychain root | 6 / 6 |
| iPad Pro 11" (M5), iOS 26.0 | URLSession | simulator keychain root | 6 / 6 |
| Android 16 (API 36), Google Play | dart:io + Cronet (Play Services) | user CA | 16 / 16, h3 pinned |
| Android 16 (API 36), no Google Play (as on Huawei) | dart:io, Cronet unavailable → falls back to pinned dart:io | trusted by the app | 8 / 8 dart:io, fallback as designed |
| Android 16 (API 36), no Google Play, Cronet bundled (`cronetHttpNoPlay=true`) | Cronet | user CA | 16 / 16, h3 pinned (`h3, h3, h3`) |
| Android 13 (API 33), Google APIs, rooted | dart:io + Cronet | **system** CA | 16 / 16 |
| Android 7.0 (API 24), no Google Play | dart:io, fallback | trusted by the app | 8 / 8 |
| Android 7.0 (API 24), Cronet bundled | Cronet | none | see below |

### Android 7.0 with Cronet bundled

Cronet checks the OS trust store before the pins. Android 7.0 does not ship ISRG Root X1, which `httpbin.org` chains to, so every Cronet request to it fails with `ERR_CERT_AUTHORITY_INVALID` even with the right pin (the wrong pin is still refused). On the same device the dart:io path passes all cases, because a pinned host there needs no root at all. QUIC also did not come up on that emulator (`h2, h2, h2` to the h3 host). If you support Android 7.0, keep the dart:io path (the default) or make sure your server's chain is in the old store.

## Not covered

- Real devices (all runs are emulators and simulators).
- HarmonyOS NEXT (not Android; Flutter support there is a separate port).
- Flutter web (`PinnedClient` throws: browsers give no access to certificates).

## After the review fixes

The redirect, session and error changes that followed the two reviews were re-run on the iPhone 18 Pro (iOS 27, 6 / 6) and Android 16 with Google Play (16 / 16, h3 pinned), and the URLSession redirect rules were checked against the real network on macOS (`dart test -P network`): a redirect into a host with the wrong pins is blocked, a hop to `http://` on a pinned host is refused, same-origin headers are kept.
