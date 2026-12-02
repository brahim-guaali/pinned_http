# pinned_http example

A Flutter app that sends the same request through an unpinned client and a `PinnedClient`, and shows both results.

```dart
final client = PinnedClient(pins: {
  'httpbin.org': [
    'sha256/FgTQKWduJzm+EU9DWM6ND0SAfAZX/4FkKyqoM34Nqzw=', // current key
    'sha256/Az4eIYs4b+DZ4hAyx128UVuxLxXXrmj1BlF+135CQLY=', // backup key
  ],
});

try {
  final r = await client.get(Uri.parse('https://httpbin.org/get'));
  print('HTTP ${r.statusCode}');
} on PinMismatchException catch (e) {
  print('Blocked: ${e.host} presented ${e.presentedPins}');
}
```

## Run it

```sh
cd example
flutter run --dart-define=PINS="$(dart run pinned_http:pins httpbin.org | awk '/^leaf/{print $2}'),sha256/Az4eIYs4b+DZ4hAyx128UVuxLxXXrmj1BlF+135CQLY="
```

## Watch it block a proxy

1. Start mitmproxy: `mitmdump --mode reverse:https://httpbin.org@8443`.
2. iOS simulator: trust its CA with `xcrun simctl keychain booted add-root-cert ~/.mitmproxy/mitmproxy-ca-cert.pem`.
3. Run with `--dart-define=URL=https://localhost:8443/get` and pins for `localhost` set to httpbin.org's pins.

The unpinned client gets a 200 and mitmproxy shows its `Authorization` header. `PinnedClient` is blocked with a pin mismatch.

`lib/selftest.dart` and `../tool/selftest.sh` run every case (proxy, backup pin, intermediate pin, connection reuse) on a simulator or emulator.
