#!/bin/sh
# Device self-test against mitmproxy. Usage: tool/selftest.sh ios|android
# Needs mitmdump running: mitmdump --mode regular@8080 --mode reverse:https://httpbin.org@8443
# Android Cronet case C1 also needs mitmproxy's CA in the emulator's user
# store (Settings > Security > Install a certificate > CA); without it, C1a
# and C1b fail on normal validation instead of reaching the pins.
set -e
cd "$(dirname "$0")/../example"
# The Cronet add-on and cronet_http are local overrides only (kept out of the
# published example). Overrides don't add dependencies, so add them for this
# run, or Flutter never registers the Cronet plugin; restored on exit.
cp pubspec.yaml /tmp/example-pubspec.yaml
cleanup() { cp /tmp/example-pubspec.yaml pubspec.yaml; }
trap cleanup EXIT
flutter pub add --dev pinned_http_cronet cronet_http >/dev/null
PLATFORM=$1
pins=$(dart run pinned_http:pins httpbin.org)
LEAF=$(echo "$pins" | awk '/^leaf/{print $2}')
INTER=$(echo "$pins" | awk '/^ca 1/{print $3}')
BACKUP=sha256/Az4eIYs4b+DZ4hAyx128UVuxLxXXrmj1BlF+135CQLY=
# A host that offers HTTP/3, for the Cronet h3 case (Android).
H3_HOST=${H3_HOST:-cloudflare-quic.com}
h3pins=$(dart run pinned_http:pins "$H3_HOST")
H3_LEAF=$(echo "$h3pins" | awk '/^leaf/{print $2}')
H3_INTER=$(echo "$h3pins" | awk '/^ca 1/{print $3}')
CA=$(base64 < ~/.mitmproxy/mitmproxy-ca-cert.pem | tr -d '\n')
DEFINES="--dart-define=LEAF=$LEAF --dart-define=INTER=$INTER --dart-define=BACKUP=$BACKUP --dart-define=REVERSE_URL=https://localhost:8443/get --dart-define=H3_URL=https://$H3_HOST/ --dart-define=H3_LEAF=$H3_LEAF --dart-define=H3_INTER=$H3_INTER"
# EXTRA_ROOT=path/to/root.pem: trusted by the pinned clients as
# extraRootCertificates (Android 7.0 needs ISRG Root X1 for httpbin.org).
if [ -n "$EXTRA_ROOT" ]; then
  DEFINES="$DEFINES --dart-define=EXTRA_ROOT_B64=$(base64 < "$EXTRA_ROOT" | tr -d '\n')"
fi
if [ "$PLATFORM" = android ]; then
  adb reverse tcp:8443 tcp:8443
  DEFINES="$DEFINES --dart-define=PROXY=${PROXY_ADDR:-10.0.2.2:8080} --dart-define=TRUST_CA_B64=$CA"
  flutter build apk --debug -t lib/selftest.dart $DEFINES
  adb install -r build/app/outputs/flutter-apk/app-debug.apk
  adb logcat -c
  adb shell am start -n dev.pinnedhttp.pinned_http_example/.MainActivity
else
  flutter build ios --simulator --debug -t lib/selftest.dart $DEFINES
  xcrun simctl install booted build/ios/iphonesimulator/Runner.app
  xcrun simctl launch --terminate-running-process booted dev.pinnedhttp.pinnedHttpExample
fi
