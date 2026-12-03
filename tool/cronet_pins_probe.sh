#!/bin/sh
# CronetEngine.build(publicKeyPins:) on an Android emulator, no pinned_http
# code. Usage: tool/cronet_pins_probe.sh direct|mitm
# mitm needs mitmproxy's CA as a SYSTEM CA (rooted emulator) and
# `mitmdump --mode regular@8080`; the emulator's global proxy is set for the
# run and cleared after.
set -e
cd "$(dirname "$0")/../example"
cp pubspec.yaml /tmp/example-pubspec.yaml
trap 'cp /tmp/example-pubspec.yaml pubspec.yaml; adb shell settings put global http_proxy :0' EXIT
flutter pub add --dev pinned_http_cronet cronet_http >/dev/null
INTER=$(dart run pinned_http:pins www.google.com | awk '/^ca 1/{print $3}')
if [ "$1" = mitm ]; then
  adb shell settings put global http_proxy 10.0.2.2:8080
else
  adb shell settings put global http_proxy :0
fi
flutter build apk --debug -t lib/cronet_pins_probe.dart \
  --dart-define=MODE="$1" --dart-define=INTER="$INTER" >/dev/null
adb install -r build/app/outputs/flutter-apk/app-debug.apk >/dev/null
adb logcat -c
adb shell am force-stop dev.pinnedhttp.pinned_http_example
adb shell am start -n dev.pinnedhttp.pinned_http_example/.MainActivity >/dev/null
sleep 30
adb logcat -d | grep -o 'PROBE.*'
