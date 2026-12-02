#!/bin/sh
# Do the platform pin configs pin the platform clients, and do they reach
# dart:io? Usage: tool/native_config.sh android none|pinned proxy|direct
#                 tool/native_config.sh ios none|pinned URL
# iOS: needs mitmproxy's CA trusted in the booted simulator
# (simctl keychain booted add-root-cert) and
# `mitmdump --mode reverse:https://httpbin.org@8443`; tool/nsc/ios-pinned.plist
# is merged into Info.plist as NSAppTransportSecurity.
# Android: needs mitmproxy's CA as a SYSTEM CA (rooted emulator) and
# `mitmdump --mode regular@8080`. Builds a debug APK (the variants have no debug-overrides, so it trusts what a release build trusts) of
# example/lib/native_config_probe.dart with tool/nsc/<variant>.xml as the
# app's Network Security Config, then prints the PROBE lines.
set -e
cd "$(dirname "$0")/../example"
# The Cronet add-on and cronet_http are local overrides only (kept out of the
# published example). Overrides don't add dependencies, so add them for this
# run, or Flutter never registers the Cronet plugin; restored on exit.
cp pubspec.yaml /tmp/example-pubspec.yaml
cleanup() { cp /tmp/example-pubspec.yaml pubspec.yaml; }
trap cleanup EXIT
flutter pub add --dev pinned_http_cronet cronet_http >/dev/null
VARIANT=$2; ROUTE=$3
if [ "$1" = ios ]; then
  PLIST=ios/Runner/Info.plist
  cp "$PLIST" /tmp/info-backup.plist
  trap 'cleanup; cp /tmp/info-backup.plist "$PLIST"' EXIT
  if [ "$VARIANT" = pinned ]; then
    /usr/libexec/PlistBuddy -c "Merge ../tool/nsc/ios-pinned.plist" "$PLIST"
  fi
  flutter build ios --simulator --debug -t lib/native_config_probe.dart \
    --dart-define=VARIANT="$VARIANT" --dart-define=URL="$ROUTE" >/dev/null
  xcrun simctl install booted build/ios/iphonesimulator/Runner.app
  xcrun simctl terminate booted dev.pinnedhttp.pinnedHttpExample 2>/dev/null || true
  DATA=$(xcrun simctl get_app_container booted dev.pinnedhttp.pinnedHttpExample data)
  rm -f "$DATA/tmp/probe.txt"
  xcrun simctl launch booted dev.pinnedhttp.pinnedHttpExample >/dev/null
  sleep 25
  cat "$DATA/tmp/probe.txt"
  exit 0
fi
NSC=android/app/src/main/res/xml/network_security_config.xml
cp "$NSC" /tmp/nsc-backup.xml
cp ../tool/nsc/"$VARIANT".xml "$NSC"
trap 'cleanup; cp /tmp/nsc-backup.xml "$NSC"' EXIT
DEFINES="--dart-define=VARIANT=$VARIANT-$ROUTE"
if [ "$ROUTE" = proxy ]; then
  adb shell settings put global http_proxy 10.0.2.2:8080
  DEFINES="$DEFINES --dart-define=PROXY=10.0.2.2:8080"
else
  adb shell settings put global http_proxy :0
fi
flutter build apk --debug -t lib/native_config_probe.dart $DEFINES >/dev/null
adb install -r build/app/outputs/flutter-apk/app-debug.apk >/dev/null
adb logcat -c
adb shell am force-stop dev.pinnedhttp.pinned_http_example
adb shell am start -n dev.pinnedhttp.pinned_http_example/.MainActivity >/dev/null
sleep 20
adb logcat -d | grep -o 'PROBE.*'
