// The official package:http client suite (http_client_conformance_tests),
// the one IOClient, cupertino_http and cronet_http run, against PinnedClient.
//
// The suite's servers are plain http on localhost. Pins are set for another
// host, so every request takes PinnedClient's unpinned route; the pinned TLS
// route is covered by pinned_conformance_test.dart.
@TestOn('vm')
library;

import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:http_client_conformance_tests/http_client_conformance_tests.dart';
import 'package:pinned_http/pinned_http.dart';
import 'package:test/test.dart';

import 'fixtures.dart';

final _pins = {
  'api.example.com': [unknownPin, expectedPins['backup-rsa']!],
};

PinnedClient _dartIo() => PinnedClient(pins: _pins, forceDartIo: true);

PinnedClient _platform() => PinnedClient(pins: _pins);

/// [testAll] with IOClient's own flags, except the two bodyless
/// StreamedRequest tests: IOClient in http 1.6.0 sends `transfer-encoding:
/// chunked` for them (dart-lang/sdk#60333) and fails them the same way; the
/// next http release fixes it inside IOClient.
void _ioClientSuite(http.Client Function() factory) {
  testRequestBody(factory);
  testRequestBodyStreamed(factory);
  group('', () {
    testBodylessRequests(factory);
  }, skip: 'IOClient 1.6.0 limitation, same as plain IOClient');
  testResponseBody(factory);
  testResponseBodyStreamed(factory, supportsAbort: true);
  testRequestHeaders(factory);
  testRequestMethods(factory, preservesMethodCase: false);
  testResponseHeaders(factory, correctlyHandlesNullHeaderValues: false);
  testResponseStatusLine(factory);
  testRedirect(
    factory,
    canSendCookieHeaders: true,
    correctCrossHostRedirect: true,
  );
  testServerErrors(factory);
  testCompressedResponseBody(factory);
  testMultipleClients(factory);
  testMultipartRequests(factory, supportsMultipartRequest: true);
  testClose(factory);
  testIsolate(factory);
  testRequestCookies(factory, canSendCookieHeaders: true);
  testResponseCookies(factory, canReceiveSetCookieHeaders: true);
  testAbort(factory, supportsAbort: true);
}

void main() {
  group('dart:io path (forceDartIo)', () => _ioClientSuite(_dartIo));

  // Registered only on macOS: some upstream tests pass `skip: false`
  // explicitly, which would override a group-level skip elsewhere.
  if (!Platform.isMacOS) return;
  group('URLSession path (default on macOS)', () {
    // The same flags as CupertinoClient.fromSessionConfiguration's run.
    testAll(
      _platform,
      canReceiveSetCookieHeaders: true,
      canSendCookieHeaders: true,
      correctlyHandlesNullHeaderValues: false,
      supportsAbort: true,
    );
  });
}
