// The URLSession path on macOS against local TLS servers.
@TestOn('mac-os')
library;

import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:pinned_http/pinned_http.dart';
import 'package:test/test.dart';

import 'fixtures.dart';

void main() {
  final leaf = expectedPins['localhost-rsa']!;
  final backup = expectedPins['backup-rsa']!;

  test('an untrusted chain of a pinned host fails and is reported', () async {
    // The right key in a self-signed certificate: the system's evaluation
    // rejects it, and the check is reported with trusted: false.
    final ctx = SecurityContext()
      ..useCertificateChain('test/fixtures/localhost-rsa.pem')
      ..usePrivateKey('test/fixtures/localhost-rsa.key');
    final server = await HttpServer.bindSecure(
      InternetAddress.anyIPv6,
      0,
      ctx,
      v6Only: false,
    );
    server.listen((r) => r.response.close());
    final checks = <PinCheck>[];
    final c = PinnedClient(
      pins: {
        'localhost': [leaf, backup],
      },
      onPinCheck: checks.add,
      reportOnly: true, // even report-only does not let it through
    );
    expect(c.stack, PinStack.urlSession);
    await expectLater(
      c.get(Uri.parse('https://localhost:${server.port}/')),
      throwsA(
        isA<http.ClientException>().having(
          (e) => e.message,
          'message',
          contains('failed normal validation'),
        ),
      ),
    );
    expect(checks, isNotEmpty);
    expect(checks.first.trusted, isFalse);
    expect(checks.first.matched, isTrue);
    c.close();
    await server.close(force: true);
  });
}
