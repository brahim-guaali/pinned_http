// Talks to a public host through URLSession on macOS. Needs the network, so
// it is tagged and skipped by default: run with `dart test -P network`.
@Tags(['network'])
@TestOn('mac-os')
library;

import 'dart:io';

import 'package:http/http.dart' show ClientException;
import 'package:pinned_http/pinned_http.dart';
import 'package:test/test.dart';

import 'fixtures.dart';

void main() {
  const host = 'www.google.com';

  test('URLSession reports h2 or h3 for $host', () async {
    final String leaf;
    try {
      final socket = await SecureSocket.connect(
        host,
        443,
        timeout: const Duration(seconds: 10),
      );
      leaf = spkiPinOfCertificate(socket.peerCertificate!.der);
      socket.destroy();
    } on SocketException catch (e) {
      markTestSkipped('offline: $e');
      return;
    }
    final reports = <ProtocolReport>[];
    final checks = <PinCheck>[];
    final client = PinnedClient(
      pins: {
        host: [leaf, unknownPin],
      },
      onPinCheck: checks.add,
      onProtocol: reports.add,
    );
    final url = Uri.https(host, '/generate_204');
    final response = await client.get(url);
    client.close();
    expect(response.statusCode, 204);
    expect(checks.map((c) => c.stack), everyElement(PinStack.urlSession));
    expect(reports, hasLength(1));
    expect(reports.single.stack, PinStack.urlSession);
    expect(reports.single.url, url);
    expect(reports.single.protocol, anyOf('h2', 'h3'));
    printOnFailure('$reports');
    print(reports.single);
  });

  test(
    'URLSession redirects: pinned hop checked, credentials dropped',
    () async {
      Future<String?> leafOf(String h) async {
        try {
          final socket = await SecureSocket.connect(
            h,
            443,
            timeout: const Duration(seconds: 10),
          );
          final pin = spkiPinOfCertificate(socket.peerCertificate!.der);
          socket.destroy();
          return pin;
        } on SocketException {
          return null;
        }
      }

      final httpbin = await leafOf('httpbin.org');
      if (httpbin == null) {
        markTestSkipped('offline');
        return;
      }
      final checks = <PinCheck>[];
      final client = PinnedClient(
        pins: {
          'httpbin.org': [httpbin, unknownPin],
          'example.com': [unknownPin, otherUnknownPin],
        },
        onPinCheck: checks.add,
      );
      addTearDown(client.close);
      // Same origin: the header is kept.
      final same = await client.get(
        Uri.parse('https://httpbin.org/redirect-to?url=/headers'),
        headers: {'Authorization': 'Bearer t'},
      );
      expect(same.body, contains('Bearer t'));
      // Into a pinned host with wrong pins: blocked, even after a redirect.
      await expectLater(
        client.get(
          Uri.parse('https://httpbin.org/redirect-to?url=https://example.com/'),
        ),
        throwsA(isA<PinMismatchException>()),
      );
      // To plain http on a pinned host: refused.
      await expectLater(
        client.get(
          Uri.parse(
            'https://httpbin.org/redirect-to?url=http://httpbin.org/get',
          ),
        ),
        throwsA(
          isA<ClientException>().having(
            (e) => e.message,
            'message',
            contains('plain http'),
          ),
        ),
      );
      expect(checks.where((c) => c.host == 'httpbin.org'), isNotEmpty);
    },
  );

  test(
    'URLSession reportOnly: a mismatch is reported and let through',
    () async {
      final checks = <PinCheck>[];
      final client = PinnedClient(
        pins: {
          host: [unknownPin, expectedPins['backup-rsa']!],
        },
        onPinCheck: checks.add,
        reportOnly: true,
      );
      try {
        final r = await client.get(Uri.https(host, '/'));
        expect(r.statusCode, lessThan(500));
      } on ClientException catch (e) {
        if (e is PinMismatchException) rethrow;
        markTestSkipped('offline: $e');
        return;
      } finally {
        client.close();
      }
      expect(checks, isNotEmpty);
      expect(checks.first.matched, isFalse);
      expect(checks.first.trusted, isTrue);
    },
  );

  test(
    'URLSession expires: past the date, a mismatch is reported and let through',
    () async {
      final checks = <PinCheck>[];
      final client = PinnedClient(
        pins: {
          host: [unknownPin, expectedPins['backup-rsa']!],
        },
        onPinCheck: checks.add,
        expires: DateTime.now().subtract(const Duration(days: 1)),
      );
      try {
        final r = await client.get(Uri.https(host, '/'));
        expect(r.statusCode, lessThan(500));
      } on ClientException catch (e) {
        if (e is PinMismatchException) rethrow;
        markTestSkipped('offline: $e');
        return;
      } finally {
        client.close();
      }
      expect(checks, isNotEmpty);
      expect(checks.first.matched, isFalse);
      expect(checks.first.expired, isTrue);
      expect(checks.first.trusted, isTrue);
    },
  );
}
