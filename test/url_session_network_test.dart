// Talks to a public host through URLSession on macOS. Needs the network, so
// it is tagged and skipped by default: run with `dart test -P network`.
@Tags(['network'])
@TestOn('mac-os')
library;

import 'dart:io';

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
}
