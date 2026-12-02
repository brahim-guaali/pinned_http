// Latency of PinnedClient (dart:io path) against a plain IOClient, on a
// local TLS server. Not part of CI: run with `dart run tool/bench.dart`.
//
// * first request: a new client, so a new TCP + TLS connection (and, for
//   PinnedClient, the pin check), median of N fresh clients.
// * steady state: one client, keep-alive, median of M requests after warmup.
//
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:pinned_http/pinned_http.dart';

const fresh = 200;
const steady = 2000;

Future<void> main() async {
  final ctx = SecurityContext()
    ..useCertificateChain('test/fixtures/localhost-rsa.pem')
    ..usePrivateKey('test/fixtures/localhost-rsa.key');
  final server = await HttpServer.bindSecure('localhost', 0, ctx);
  server.listen(
    (r) => r.response
      ..write('ok')
      ..close(),
  );
  final url = Uri.parse('https://localhost:${server.port}/');
  final pins = {
    for (final line in File(
      'test/fixtures/expected-pins.txt',
    ).readAsLinesSync())
      if (line.contains('sha256/')) line.split(' ')[0]: line.split(' ')[1],
  };

  // The self-signed test certificate is accepted by a callback that does no
  // work, so both clients do the same TLS handshake and the difference is
  // the SPKI hash, the pin lookup and the routing.
  http.Client plain() =>
      IOClient(HttpClient()..badCertificateCallback = (_, _, _) => true);
  http.Client pinned() => PinnedClient(
    pins: {
      'localhost': [pins['localhost-rsa']!, pins['backup-rsa']!],
    },
    forceDartIo: true,
  );

  final rows = <String>[];
  for (final (name, make) in [
    ('plain IOClient', plain),
    ('PinnedClient', pinned),
  ]) {
    // Warm up the VM and the TLS code.
    for (var i = 0; i < 20; i++) {
      final c = make();
      await c.get(url);
      c.close();
    }
    final first = <int>[];
    for (var i = 0; i < fresh; i++) {
      final c = make();
      final sw = Stopwatch()..start();
      await c.get(url);
      first.add(sw.elapsedMicroseconds);
      c.close();
    }
    final c = make();
    for (var i = 0; i < 50; i++) {
      await c.get(url);
    }
    final each = <int>[];
    for (var i = 0; i < steady; i++) {
      final sw = Stopwatch()..start();
      await c.get(url);
      each.add(sw.elapsedMicroseconds);
    }
    c.close();
    rows.add(
      '$name: first request median ${_ms(_median(first))} ms '
      '(p90 ${_ms(_p(first, 0.9))}), steady state median '
      '${_ms(_median(each))} ms (p90 ${_ms(_p(each, 0.9))})',
    );
  }
  await server.close(force: true);
  print(
    'Dart ${Platform.version.split(' ').first}, '
    '${Platform.operatingSystem}, local TLS server, '
    '$fresh fresh clients, $steady keep-alive requests',
  );
  rows.forEach(print);
}

int _median(List<int> xs) => _p(xs, 0.5);
int _p(List<int> xs, double q) {
  final s = [...xs]..sort();
  return s[((s.length - 1) * q).round()];
}

String _ms(int us) => (us / 1000).toStringAsFixed(2);
