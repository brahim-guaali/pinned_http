// Real TLS servers on localhost, real dart:io clients.
import 'dart:io';

import 'package:test/test.dart';
import 'package:http/http.dart' as http;
import 'package:pinned_http/pinned_http.dart';

import 'fixtures.dart';

Future<HttpServer> serve(String cert, String key) async {
  final ctx = SecurityContext()
    ..useCertificateChain('test/fixtures/$cert.pem')
    ..usePrivateKey('test/fixtures/$key.key');
  final server = await HttpServer.bindSecure('localhost', 0, ctx);
  server.listen((req) {
    req.response
      ..write('ok')
      ..close();
  });
  return server;
}

void main() {
  final leaf = expectedPins['localhost-rsa']!;
  final backup = expectedPins['backup-rsa']!;
  late HttpServer server;
  late Uri url;
  final checks = <PinCheck>[];

  setUp(() async {
    checks.clear();
    server = await serve('localhost-rsa', 'localhost-rsa');
    url = Uri.parse('https://localhost:${server.port}/');
  });
  tearDown(() => server.close(force: true));

  PinnedClient client(List<String> pins, {String host = 'localhost'}) =>
      PinnedClient(
        pins: {host: pins},
        onPinCheck: checks.add,
        forceDartIo: true,
      );

  test('a plain client rejects the self-signed server', () async {
    await expectLater(http.get(url), throwsA(isA<HandshakeException>()));
  });

  test('passes when the current pin matches', () async {
    final c = client([leaf, backup]);
    expect((await c.get(url)).body, 'ok');
    expect(checks.single.matched, isTrue);
    expect(checks.single.presentedPins, [leaf]);
    c.close();
  });

  test(
    'passes when only the backup pin matches (order does not matter)',
    () async {
      final c = client([unknownPin, leaf]);
      expect((await c.get(url)).body, 'ok');
      c.close();
    },
  );

  test('throws PinMismatchException when nothing matches', () async {
    final c = client([unknownPin, backup]);
    await expectLater(
      c.get(url),
      throwsA(
        isA<PinMismatchException>()
            .having((e) => e.host, 'host', 'localhost')
            .having((e) => e.presentedPins, 'presented', [leaf]),
      ),
    );
    expect(checks.single.matched, isFalse);
    c.close();
  });

  test('the check runs on every new connection, once per reused one', () async {
    final c = client([leaf, backup]);
    for (var i = 0; i < 5; i++) {
      final r = http.Request('GET', url)..persistentConnection = false;
      await (await c.send(r)).stream.drain<void>();
    }
    expect(
      checks,
      hasLength(5),
      reason: 'Connection: close forces 5 handshakes',
    );
    checks.clear();
    for (var i = 0; i < 5; i++) {
      await c.get(url);
    }
    expect(checks, hasLength(1), reason: 'keep-alive reuses one connection');
    c.close();
  });

  test('a fresh client checks again (no session resumption skip)', () async {
    for (var i = 0; i < 3; i++) {
      final c = client([leaf, backup]);
      await c.get(url);
      c.close();
    }
    expect(checks, hasLength(3));
  });

  test(
    'pins are looked up by the URL host, not the certificate name',
    () async {
      // Serves a certificate for other.example on localhost. dart:io gives the
      // callback the host from the URL; the name in the certificate is not
      // compared. The key match is what proves the server's identity.
      await server.close(force: true);
      server = await serve('other-ec', 'other-ec');
      url = Uri.parse('https://localhost:${server.port}/');
      final c = client([expectedPins['other-ec']!, backup]);
      expect((await c.get(url)).body, 'ok');
      // BoringSSL (Linux, Windows, Android) calls the callback once per
      // verification error, so the name mismatch adds a call; each sees the
      // same leaf and the same URL host.
      expect(checks, isNotEmpty);
      expect(checks.map((c) => c.host), everyElement('localhost'));
      expect(checks.map((c) => c.matched), everyElement(isTrue));
      c.close();
    },
  );

  test('rejects an expired certificate even when its key is pinned', () async {
    await server.close(force: true);
    server = await serve('expired-localhost', 'localhost-rsa');
    url = Uri.parse('https://localhost:${server.port}/');
    final c = client([leaf, backup]);
    // Not a pin mismatch: the key is pinned, the dates are wrong. A plain
    // client reports an expired certificate as a HandshakeException too.
    await expectLater(
      c.get(url),
      throwsA(
        isA<HandshakeException>().having(
          (e) => e.message,
          'message',
          contains('expired'),
        ),
      ),
    );
    expect(checks.single.matched, isFalse);
    c.close();
  });

  test('hosts that are not pinned use normal validation', () async {
    // localhost is not pinned here, so the self-signed cert is rejected by
    // the system trust store, not by a pin.
    final c = client([leaf, backup], host: 'api.example.com');
    await expectLater(c.get(url), throwsA(isA<HandshakeException>()));
    expect(checks, isEmpty);
    c.close();
  });

  test(
    'a redirect from an unpinned host into a pinned host is pin-checked',
    () async {
      final redirector = await HttpServer.bind('127.0.0.1', 0);
      redirector.listen((r) {
        r.response
          ..statusCode = 302
          ..headers.set('location', url.toString())
          ..close();
      });
      final c = client([unknownPin, backup]);
      await expectLater(
        c.get(Uri.parse('http://127.0.0.1:${redirector.port}/')),
        throwsA(isA<PinMismatchException>()),
      );
      expect(checks.single.host, 'localhost');
      final ok = client([leaf, backup]);
      final r = await ok.get(Uri.parse('http://127.0.0.1:${redirector.port}/'));
      expect(r.body, 'ok');
      c.close();
      ok.close();
      await redirector.close(force: true);
    },
  );

  test('plain http to a pinned host is refused', () async {
    final c = client([leaf, backup]);
    expect(
      () => c.get(Uri.parse('http://localhost:${server.port}/')),
      throwsA(isA<http.ClientException>()),
    );
    c.close();
  });

  test('a throwing onPinCheck does not change the outcome', () async {
    final c = PinnedClient(
      pins: {
        'localhost': [leaf, backup],
      },
      onPinCheck: (_) => throw StateError('logging bug'),
      forceDartIo: true,
    );
    expect((await c.get(url)).body, 'ok');
    c.close();
  });

  group('onProtocol on dart:io', () {
    PinnedClient reporting(List<ProtocolReport> into) => PinnedClient(
      pins: {
        'localhost': [leaf, backup],
      },
      onProtocol: into.add,
      forceDartIo: true,
    );

    test('reports http/1.1 once per completed request', () async {
      final reports = <ProtocolReport>[];
      final c = reporting(reports);
      await c.get(url);
      await c.get(url);
      expect(reports, hasLength(2));
      expect(reports.map((r) => r.protocol), everyElement('http/1.1'));
      expect(reports.map((r) => r.stack), everyElement(PinStack.dartIo));
      expect(reports.first.url, url);
      c.close();
    });

    test('reports only after the body has been read', () async {
      final reports = <ProtocolReport>[];
      final c = reporting(reports);
      final response = await c.send(http.Request('GET', url));
      expect(reports, isEmpty);
      await response.stream.drain<void>();
      expect(reports.single.protocol, 'http/1.1');
      c.close();
    });

    test('reports each redirect hop', () async {
      final redirector = await HttpServer.bind('127.0.0.1', 0);
      redirector.listen((r) {
        r.response
          ..statusCode = 302
          ..headers.set('location', url.toString())
          ..close();
      });
      final reports = <ProtocolReport>[];
      final c = reporting(reports);
      final start = Uri.parse('http://127.0.0.1:${redirector.port}/');
      expect((await c.get(start)).body, 'ok');
      expect(reports.map((r) => r.url), [start, url]);
      c.close();
      await redirector.close(force: true);
    });

    test('nothing is reported for a pin mismatch', () async {
      final reports = <ProtocolReport>[];
      final c = PinnedClient(
        pins: {
          'localhost': [unknownPin, backup],
        },
        onProtocol: reports.add,
        forceDartIo: true,
      );
      await expectLater(c.get(url), throwsA(isA<PinMismatchException>()));
      expect(reports, isEmpty);
      c.close();
    });

    test('a throwing onProtocol does not break requests', () async {
      final c = PinnedClient(
        pins: {
          'localhost': [leaf, backup],
        },
        onProtocol: (_) => throw StateError('logging bug'),
        forceDartIo: true,
      );
      expect((await c.get(url)).body, 'ok');
      expect((await c.get(url)).body, 'ok');
      c.close();
    });
  });

  test('concurrent mismatches all surface as PinMismatchException', () async {
    final c = client([unknownPin, backup]);
    final results = await Future.wait([
      for (var i = 0; i < 6; i++)
        c.get(url).then<Object>((r) => r).catchError((Object e) => e),
    ]);
    expect(results, everyElement(isA<PinMismatchException>()));
    c.close();
  });
}
