// Real TLS servers on localhost, real dart:io clients.
import 'dart:async';
import 'dart:io';

import 'package:test/test.dart';
import 'package:http/http.dart' as http;
import 'package:pinned_http/pinned_http.dart';
import 'package:pinned_http/src/io_connect.dart';

import 'fixtures.dart';

Future<HttpServer> serve(String cert, [String? key]) async {
  key ??= keyOf(cert);
  final ctx = SecurityContext()
    ..useCertificateChain('test/fixtures/$cert.pem')
    ..usePrivateKey('test/fixtures/$key.key');
  final server = await HttpServer.bindSecure(
    InternetAddress.anyIPv6,
    0,
    ctx,
    v6Only: false,
  );
  server.listen((req) {
    req.response
      ..write('ok')
      ..close();
  });
  return server;
}

void main() {
  group('default: normal validation, then the pin', () => suite(false));
  group('pinOnly: the pin replaces normal validation', () => suite(true));
}

void suite(bool pinOnly) {
  // The default path needs a chain it trusts: the ca-* fixtures, with the
  // test CA as an extra root. pinOnly gets the self-signed certificates.
  final cert = pinOnly ? 'localhost-rsa' : 'ca-localhost';
  final roots = pinOnly ? null : testRoots;
  final leaf = expectedPins['localhost-rsa']!;
  final backup = expectedPins['backup-rsa']!;
  late HttpServer server;
  late Uri url;
  final checks = <PinCheck>[];

  setUp(() async {
    checks.clear();
    server = await serve(cert);
    url = Uri.parse('https://localhost:${server.port}/');
  });
  tearDown(() => server.close(force: true));

  PinnedClient client(List<String> pins, {String host = 'localhost'}) =>
      PinnedClient(
        pins: {host: pins},
        onPinCheck: checks.add,
        forceDartIo: true,
        pinOnly: pinOnly,
        extraRootCertificates: roots,
      );

  test('a plain client rejects the test server', () async {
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

  if (pinOnly) {
    test(
      'pins are looked up by the URL host, not the certificate name',
      () async {
        // Serves a certificate for other.example on localhost. dart:io gives
        // the callback the host from the URL; the name in the certificate is
        // not compared. The key match is what proves the server's identity.
        await server.close(force: true);
        server = await serve('other-ec');
        url = Uri.parse('https://localhost:${server.port}/');
        final c = client([expectedPins['other-ec']!, backup]);
        expect((await c.get(url)).body, 'ok');
        expect(checks.single.host, 'localhost');
        expect(checks.single.matched, isTrue);
        c.close();
      },
    );

    test('pinOnly through a CONNECT proxy: checked, and blocked on a '
        'mismatch', () async {
      final proxy = await connectProxy();
      PinnedClient via(List<String> pins) => PinnedClient(
        pins: {'localhost': pins},
        forceDartIo: true,
        pinOnly: true,
        onPinCheck: checks.add,
        findProxy: (_) => 'PROXY localhost:${proxy.port}',
      );
      final ok = via([leaf, backup]);
      expect((await ok.get(url)).body, 'ok');
      expect(checks.single.matched, isTrue);
      final bad = via([unknownPin, backup]);
      await expectLater(bad.get(url), throwsA(isA<PinMismatchException>()));
      ok.close();
      bad.close();
      await proxy.close();
    });
  } else {
    test('a pinned key does not stand in for normal validation', () async {
      // The right key in a self-signed certificate: the chain is not
      // trusted, so the handshake fails before the pin is looked at.
      await server.close(force: true);
      server = await serve('localhost-rsa');
      url = Uri.parse('https://localhost:${server.port}/');
      final c = client([leaf, backup]);
      await expectLater(c.get(url), throwsA(isA<HandshakeException>()));
      // Reported once, as untrusted: the key matched, the chain did not.
      expect(checks.single.trusted, isFalse);
      expect(checks.single.matched, isTrue);
      expect(checks.single.presentedPins, [leaf]);
      c.close();
    });

    test('a chain with an unknown root reports the leaf', () async {
      // A CA chain (leaf, then the CA) whose root the client does not trust,
      // as on Android 7 without ISRG Root X1: the report names the leaf, not
      // the certificate where validation failed.
      final c = PinnedClient(
        pins: {
          'localhost': [leaf, backup],
        },
        onPinCheck: checks.add,
        forceDartIo: true,
      );
      await expectLater(c.get(url), throwsA(isA<HandshakeException>()));
      expect(checks.single.trusted, isFalse);
      expect(checks.single.presentedPins, [leaf]);
      expect(checks.single.matched, isTrue);
      c.close();
    });

    test('a pinned key does not stand in for the host name', () async {
      // A trusted chain with the pinned key, asked for by a name it does not
      // cover: *.localhost matches one label, not a.b.localhost.
      final c = client([leaf, backup], host: 'a.b.localhost');
      await expectLater(
        c.get(Uri.parse('https://a.b.localhost:${server.port}/')),
        throwsA(isA<HandshakeException>()),
      );
      expect(checks.single.trusted, isFalse);
      c.close();
    }, skip: noLocalhostSubdomains);

    test(
      'a trusted chain with another key is a PinMismatchException',
      () async {
        await server.close(force: true);
        server = await serve('ca-other');
        url = Uri.parse('https://localhost:${server.port}/');
        final c = client([leaf, backup]);
        await expectLater(
          c.get(url),
          throwsA(
            isA<PinMismatchException>().having(
              (e) => e.presentedPins,
              'presented',
              [expectedPins['other-ec']],
            ),
          ),
        );
        expect(checks.single.matched, isFalse);
        c.close();
      },
    );

    test('pinned through a CONNECT proxy: checked, and blocked on a '
        'mismatch', () async {
      final proxy = await connectProxy();
      final tunnelled = <String>[];
      proxy.listen((r) => tunnelled.add(r));
      PinnedClient via(List<String> pins) => PinnedClient(
        pins: {'localhost': pins},
        forceDartIo: true,
        extraRootCertificates: roots,
        onPinCheck: checks.add,
        findProxy: (_) => 'PROXY localhost:${proxy.port}',
      );
      final ok = via([leaf, backup]);
      expect((await ok.get(url)).body, 'ok');
      expect(checks.single.matched, isTrue);
      expect(tunnelled, ['localhost:${server.port}']);
      final bad = via([unknownPin, backup]);
      await expectLater(bad.get(url), throwsA(isA<PinMismatchException>()));
      ok.close();
      bad.close();
      await proxy.close();
    });

    test('a proxy that refuses CONNECT fails the request', () async {
      final refusing = await ServerSocket.bind('127.0.0.1', 0);
      refusing.listen((s) {
        s.listen((_) {
          s.write('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n');
          s.close();
        });
      });
      final c = PinnedClient(
        pins: {
          'localhost': [leaf, backup],
        },
        forceDartIo: true,
        extraRootCertificates: roots,
        findProxy: (_) => 'PROXY 127.0.0.1:${refusing.port}',
      );
      await expectLater(c.get(url), throwsA(isA<http.ClientException>()));
      c.close();
      await refusing.close();
    });

    test('reportOnly: a mismatch is reported and let through', () async {
      await server.close(force: true);
      server = await serve('ca-other');
      url = Uri.parse('https://localhost:${server.port}/');
      final c = PinnedClient(
        pins: {
          'localhost': [leaf, backup],
        },
        forceDartIo: true,
        extraRootCertificates: roots,
        onPinCheck: checks.add,
        reportOnly: true,
      );
      expect((await c.get(url)).body, 'ok');
      expect(checks.single.matched, isFalse);
      expect(checks.single.trusted, isTrue);
      c.close();
    });

    test('reportOnly still requires normal validation', () async {
      await server.close(force: true);
      server = await serve('localhost-rsa');
      url = Uri.parse('https://localhost:${server.port}/');
      final c = PinnedClient(
        pins: {
          'localhost': [leaf, backup],
        },
        forceDartIo: true,
        extraRootCertificates: roots,
        reportOnly: true,
      );
      await expectLater(c.get(url), throwsA(isA<HandshakeException>()));
      c.close();
    });

    test('expired pins: reported, not enforced', () async {
      await server.close(force: true);
      server = await serve('ca-other');
      url = Uri.parse('https://localhost:${server.port}/');
      PinnedClient until(DateTime expires) => PinnedClient(
        pins: {
          'localhost': [leaf, backup],
        },
        forceDartIo: true,
        extraRootCertificates: roots,
        onPinCheck: checks.add,
        expires: expires,
      );
      final live = until(DateTime.now().add(const Duration(days: 1)));
      await expectLater(live.get(url), throwsA(isA<PinMismatchException>()));
      checks.clear();
      final past = until(DateTime.now().subtract(const Duration(seconds: 1)));
      expect((await past.get(url)).body, 'ok');
      // Still checked and reported, not enforced.
      expect(checks.single.matched, isFalse);
      expect(checks.single.expired, isTrue);
      live.close();
      past.close();
    });

    test('an HttpOverrides that drops connectionFactory cannot turn the pin '
        'off', () async {
      await server.close(force: true);
      server = await serve('ca-other');
      url = Uri.parse('https://localhost:${server.port}/');
      final overrides = _CountingOverrides();
      await HttpOverrides.runWithHttpOverrides(() async {
        final c = client([leaf, backup]);
        await expectLater(c.get(url), throwsA(isA<PinMismatchException>()));
        c.close();
      }, overrides);
      // Only the client for unpinned hosts goes through the override.
      expect(overrides.created, 1);
    });

    test(
      'connectionTimeout limits a connection that never completes',
      () async {
        final silent = await ServerSocket.bind('127.0.0.1', 0);
        final held = <Socket>[];
        silent.listen(held.add);
        final c = PinnedClient(
          pins: {
            'localhost': [leaf, backup],
          },
          forceDartIo: true,
          extraRootCertificates: roots,
          findProxy: (_) => 'PROXY 127.0.0.1:${silent.port}',
          connectionTimeout: const Duration(milliseconds: 300),
        );
        final watch = Stopwatch()..start();
        await expectLater(c.get(url), throwsA(isA<http.ClientException>()));
        expect(watch.elapsed, lessThan(const Duration(seconds: 5)));
        c.close();
        for (final s in held) {
          s.destroy();
        }
        await silent.close();
      },
    );

    test('an abort while the connection opens fails at once and closes the '
        'tunnel', () async {
      final silent = await ServerSocket.bind('127.0.0.1', 0);
      final closed = Completer<void>();
      silent.listen(
        (s) => s.listen(
          (_) {},
          onDone: () {
            if (!closed.isCompleted) closed.complete();
            s.destroy();
          },
          onError: (_) {},
        ),
      );
      final c = PinnedClient(
        pins: {
          'localhost': [leaf, backup],
        },
        forceDartIo: true,
        extraRootCertificates: roots,
        findProxy: (_) => 'PROXY 127.0.0.1:${silent.port}',
      );
      final abort = Completer<void>();
      final request = http.AbortableRequest(
        'GET',
        url,
        abortTrigger: abort.future,
      );
      final pending = c.send(request);
      final failed = expectLater(
        pending,
        throwsA(isA<http.RequestAbortedException>()),
      );
      await Future<void>.delayed(const Duration(milliseconds: 200));
      abort.complete();
      await failed.timeout(const Duration(seconds: 5));
      await closed.future.timeout(const Duration(seconds: 5));
      c.close();
      await silent.close();
    });

    test('a proxy that never answers CONNECT times out', () async {
      final silent = await ServerSocket.bind('127.0.0.1', 0);
      final held = <Socket>[];
      silent.listen(held.add);
      final watch = Stopwatch()..start();
      await expectLater(
        connectVerified(
          'localhost',
          server.port,
          context: SecurityContext.defaultContext,
          proxies: parseProxySpec('PROXY 127.0.0.1:${silent.port}'),
          verify: (_) {},
          onCancelable: (_) {},
          tunnelTimeout: const Duration(milliseconds: 300),
        ),
        throwsA(isA<SocketException>()),
      );
      expect(watch.elapsed, lessThan(const Duration(seconds: 5)));
      for (final s in held) {
        s.destroy();
      }
      await silent.close();
    });

    test('cancelling during CONNECT closes the tunnel', () async {
      final silent = await ServerSocket.bind('127.0.0.1', 0);
      final asked = Completer<void>();
      final closed = Completer<void>();
      silent.listen(
        (s) => s.listen((_) {
          if (!asked.isCompleted) asked.complete();
        }, onDone: closed.complete),
      );
      void Function()? cancel;
      final pending = connectVerified(
        'localhost',
        server.port,
        context: SecurityContext.defaultContext,
        proxies: parseProxySpec('PROXY 127.0.0.1:${silent.port}'),
        verify: (_) {},
        onCancelable: (c) => cancel = c,
      );
      final failed = expectLater(pending, throwsA(anything));
      await asked.future.timeout(const Duration(seconds: 5));
      cancel!();
      await failed;
      await closed.future.timeout(const Duration(seconds: 5));
      await silent.close();
    });
  }

  test('rejects an expired certificate even when its key is pinned', () async {
    await server.close(force: true);
    server = await serve('expired-localhost');
    url = Uri.parse('https://localhost:${server.port}/');
    final c = client([leaf, backup]);
    // Not a pin mismatch: the key is pinned, the dates are wrong. A plain
    // client reports an expired certificate as a HandshakeException too.
    if (pinOnly) {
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
      // The key matched; the dates failed.
      expect(checks.single.matched, isTrue);
    } else {
      // Normal validation refuses it; the check is reported as untrusted.
      await expectLater(c.get(url), throwsA(isA<HandshakeException>()));
      expect(checks.single.trusted, isFalse);
    }
    c.close();
  });

  test('hosts that are not pinned use normal validation', () async {
    // localhost is not pinned here, so its certificate goes through normal
    // validation only: rejected when self-signed (pinOnly's fixture),
    // accepted when it chains to the trusted test CA.
    final c = client([leaf, backup], host: 'api.example.com');
    if (pinOnly) {
      await expectLater(c.get(url), throwsA(isA<HandshakeException>()));
    } else {
      expect((await c.get(url)).body, 'ok');
    }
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
      pinOnly: pinOnly,
      extraRootCertificates: roots,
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
      pinOnly: pinOnly,
      extraRootCertificates: roots,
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
        pinOnly: pinOnly,
        extraRootCertificates: roots,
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
        pinOnly: pinOnly,
        extraRootCertificates: roots,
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

/// A minimal HTTP CONNECT proxy on localhost. Each tunnel's target is added
/// to the stream.
Future<ConnectProxy> connectProxy() async {
  final server = await ServerSocket.bind('localhost', 0);
  final targets = StreamController<String>.broadcast();
  server.listen((client) {
    final buffered = <int>[];
    late StreamSubscription<List<int>> sub;
    sub = client.listen((data) async {
      buffered.addAll(data);
      final text = String.fromCharCodes(buffered);
      final end = text.indexOf('\r\n\r\n');
      if (end < 0) return;
      sub.pause();
      final target = text.split(' ')[1];
      targets.add(target);
      final i = target.lastIndexOf(':');
      final upstream = await Socket.connect(
        target.substring(0, i),
        int.parse(target.substring(i + 1)),
      );
      client.write('HTTP/1.1 200 Connection established\r\n\r\n');
      final rest = buffered.sublist(end + 4);
      if (rest.isNotEmpty) upstream.add(rest);
      sub.onData(upstream.add);
      sub.onDone(upstream.destroy);
      sub.resume();
      upstream.listen(client.add, onDone: client.destroy, onError: (_) {});
    }, onError: (_) {});
  });
  return ConnectProxy(server, targets);
}

class ConnectProxy {
  ConnectProxy(this._server, this._targets);
  final ServerSocket _server;
  final StreamController<String> _targets;
  int get port => _server.port;
  void listen(void Function(String) onTarget) =>
      _targets.stream.listen(onTarget);
  Future<void> close() async {
    await _server.close();
    await _targets.close();
  }
}

class _CountingOverrides extends HttpOverrides {
  int created = 0;
  @override
  HttpClient createHttpClient(SecurityContext? context) {
    created++;
    // An override that loses settings: a fresh client, nothing forwarded.
    return super.createHttpClient(context);
  }
}
