// Production use cases on the pinned dart:io path, over real TLS servers on
// localhost: streaming, big bodies, redirects, abort, timeouts, errors,
// several hosts, rotation, isolates, concurrency.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:pinned_http/pinned_http.dart';
import 'package:test/test.dart';

import 'fixtures.dart';

final leaf = expectedPins['localhost-rsa']!;
final backup = expectedPins['backup-rsa']!;
final otherEc = expectedPins['other-ec']!;

/// A TLS server on localhost with the fixture [cert] (and its key).
Future<HttpServer> tls(
  String cert,
  void Function(HttpRequest) handler, {
  String? key,
}) async {
  final ctx = SecurityContext()
    ..useCertificateChain('test/fixtures/$cert.pem')
    ..usePrivateKey('test/fixtures/${key ?? keyOf(cert)}.key');
  final server = await HttpServer.bindSecure(
    InternetAddress.anyIPv6,
    0,
    ctx,
    v6Only: false,
  );
  server.listen(handler);
  return server;
}

Uri at(HttpServer s, [String path = '/', String host = 'localhost']) =>
    Uri.parse('https://$host:${s.port}$path');

PinnedClient pinned([Map<String, List<String>>? pins]) => PinnedClient(
  pins:
      pins ??
      {
        'localhost': [leaf, backup],
      },
  forceDartIo: true,
  extraRootCertificates: testRoots,
);

/// The bytes of [n] MiB, streamed in 64 KiB chunks without holding them.
Stream<List<int>> mebibytes(int n) async* {
  final chunk = Uint8List(64 * 1024);
  for (var i = 0; i < n * 16; i++) {
    yield chunk;
  }
}

/// Echoes method, path, body length and selected request headers as JSON.
void echo(HttpRequest r) async {
  var length = 0;
  await for (final c in r) {
    length += c.length;
  }
  final headers = <String, List<String>>{};
  r.headers.forEach((k, v) => headers[k] = v);
  r.response
    ..headers.contentType = ContentType.json
    ..write(
      jsonEncode({
        'method': r.method,
        'path': r.uri.path,
        'length': length,
        'headers': headers,
      }),
    );
  await r.response.close();
}

/// GETs [url] from a PinnedClient made inside a new isolate.
Future<int> statusInIsolate(Uri url, List<String> pins) =>
    Isolate.run(() async {
      final c = PinnedClient(
        pins: {'localhost': pins},
        forceDartIo: true,
        extraRootCertificates: testRoots,
      );
      try {
        return (await c.get(url)).statusCode;
      } finally {
        c.close();
      }
    });

void main() {
  group('request bodies', () {
    test('a streamed upload reaches the server before it ends', () async {
      // The old client buffered the whole body before sending a byte, so
      // the server never saw the first chunk and this hung.
      final firstChunk = Completer<void>();
      var received = 0;
      final server = await tls('ca-localhost', (r) async {
        await for (final c in r) {
          received += c.length;
          if (!firstChunk.isCompleted) firstChunk.complete();
        }
        await r.response.close();
      });
      final c = pinned();
      final request = http.StreamedRequest('POST', at(server));
      final response = c.send(request);
      // 64 KiB: more than HttpClient's own output buffer, so it is sent.
      request.sink.add(Uint8List(64 * 1024));
      await firstChunk.future.timeout(const Duration(seconds: 5));
      request.sink.add(Uint8List(64 * 1024));
      await request.sink.close();
      expect((await response).statusCode, 200);
      expect(received, 128 * 1024);
      c.close();
      await server.close(force: true);
    });

    test('a 50 MB upload streams without holding the body', () async {
      final server = await tls('ca-localhost', echo);
      final c = pinned();
      final rssBefore = ProcessInfo.currentRss;
      var peak = rssBefore;
      final sampler = Timer.periodic(const Duration(milliseconds: 20), (_) {
        if (ProcessInfo.currentRss > peak) peak = ProcessInfo.currentRss;
      });
      final request = http.StreamedRequest('PUT', at(server))
        ..contentLength = 50 * 1024 * 1024;
      final response = c.send(request);
      await request.sink.addStream(mebibytes(50));
      await request.sink.close();
      final body = jsonDecode(await (await response).stream.bytesToString());
      sampler.cancel();
      expect(body['length'], 50 * 1024 * 1024);
      expect(body['headers']['content-length'], ['${50 * 1024 * 1024}']);
      // The old client copied the body (50 MB) at least twice before
      // sending. Streaming keeps the growth far below one copy.
      expect(peak - rssBefore, lessThan(40 * 1024 * 1024));
      c.close();
      await server.close(force: true);
    });

    test('multipart upload', () async {
      final server = await tls('ca-localhost', (r) async {
        r.response
          ..headers.set('x-type', r.headers.contentType.toString())
          ..add(await r.expand((c) => c).toList());
        await r.response.close();
      });
      final c = pinned();
      final request = http.MultipartRequest('POST', at(server))
        ..fields['order'] = '42'
        ..files.add(
          http.MultipartFile.fromBytes('photo', [1, 2, 3], filename: 'a.jpg'),
        );
      final response = await http.Response.fromStream(await c.send(request));
      expect(response.headers['x-type'], startsWith('multipart/form-data'));
      expect(response.body, contains('name="order"\r\n\r\n42'));
      expect(response.body, contains('filename="a.jpg"'));
      c.close();
      await server.close(force: true);
    });
  });

  group('responses', () {
    test('a 50 MB download streams chunk by chunk', () async {
      final server = await tls('ca-localhost', (r) async {
        await r.response.addStream(mebibytes(50));
        await r.response.close();
      });
      final c = pinned();
      final response = await c.send(http.Request('GET', at(server)));
      var total = 0;
      var chunks = 0;
      await for (final chunk in response.stream) {
        total += chunk.length;
        chunks++;
      }
      expect(total, 50 * 1024 * 1024);
      expect(chunks, greaterThan(100));
      c.close();
      await server.close(force: true);
    });

    test('headers with several values, both ways', () async {
      final server = await tls('ca-localhost', (r) {
        r.response.headers
          ..add('x-many', 'a')
          ..add('x-many', 'b')
          ..set('x-got', r.headers['x-list']!.join('|'));
        r.response.close();
      });
      final c = pinned();
      final response = await c.get(at(server), headers: {'x-list': 'one, two'});
      expect(response.headers['x-many'], 'a, b');
      expect(response.headersSplitValues['x-many'], ['a', 'b']);
      expect(response.headers['x-got'], 'one, two');
      c.close();
      await server.close(force: true);
    });

    test('the response keeps url, request and detachSocket', () async {
      final server = await tls('ca-localhost', echo);
      for (final reporting in [false, true]) {
        final c = PinnedClient(
          pins: {
            'localhost': [leaf, backup],
          },
          onProtocol: reporting ? (_) {} : null,
          forceDartIo: true,
          extraRootCertificates: testRoots,
        );
        final request = http.Request('GET', at(server, '/x'));
        final response = await c.send(request);
        expect(response, isA<IOStreamedResponse>());
        expect(response, isA<http.BaseResponseWithUrl>());
        expect((response as http.BaseResponseWithUrl).url, at(server, '/x'));
        expect(response.request, same(request));
        await response.stream.drain<void>();
        c.close();
      }
      await server.close(force: true);
    });
  });

  group('redirects over TLS', () {
    late HttpServer a; // localhost, pinned
    late HttpServer b; // pinned.localhost, pinned with a wildcard
    late List<Map<String, Object?>> seen;

    setUp(() async {
      seen = [];
      void record(HttpRequest r, String name) async {
        final body = await utf8.decodeStream(r);
        seen.add({
          'server': name,
          'method': r.method,
          'body': body,
          'auth': r.headers.value('authorization'),
          'cookie': r.headers.value('cookie'),
        });
      }

      b = await tls('ca-other', (r) async {
        record(r, 'b');
        await r.response.close();
      });
      a = await tls('ca-localhost', (r) async {
        record(r, 'a');
        final p = r.uri.path;
        if (p == '/') return r.response.close();
        final (int code, Uri to) = switch (p) {
          '/307' => (307, at(a)),
          '/308' => (308, at(a)),
          '/303' => (303, at(b, '/', 'b.pinned.localhost')),
          '/cross' => (302, at(b, '/', 'b.pinned.localhost')),
          '/1' => (302, at(a)),
          // '/<n>': n more hops on this host.
          _ => (302, at(a, '/${int.parse(p.substring(1)) - 1}')),
        };
        r.response
          ..statusCode = code
          ..headers.set('location', '$to');
        await r.response.close();
      });
    });
    tearDown(() async {
      await a.close(force: true);
      await b.close(force: true);
    });

    PinnedClient client() => pinned({
      'localhost': [leaf, backup],
      '*.pinned.localhost': [otherEc, backup],
    });

    for (final code in [307, 308]) {
      test('GET $code is followed on the same host', () async {
        final c = client();
        final r = await c.get(at(a, '/$code'));
        expect(r.statusCode, 200);
        expect(seen.map((s) => s['server']), ['a', 'a']);
        c.close();
      });

      test('POST $code is returned, not followed (as IOClient)', () async {
        final c = client();
        final r = await c.post(at(a, '/$code'), body: 'order 42');
        expect(r.statusCode, code);
        expect(seen.single['body'], 'order 42');
        c.close();
      });
    }

    test('POST 303 to another pinned host becomes a GET without body or '
        'credentials', () async {
      final c = client();
      final r = await c.post(
        at(a, '/303'),
        body: 'order 42',
        headers: {'Authorization': 'Bearer t', 'Cookie': 'k=v'},
      );
      expect(r.statusCode, 200);
      expect(seen[0], {
        'server': 'a',
        'method': 'POST',
        'body': 'order 42',
        'auth': 'Bearer t',
        'cookie': 'k=v',
      });
      expect(seen[1], {
        'server': 'b',
        'method': 'GET',
        'body': '',
        'auth': null,
        'cookie': null,
      });
      c.close();
    });

    test(
      'a cross-host redirect into a host with the wrong pin fails',
      () async {
        final c = pinned({
          'localhost': [leaf, backup],
          '*.pinned.localhost': [unknownPin, backup],
        });
        await expectLater(
          c.get(at(a, '/cross')),
          throwsA(isA<PinMismatchException>()),
        );
        c.close();
      },
    );

    test('maxRedirects is enforced', () async {
      final c = client();
      final request = http.Request('GET', at(a, '/5'))..maxRedirects = 3;
      await expectLater(c.send(request), throwsA(isA<http.ClientException>()));
      final ok = http.Request('GET', at(a, '/3'))..maxRedirects = 3;
      expect((await c.send(ok)).statusCode, 200);
      c.close();
    });

    test('followRedirects = false returns the redirect', () async {
      final c = client();
      final request = http.Request('GET', at(a, '/cross'))
        ..followRedirects = false;
      final r = await c.send(request);
      expect(r.statusCode, 302);
      expect(r.isRedirect, isTrue);
      expect(r.headers['location'], contains('pinned.localhost'));
      c.close();
    });
  }, skip: noLocalhostSubdomains);

  group('abort and timeouts', () {
    test('abort while the response streams', () async {
      final server = await tls('ca-localhost', (r) async {
        r.response.bufferOutput = false;
        r.response.add(List.filled(1024, 1));
        await r.response.flush();
        await Future<void>.delayed(const Duration(seconds: 30));
        await r.response.close();
      });
      final c = pinned();
      final abort = Completer<void>();
      final request = http.AbortableRequest(
        'GET',
        at(server),
        abortTrigger: abort.future,
      );
      final response = await c.send(request);
      final body = response.stream.toList();
      abort.complete();
      await expectLater(body, throwsA(isA<http.RequestAbortedException>()));
      c.close();
      await server.close(force: true);
    });

    test('abort before the response stops a slow server', () async {
      final server = await tls('ca-localhost', (r) async {
        await Future<void>.delayed(const Duration(seconds: 30));
        await r.response.close();
      });
      final c = pinned();
      final request = http.AbortableRequest(
        'GET',
        at(server),
        abortTrigger: Future.delayed(const Duration(milliseconds: 200)),
      );
      await expectLater(
        c.send(request),
        throwsA(isA<http.RequestAbortedException>()),
      );
      c.close();
      await server.close(force: true);
    });

    test('a timeout leaves the client usable', () async {
      var first = true;
      final server = await tls('ca-localhost', (r) async {
        if (first) {
          first = false;
          await Future<void>.delayed(const Duration(seconds: 2));
        }
        await r.response.close();
      });
      final c = pinned();
      await expectLater(
        c.get(at(server)).timeout(const Duration(milliseconds: 200)),
        throwsA(isA<TimeoutException>()),
      );
      expect((await c.get(at(server))).statusCode, 200);
      c.close();
      await server.close(force: true);
    });
  });

  group('errors are not pin mismatches', () {
    final notAMismatch = isNot(isA<PinMismatchException>());

    Future<Object> failure(Future<Object?> f) async {
      try {
        await f;
      } on Object catch (e) {
        return e;
      }
      fail('expected an error');
    }

    test('DNS failure', () async {
      final c = pinned({
        'nothing.invalid': [leaf, backup],
      });
      final e = await failure(c.get(Uri.parse('https://nothing.invalid/')));
      expect(e, allOf(notAMismatch, isA<http.ClientException>()));
      c.close();
    });

    test('connection refused (offline server)', () async {
      final socket = await ServerSocket.bind('localhost', 0);
      final port = socket.port;
      await socket.close();
      final c = pinned();
      final e = await failure(c.get(Uri.parse('https://localhost:$port/')));
      expect(e, allOf(notAMismatch, isA<http.ClientException>()));
      c.close();
    });

    test('server resets during the handshake', () async {
      final socket = await ServerSocket.bind('localhost', 0);
      socket.listen((s) => s.destroy());
      final c = pinned();
      final e = await failure(
        c.get(Uri.parse('https://localhost:${socket.port}/')),
      );
      expect(e, notAMismatch);
      c.close();
      await socket.close();
    });

    test('server never answers the handshake (timeout)', () async {
      final socket = await ServerSocket.bind('localhost', 0);
      final held = <Socket>[];
      socket.listen(held.add);
      final c = pinned();
      final e = await failure(
        c
            .get(Uri.parse('https://localhost:${socket.port}/'))
            .timeout(const Duration(milliseconds: 300)),
      );
      expect(e, isA<TimeoutException>());
      c.close();
      for (final s in held) {
        s.destroy();
      }
      await socket.close();
    });

    test('expired certificate with a pinned key', () async {
      final server = await tls(
        'expired-localhost',
        (r) => r.response.close(),
        key: 'localhost-rsa',
      );
      final c = pinned();
      final e = await failure(c.get(at(server)));
      expect(e, allOf(notAMismatch, isA<HandshakeException>()));
      c.close();
      await server.close(force: true);
    });

    test('a real key mismatch is a PinMismatchException', () async {
      final server = await tls('ca-localhost', (r) => r.response.close());
      final c = pinned({
        'localhost': [unknownPin, backup],
      });
      expect(await failure(c.get(at(server))), isA<PinMismatchException>());
      c.close();
      await server.close(force: true);
    });

    test('a refused request is a failed Future, not a sync throw', () {
      final c = pinned();
      final f = c.send(http.Request('GET', Uri.parse('http://localhost:1/')));
      expect(f, throwsA(isA<http.ClientException>()));
      c.close();
    });
  });

  group('several hosts, wildcards, unpinned hosts', () {
    test('two exact hosts and a wildcard in one client', () async {
      final rsa = await tls('ca-localhost', (r) => r.response.close());
      final ec = await tls('ca-other', (r) => r.response.close());
      final c = pinned({
        'localhost': [leaf, backup],
        'pinned.localhost': [otherEc, backup],
        '*.pinned.localhost': [otherEc, unknownPin],
        'api.example.com': [unknownPin, backup],
      });
      expect((await c.get(at(rsa))).statusCode, 200);
      expect((await c.get(at(ec, '/', 'pinned.localhost'))).statusCode, 200);
      expect((await c.get(at(ec, '/', 'a.pinned.localhost'))).statusCode, 200);
      // Each host has its own pins.
      await expectLater(
        c.get(at(rsa, '/', 'pinned.localhost')),
        throwsA(isA<PinMismatchException>()),
      );
      await expectLater(
        c.get(at(rsa, '/', 'b.pinned.localhost')),
        throwsA(isA<PinMismatchException>()),
      );
      await expectLater(c.get(at(ec)), throwsA(isA<PinMismatchException>()));
      // The wildcard covers one level only: a.b.pinned.localhost is not
      // pinned, so the self-signed certificate fails normal validation.
      await expectLater(
        c.get(at(ec, '/', 'a.b.pinned.localhost')),
        throwsA(isA<HandshakeException>()),
      );
      c.close();
      await rsa.close(force: true);
      await ec.close(force: true);
    }, skip: noLocalhostSubdomains);

    test('an unpinned host answers exactly like a plain IOClient', () async {
      final server = await HttpServer.bind('localhost', 0);
      server.listen(echo);
      final url = Uri.parse('http://localhost:${server.port}/p');
      final c = pinned({
        'api.example.com': [leaf, backup],
      });
      final plain = IOClient();
      Future<List<Object?>> shape(http.Client client) async {
        final r = await client.post(
          url,
          body: 'x',
          headers: {'a': '1', 'b': '2'},
        );
        final headers = {...r.headers}..remove('date');
        return [r.statusCode, r.reasonPhrase, headers, r.body, r.isRedirect];
      }

      expect(await shape(c), await shape(plain));
      // A self-signed https server: the same error type as a plain client.
      final tlsServer = await tls('localhost-rsa', (r) => r.response.close());
      Future<Type> errorType(http.Client client) async {
        try {
          await client.get(at(tlsServer));
        } on Object catch (e) {
          return e.runtimeType;
        }
        return Null;
      }

      expect(await errorType(c), await errorType(plain));
      c.close();
      plain.close();
      await server.close(force: true);
      await tlsServer.close(force: true);
    });
  });

  test('key rotation: the backup passes, the removed old pin fails', () async {
    final oldKey = await tls('ca-localhost', (r) => r.response.close());
    final newKey = await tls('ca-backup', (r) => r.response.close());
    // App version 1 ships [old, backup]: both servers pass.
    final v1 = pinned({
      'localhost': [leaf, backup],
    });
    expect((await v1.get(at(oldKey))).statusCode, 200);
    expect((await v1.get(at(newKey))).statusCode, 200);
    v1.close();
    // Version 2 drops the old key and adds a next backup.
    final v2 = pinned({
      'localhost': [backup, otherEc],
    });
    expect((await v2.get(at(newKey))).statusCode, 200);
    await expectLater(v2.get(at(oldKey)), throwsA(isA<PinMismatchException>()));
    v2.close();
    await oldKey.close(force: true);
    await newKey.close(force: true);
  });

  group('lifecycle and load', () {
    late HttpServer server;
    setUp(
      () async => server = await tls('ca-localhost', (r) => r.response.close()),
    );
    tearDown(() => server.close(force: true));

    test('works inside Isolate.run', () async {
      expect(await statusInIsolate(at(server), [leaf, backup]), 200);
    });

    test('close, then use, then recreate', () async {
      for (var i = 0; i < 20; i++) {
        final c = pinned();
        expect((await c.get(at(server))).statusCode, 200);
        c.close();
        await expectLater(
          c.get(at(server)),
          throwsA(isA<http.ClientException>()),
        );
      }
    });

    test('200 concurrent requests on one client', () async {
      // 200 parallel connections, spread over 4 listeners: macOS caps a
      // listen backlog at 128 (kern.ipc.somaxconn), and a 200-connection
      // burst to one local listener is refused by the kernel for any
      // client.
      final servers = [
        server,
        for (var i = 0; i < 3; i++)
          await tls('ca-localhost', (r) => r.response.close()),
      ];
      final checks = <PinCheck>[];
      final c = PinnedClient(
        pins: {
          'localhost': [leaf, backup],
        },
        onPinCheck: checks.add,
        forceDartIo: true,
        extraRootCertificates: testRoots,
      );
      final responses = await Future.wait([
        for (var i = 0; i < 200; i++) c.get(at(servers[i % 4], '/$i')),
      ]);
      expect(responses.map((r) => r.statusCode), everyElement(200));
      expect(checks, isNotEmpty);
      expect(checks.map((c) => c.matched), everyElement(isTrue));
      c.close();
      for (final s in servers.skip(1)) {
        await s.close(force: true);
      }
    });
  });
}
