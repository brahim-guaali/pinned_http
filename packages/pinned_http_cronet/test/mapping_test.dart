import 'dart:convert';

import 'package:cronet_http/cronet_http.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:pinned_http/pinned_http.dart';
import 'package:pinned_http_cronet/src/cronet_pinning.dart';
import 'package:pinned_http_cronet/src/mapping.dart';

const a = 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const b = 'sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=';
const c = 'sha256/CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=';

List<int> raw(String pin) => base64.decode(pin.substring('sha256/'.length));

void main() {
  final now = DateTime.utc(2026, 12, 2);

  group('cronetPublicKeyPins', () {
    test('exact host: no subdomains, 32-byte pins, ten years', () {
      final out = cronetPublicKeyPins(
        PinSet({
          'API.example.com': [a, b],
        }),
        now: now,
      );
      expect(out, hasLength(1));
      expect(out.single.host, 'api.example.com');
      expect(out.single.includeSubdomains, isFalse);
      expect(out.single.pinsSha256.map((p) => p.length), [32, 32]);
      expect(out.single.pinsSha256, [raw(a), raw(b)]);
      expect(out.single.expirationDate, now.add(pinLifetime));
      expect(out.single.expirationDate.year, 2036);
    });

    test('a given expires becomes the Cronet expiration date', () {
      final at = DateTime.utc(2027, 6, 1);
      final out = cronetPublicKeyPins(
        PinSet({
          'api.example.com': [a, b],
        }, expires: at),
        now: now,
      );
      expect(out.single.expirationDate, at);
    });

    test('wildcard becomes the apex with subdomains', () {
      final out = cronetPublicKeyPins(
        PinSet({
          '*.example.com': [a, b],
        }),
        now: now,
      );
      expect(out.single.host, 'example.com');
      expect(out.single.includeSubdomains, isTrue);
    });

    test('apex and wildcard with the same pins merge into one entry', () {
      final out = cronetPublicKeyPins(
        PinSet({
          'example.com': [a, b],
          '*.example.com': [b, a],
        }),
        now: now,
      );
      expect(out.single.host, 'example.com');
      expect(out.single.includeSubdomains, isTrue);
      expect(out.single.pinsSha256, [raw(a), raw(b)]);
    });

    test('apex and wildcard with different pins throw', () {
      expect(
        () => cronetPublicKeyPins(
          PinSet({
            'example.com': [a, b],
            '*.example.com': [b, c],
          }),
          now: now,
        ),
        throwsArgumentError,
      );
    });

    test('an exact subdomain keeps its own entry', () {
      final out = cronetPublicKeyPins(
        PinSet({
          '*.example.com': [a, b],
          'api.example.com': [b, c],
        }),
        now: now,
      );
      expect(
        out.map((p) => p.host),
        unorderedEquals(['example.com', 'api.example.com']),
      );
    });
  });

  test('QUIC hints only for exact hosts', () {
    expect(
      cronetQuicHints(
        PinSet({
          '*.example.com': [a, b],
          'api.example.org': [a, b],
        }),
      ),
      [('api.example.org', 443, 443)],
    );
  });

  group('isCronetPinFailure', () {
    final uri = Uri.parse('https://api.example.com/');
    test('Cronet message for -150', () {
      expect(
        isCronetPinFailure(
          CronetException(
            'Exception in CronetUrlRequest: '
            'net::ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN, ErrorCode=11, '
            'InternalErrorCode=-150, Retryable=false',
            uri,
          ),
        ),
        isTrue,
      );
      expect(
        isCronetPinFailure(
          http.ClientException(
            '..., InternalErrorCode=-150, Retryable=false',
            uri,
          ),
        ),
        isTrue,
      );
    });
    test('other TLS and network errors are not pin failures', () {
      for (final m in [
        'net::ERR_CERT_AUTHORITY_INVALID, ErrorCode=11, InternalErrorCode=-202',
        'net::ERR_NAME_NOT_RESOLVED, ErrorCode=1, InternalErrorCode=-105',
        'net::ERR_X, InternalErrorCode=-1500, Retryable=false',
      ]) {
        expect(isCronetPinFailure(CronetException(m, uri)), isFalse, reason: m);
      }
      expect(isCronetPinFailure(StateError('x')), isFalse);
    });
  });

  group('CronetPinnedClient', () {
    final pins = PinSet({
      'api.example.com': [a, b],
    });

    test('maps a Cronet pin failure to PinMismatchException', () async {
      final client = CronetPinnedClient(
        pins,
        MockClient(
          (r) async => throw CronetException(
            'net::ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN',
            r.url,
          ),
        ),
      );
      await expectLater(
        client.get(Uri.parse('https://API.example.com/x')),
        throwsA(
          isA<PinMismatchException>()
              .having((e) => e.host, 'host', 'api.example.com')
              .having((e) => e.presentedPins, 'presentedPins', isEmpty),
        ),
      );
    });

    test('passes other errors through', () async {
      final client = CronetPinnedClient(
        pins,
        MockClient(
          (r) async =>
              throw CronetException('net::ERR_CERT_AUTHORITY_INVALID', r.url),
        ),
      );
      await expectLater(
        client.get(Uri.parse('https://api.example.com/x')),
        throwsA(isA<CronetException>()),
      );
    });

    test('follows redirects hop by hop and reports each', () async {
      final reports = <ProtocolReport>[];
      final seen = <Uri>[];
      final client = CronetPinnedClient(
        pins,
        MockClient((r) async {
          seen.add(r.url);
          expect(r.followRedirects, isFalse);
          return r.url.path == '/a'
              ? http.Response('', 302, headers: {'location': '/b'})
              : http.Response('ok', 200);
        }),
        onProtocol: reports.add,
        protocolOf: (_) => 'h3',
      );
      final r = await client.get(Uri.parse('https://api.example.com/a'));
      expect(r.body, 'ok');
      expect(seen.map((u) => u.path), ['/a', '/b']);
      expect(
        reports.map((r) => '${r.stack.name} ${r.protocol} ${r.url.path}'),
        ['cronet h3 /a', 'cronet h3 /b'],
      );
    });

    test('refuses a redirect to plain http on a pinned host', () async {
      final client = CronetPinnedClient(
        pins,
        MockClient(
          (r) async => http.Response(
            '',
            301,
            headers: {'location': 'http://api.example.com/'},
          ),
        ),
      );
      await expectLater(
        client.get(Uri.parse('https://api.example.com/')),
        throwsA(
          isA<http.ClientException>().having(
            (e) => e.message,
            'message',
            contains('plain http'),
          ),
        ),
      );
    });

    test('POST gets a 302 back, body streamed; a 303 becomes a GET', () async {
      final seen = <String>[];
      final client = CronetPinnedClient(
        pins,
        MockClient((r) async {
          expect(r.followRedirects, isFalse);
          seen.add('${r.method} ${r.url.path} ${r.body}');
          return switch (r.url.path) {
            '/302' => http.Response('', 302, headers: {'location': '/c'}),
            '/303' => http.Response('', 303, headers: {'location': '/c'}),
            _ => http.Response('done', 200),
          };
        }),
      );
      final r302 = await client.post(
        Uri.parse('https://api.example.com/302'),
        body: 'hello',
      );
      expect(r302.statusCode, 302);
      final r303 = await client.post(
        Uri.parse('https://api.example.com/303'),
        body: 'hello',
      );
      expect(r303.body, 'done');
      expect(seen, ['POST /302 hello', 'POST /303 hello', 'GET /c ']);
    });

    test('drops credentials when a redirect leaves the origin', () async {
      final sent = <String, Map<String, String>>{};
      final client = CronetPinnedClient(
        pins,
        MockClient((r) async {
          sent[r.url.toString()] = r.headers;
          return switch (r.url.path) {
            '/same' => http.Response('', 302, headers: {'location': '/other'}),
            '/other' => http.Response(
              '',
              302,
              headers: {'location': 'https://cdn.example.net/file'},
            ),
            _ => http.Response('ok', 200),
          };
        }),
      );
      final r = await client.get(
        Uri.parse('https://api.example.com/same'),
        headers: {
          'Authorization': 'Bearer secret',
          'Cookie': 'session=1',
          'Accept': 'application/json',
        },
      );
      expect(r.body, 'ok');
      expect(r.request!.url.path, '/same');
      final same = sent['https://api.example.com/other']!;
      expect(same['Authorization'], 'Bearer secret');
      final cdn = sent['https://cdn.example.net/file']!;
      expect(
        cdn.keys.map((k) => k.toLowerCase()),
        isNot(contains('authorization')),
      );
      expect(cdn.keys.map((k) => k.toLowerCase()), isNot(contains('cookie')));
      expect(cdn['Accept'], 'application/json');
    });
  });

  test('cronetProtocol: unknown without a Cronet response', () {
    expect(
      cronetProtocol(http.StreamedResponse(const Stream.empty(), 200)),
      'unknown',
    );
  });

  test('off Android (or forceDartIo) it is the plain PinnedClient', () {
    var fellBack = false;
    final client = cronetPinnedClient(
      pins: {
        'api.example.com': [a, b],
      },
      forceDartIo: true,
      onFallback: (_) => fellBack = true,
    );
    expect(client.stack, PinStack.dartIo);
    expect(fellBack, isFalse);
    client.close();
  });
}
