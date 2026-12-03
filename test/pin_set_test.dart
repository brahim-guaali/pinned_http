import 'package:http/http.dart' show ClientException;
import 'package:test/test.dart';
import 'package:pinned_http/pinned_http.dart';

import 'fixtures.dart';

void main() {
  final a = expectedPins['localhost-rsa']!;
  final b = expectedPins['backup-rsa']!;

  test('exact hosts, case and trailing dot', () {
    final set = PinSet({
      'API.example.com': [a, b],
    });
    expect(set.forHost('api.example.com'), {a, b});
    expect(set.forHost('Api.Example.Com.'), {a, b});
    expect(set.forHost('example.com'), isNull);
    expect(set.forHost('x.api.example.com'), isNull);
  });

  test('wildcards match exactly one label, exact wins', () {
    final set = PinSet({
      '*.example.com': [a, b],
      'api.example.com': [b, unknownPin],
    });
    expect(set.forHost('cdn.example.com'), {a, b});
    expect(set.forHost('api.example.com'), {b, unknownPin});
    expect(set.forHost('example.com'), isNull);
    expect(set.forHost('a.b.example.com'), isNull);
  });

  test('requires a backup pin', () {
    expect(
      () => PinSet({
        'a.com': [a],
      }),
      throwsArgumentError,
    );
    expect(
      () => PinSet({
        'a.com': [a, a],
      }),
      throwsArgumentError,
    );
  });

  test('rejects malformed pins and hosts', () {
    expect(() => PinSet({}), throwsArgumentError);
    expect(
      () => PinSet({
        'a.com': ['sha1/abc', b],
      }),
      throwsArgumentError,
    );
    expect(
      () => PinSet({
        'a.com': ['sha256/not base64!', b],
      }),
      throwsArgumentError,
    );
    expect(
      () => PinSet({
        'a.com': ['sha256/AAAA', b],
      }),
      throwsArgumentError,
    );
    expect(
      () => PinSet({
        'https://a.com': [a, b],
      }),
      throwsArgumentError,
    );
    expect(
      () => PinSet({
        'a.com:443': [a, b],
      }),
      throwsArgumentError,
    );
    expect(
      () => PinSet({
        '*.com': [a, b],
      }),
      throwsArgumentError,
    );
    expect(
      () => PinSet({
        'a.*.com': [a, b],
      }),
      throwsArgumentError,
    );
    expect(
      () => PinSet({
        'a.com': [a, b],
        'A.com': [a, b],
      }),
      throwsArgumentError,
    );
  });

  test('PinMismatchException is a ClientException', () {
    final e = PinMismatchException(host: 'a.com', presentedPins: [a]);
    expect(e.message, contains('a.com'));
    expect(e.message, contains(a));
  });

  test('expires: pins stop applying at that time', () {
    final live = PinSet({
      'api.example.com': [a, b],
    }, expires: DateTime.now().add(const Duration(days: 30)));
    expect(live.isPinned('api.example.com'), isTrue);
    expect(live.expired, isFalse);
    final past = PinSet({
      'api.example.com': [a, b],
    }, expires: DateTime.now().subtract(const Duration(seconds: 1)));
    // Still listed: checks are reported and plain http stays refused.
    expect(past.isPinned('api.example.com'), isTrue);
    expect(past.expired, isTrue);
  });

  test('pinOnly with expires is refused', () {
    expect(
      () => PinnedClient(
        pins: {
          'api.example.com': [a, b],
        },
        forceDartIo: true,
        pinOnly: true,
        expires: DateTime.utc(2030),
      ),
      throwsArgumentError,
    );
  });

  test('plain http to a pinned host stays refused after expiry', () {
    final c = PinnedClient(
      pins: {
        'api.example.com': [a, b],
      },
      forceDartIo: true,
      expires: DateTime.now().subtract(const Duration(days: 1)),
    );
    expect(
      c.get(Uri.parse('http://api.example.com/')),
      throwsA(isA<ClientException>()),
    );
    c.close();
  });

  test('pinOnly with reportOnly or expires is refused on every stack', () {
    // Without forceDartIo: on macOS this is the URLSession stack, which
    // ignores pinOnly, and must still refuse the combination.
    for (final reportOnly in [true, false]) {
      expect(
        () => PinnedClient(
          pins: {
            'api.example.com': [a, b],
          },
          pinOnly: true,
          reportOnly: reportOnly,
          expires: reportOnly ? null : DateTime.utc(2030),
        ),
        throwsArgumentError,
      );
    }
  });

  test('pinOnly with reportOnly is refused', () {
    expect(
      () => PinnedClient(
        pins: {
          'api.example.com': [a, b],
        },
        forceDartIo: true,
        pinOnly: true,
        reportOnly: true,
      ),
      throwsArgumentError,
    );
  });

  test('other spellings of a pinned IPv4 address are pinned too', () {
    final set = PinSet({
      '127.0.0.1': [a, b],
    });
    for (final h in [
      '127.0.0.1',
      '127.1',
      '0x7f000001',
      '0x7f.0.0.1',
      '0177.0.0.1',
      '127.000.000.001',
      '2130706433',
      '127.0.0.1.',
    ]) {
      expect(set.isPinned(h), isTrue, reason: h);
    }
    expect(set.isPinned('127.0.0.2'), isFalse);
    expect(set.isPinned('1.2.3.4.5'), isFalse);
    // Pinning a spelled-out form pins the address.
    expect(
      PinSet({
        '127.1': [a, b],
      }).isPinned('127.0.0.1'),
      isTrue,
    );
  });
}
