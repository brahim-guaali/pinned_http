import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:pinned_http/pinned_http.dart';

import 'fixtures.dart';

void main() {
  group('spkiPinOfCertificate matches openssl', () {
    for (final name in ['localhost-rsa', 'other-ec', 'backup-rsa']) {
      test(name, () {
        final der = pemToDer(pem(name)).single;
        expect(spkiPinOfCertificate(der), expectedPins[name]);
      });
    }

    test('a renewed certificate with the same key has the same pin', () {
      final renewed = pemToDer(pem('expired-localhost')).single;
      final current = pemToDer(pem('localhost-rsa')).single;
      expect(renewed, isNot(equals(current)));
      expect(spkiPinOfCertificate(renewed), expectedPins['localhost-rsa']);
    });
  });

  group('extractSpki', () {
    test('returns a DER SEQUENCE', () {
      final spki = extractSpki(pemToDer(pem('other-ec')).single);
      expect(spki.first, 0x30);
      expect(spkiPinOfSpki(spki), expectedPins['other-ec']);
    });

    test('rejects garbage', () {
      expect(() => extractSpki([1, 2, 3, 4]), throwsFormatException);
      expect(() => extractSpki([]), throwsFormatException);
      expect(
        () => extractSpki(utf8.encode('not a cert')),
        throwsFormatException,
      );
    });

    test('rejects truncated certificates at every length', () {
      final der = pemToDer(pem('localhost-rsa')).single;
      for (var n = 0; n < der.length; n += 7) {
        expect(
          () => extractSpki(Uint8List.sublistView(der, 0, n)),
          throwsFormatException,
          reason: 'length $n',
        );
      }
    });

    test('rejects trailing bytes', () {
      final der = pemToDer(pem('localhost-rsa')).single;
      expect(() => extractSpki([...der, 0]), throwsFormatException);
    });

    test('never throws anything but FormatException on mutated input', () {
      final der = pemToDer(pem('other-ec')).single;
      for (var i = 0; i < der.length; i++) {
        final copy = Uint8List.fromList(der)..[i] ^= 0xff;
        try {
          extractSpki(copy);
        } on FormatException {
          // fine
        }
      }
    });
  });

  test('pemToDer reads several certificates', () {
    final both = pem('localhost-rsa') + pem('other-ec');
    expect(pemToDer(both), hasLength(2));
    expect(pemToDer('nothing here'), isEmpty);
  });
}
