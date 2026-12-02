import 'dart:io';

/// Pins computed by openssl (see fixtures/README.md).
final expectedPins = {
  for (final line in File('test/fixtures/expected-pins.txt').readAsLinesSync())
    if (line.contains('sha256/')) line.split(' ')[0]: line.split(' ')[1],
};

String pem(String name) => File('test/fixtures/$name.pem').readAsStringSync();

/// A pin that matches nothing (valid format).
const unknownPin = 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
