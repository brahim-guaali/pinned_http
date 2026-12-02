import 'dart:io';

/// Pins computed by openssl (see fixtures/README.md).
final expectedPins = {
  for (final line in File('test/fixtures/expected-pins.txt').readAsLinesSync())
    if (line.contains('sha256/')) line.split(' ')[0]: line.split(' ')[1],
};

String pem(String name) => File('test/fixtures/$name.pem').readAsStringSync();

/// A pin that matches nothing (valid format).
const unknownPin = 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const otherUnknownPin = 'sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=';

/// Why tests that need `*.localhost` names are skipped here, or `null`.
/// macOS and systemd-resolved (Linux) resolve every `*.localhost` name to
/// loopback; Windows does not.
final String? noLocalhostSubdomains = Platform.isWindows
    ? 'Windows does not resolve *.localhost names'
    : null;

/// The test CA, passed as `extraRootCertificates` so the default path
/// (normal validation, then the pin) accepts the `ca-*` fixtures.
final testRoots = [pem('test-ca')];

/// The private key file of a fixture certificate.
String keyOf(String cert) =>
    const {
      'ca-localhost': 'localhost-rsa',
      'ca-other': 'other-ec',
      'ca-backup': 'backup-rsa',
      'expired-localhost': 'localhost-rsa',
    }[cert] ??
    cert;
