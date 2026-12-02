// dart run pinned_http:pins <host>[:port] [--file cert.pem]
//
// Prints the SPKI pins of the certificates a host presents, leaf first.
import 'dart:convert';
import 'dart:io';

import 'package:pinned_http/src/spki.dart';

Future<void> main(List<String> args) async {
  if (args.isEmpty || args.contains('-h') || args.contains('--help')) {
    stdout.writeln(_usage);
    exit(args.isEmpty ? 64 : 0);
  }
  if (args.first == '--file') {
    if (args.length < 2) _fail('--file needs a path');
    final text = File(args[1]).readAsStringSync();
    final ders = pemToDer(text);
    if (ders.isEmpty) _fail('No PEM certificate in ${args[1]}');
    for (var i = 0; i < ders.length; i++) {
      stdout.writeln(
        '${i == 0 ? 'cert' : 'cert $i'}  ${spkiPinOfCertificate(ders[i])}',
      );
    }
    return;
  }

  final target = args.first;
  final colon = target.lastIndexOf(':');
  final host = colon > 0 ? target.substring(0, colon) : target;
  final port = colon > 0 ? int.tryParse(target.substring(colon + 1)) : 443;
  if (port == null) _fail('Bad port in $target');

  // The leaf, through dart:io itself.
  X509Certificate? leaf;
  try {
    final socket = await SecureSocket.connect(
      host,
      port,
      onBadCertificate: (_) => true,
      timeout: const Duration(seconds: 10),
    );
    leaf = socket.peerCertificate;
    socket.destroy();
  } on Object catch (e) {
    _fail('Could not connect to $host:$port: $e');
  }
  if (leaf == null) _fail('$host:$port presented no certificate');
  final leafPin = spkiPinOfCertificate(leaf.der);

  stdout.writeln('Pins for $host:$port (leaf first)\n');
  final chain = await _chainWithOpenssl(host, port);
  if (chain == null || chain.isEmpty) {
    _print(0, leaf.subject, leafPin, leaf.endValidity);
    stdout.writeln(
      '\n(Only the leaf: install openssl to see the whole chain.)',
    );
  } else {
    for (var i = 0; i < chain.length; i++) {
      _print(i, chain[i].subject, spkiPinOfCertificate(chain[i].der), null);
    }
    if (spkiPinOfCertificate(chain.first.der) != leafPin) {
      stdout.writeln('\nNote: dart:io saw a different leaf: $leafPin');
    }
  }
  stdout.writeln('''

Pin the leaf key (works on every platform) plus a backup key that is not
in this chain yet: generate the backup key pair now, keep it offline, and
pin its hash. On iOS and macOS an intermediate or root pin also works;
on the dart:io path (Android) only the leaf is checked.''');
}

void _print(int i, String subject, String pin, DateTime? expires) {
  final label = i == 0 ? 'leaf' : 'ca $i';
  stdout.writeln('$label  $pin');
  stdout.writeln(
    '      $subject${expires == null ? '' : '  (expires ${expires.toIso8601String().substring(0, 10)})'}',
  );
}

class _Cert {
  _Cert(this.subject, this.der);
  final String subject;
  final List<int> der;
}

Future<List<_Cert>?> _chainWithOpenssl(String host, int port) async {
  try {
    final p = await Process.start('openssl', [
      's_client',
      '-connect',
      '$host:$port',
      '-servername',
      host,
      '-showcerts',
    ]);
    p.stdin.close();
    final out = await p.stdout
        .transform(utf8.decoder)
        .join()
        .timeout(const Duration(seconds: 15));
    await p.exitCode.timeout(
      const Duration(seconds: 5),
      onTimeout: () {
        p.kill();
        return -1;
      },
    );
    final subjects = RegExp(
      r'^\s*\d+ s:(.*)$',
      multiLine: true,
    ).allMatches(out).map((m) => m.group(1)!.trim()).toList();
    final ders = pemToDer(out);
    return [
      for (var i = 0; i < ders.length; i++)
        _Cert(i < subjects.length ? subjects[i] : '', ders[i]),
    ];
  } on Object {
    return null;
  }
}

Never _fail(String message) {
  stderr.writeln('pins: $message');
  exit(1);
}

const _usage = '''
Prints the SPKI SHA-256 pins of a server's certificates, for pinned_http.

Usage:
  dart run pinned_http:pins <host>[:port]
  dart run pinned_http:pins --file <cert.pem>''';
