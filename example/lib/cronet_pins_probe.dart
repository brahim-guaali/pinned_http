// ignore_for_file: depend_on_referenced_packages (cronet_http comes from the git override)
// Probe for CronetEngine.build(publicKeyPins:) (dart-lang/http#2143), with no
// pinned_http code: right, backup and wrong pins, includeSubdomains, expiry,
// an intermediate pin, and an intercepting proxy with a system CA.
// Run with tool/cronet_pins_probe.sh.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cronet_http/cronet_http.dart';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:pinned_http/pinned_http.dart' show spkiPinOfCertificate;

const _inter = String.fromEnvironment('INTER'); // sha256/... of www.google.com's CA 1
const _mode = String.fromEnvironment('MODE', defaultValue: 'direct');
const _host = 'www.google.com';

Uint8List _raw(String pin) => base64.decode(pin.substring('sha256/'.length));
final _wrong = Uint8List(32);
final _wrong2 = Uint8List(32)..[0] = 1;

Future<String> _run(String name, List<PublicKeyPins>? pins,
    {bool? bypass}) async {
  final engine = CronetEngine.build(
    publicKeyPins: pins,
    enablePublicKeyPinningBypassForLocalTrustAnchors: bypass,
  );
  final c = CronetClient.fromCronetEngine(engine, closeEngine: true);
  try {
    final r = await c.get(Uri.https(_host, '/generate_204'));
    return '$name: PASS ${r.statusCode}';
  } on Object catch (e) {
    return '$name: BLOCKED ${e.toString().split('\n').first}';
  } finally {
    c.close();
  }
}

PublicKeyPins _p(String host, List<Uint8List> pins,
        {bool sub = false, Duration ttl = const Duration(days: 1)}) =>
    PublicKeyPins(
      host: host,
      pinsSha256: pins,
      includeSubdomains: sub,
      expirationDate: DateTime.now().add(ttl),
    );

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  // The real leaf key, read directly (dart:io ignores the system proxy).
  final s = await SecureSocket.connect(_host, 443);
  final leaf = _raw(spkiPinOfCertificate(s.peerCertificate!.der));
  s.destroy();
  final out = <String>['mode $_mode'];
  Future<void> run(String n, List<PublicKeyPins>? p, {bool? bypass}) async =>
      out.add(await _run(n, p, bypass: bypass));
  if (_mode == 'direct') {
    await run('D0 no pins', null);
    await run('D1 right pin first', [_p(_host, [leaf, _wrong])]);
    await run('D2 right pin as backup', [_p(_host, [_wrong, leaf])]);
    await run('D3 no pin matches', [_p(_host, [_wrong, _wrong2])]);
    await run('D4 parent pinned, includeSubdomains: true',
        [_p('google.com', [_wrong, _wrong2], sub: true)]);
    await run('D5 parent pinned, includeSubdomains: false',
        [_p('google.com', [_wrong, _wrong2])]);
    await run('D6 wrong pins, expired',
        [_p(_host, [_wrong, _wrong2], ttl: const Duration(days: -1))]);
    if (_inter.isNotEmpty) {
      await run('D7 intermediate pin only', [_p(_host, [_raw(_inter), _wrong])]);
    }
  } else {
    await run('M0 no pins (intercepted?)', null);
    await run('M1 real pins, bypass false',
        [_p(_host, [leaf, _wrong])], bypass: false);
    await run('M2 real pins, bypass default',
        [_p(_host, [leaf, _wrong])]);
  }
  for (final l in out) {
    debugPrint('PROBE $l');
  }
  runApp(MaterialApp(home: Scaffold(body: Text(out.join('\n')))));
}
