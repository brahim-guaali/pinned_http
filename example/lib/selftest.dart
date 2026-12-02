// Device self-test for the reading point. Not part of the demo UI.
//
// flutter run -t lib/selftest.dart --dart-define=... (see tool/selftest.sh)
import 'dart:convert';
import 'dart:io';

import 'package:cupertino_http/cupertino_http.dart';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:pinned_http/pinned_http.dart';

const _reverseUrl = String.fromEnvironment('REVERSE_URL'); // mitm reverse proxy
const _proxy = String.fromEnvironment('PROXY'); // mitm forward proxy (dart:io)
const _direct = String.fromEnvironment(
  'DIRECT_URL',
  defaultValue: 'https://httpbin.org/get',
);
const _leaf = String.fromEnvironment('LEAF');
const _inter = String.fromEnvironment('INTER');
const _backup = String.fromEnvironment('BACKUP');
const _trustCa = String.fromEnvironment('TRUST_CA_B64');
const _unknown = 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _headers = {'Authorization': 'Bearer demo-token-123'};

final _lines = <String>[];
void _log(String s) {
  _lines.add(s);
  debugPrint('SELFTEST $s');
}

http.Client _plain({String? proxy}) {
  if ((Platform.isIOS || Platform.isMacOS) && proxy == null) {
    return CupertinoClient.defaultSessionConfiguration();
  }
  final ctx = SecurityContext(withTrustedRoots: true);
  if (_trustCa.isNotEmpty) {
    ctx.setTrustedCertificatesBytes(base64.decode(_trustCa));
  }
  final io = HttpClient(context: ctx);
  if (proxy != null) io.findProxy = (_) => 'PROXY $proxy';
  return IOClient(io);
}

Future<String> _get(http.Client c, String url) async {
  try {
    final r = await c.get(Uri.parse(url), headers: _headers);
    return 'PASS ${r.statusCode}';
  } on PinMismatchException catch (e) {
    return 'BLOCKED pin mismatch ${e.presentedPins}';
  } on Object catch (e) {
    return 'ERROR ${e.runtimeType} ${e.toString().split('\n').first}';
  } finally {
    c.close();
  }
}

Future<void> _case(
  String name,
  String expect,
  http.Client c,
  String url,
) async {
  final got = await _get(c, url);
  final ok = got.startsWith(expect);
  _log('${ok ? 'OK  ' : 'FAIL'} $name: expected $expect, got $got');
}

Future<void> _run() async {
  final stack = (Platform.isIOS || Platform.isMacOS) ? 'URLSession' : 'dart:io';
  _log('platform ${Platform.operatingSystem} default stack $stack');
  final directHost = Uri.parse(_direct).host;
  final checks = <PinCheck>[];

  PinnedClient pinned(
    String host,
    List<String> pins, {
    String? proxy,
    bool io = false,
  }) => PinnedClient(
    pins: {host: pins},
    onPinCheck: checks.add,
    findProxy: proxy == null ? null : (_) => 'PROXY $proxy',
    forceDartIo: io,
  );

  if (_reverseUrl.isNotEmpty) {
    final h = Uri.parse(_reverseUrl).host;
    await _case(
      '1a unpinned via mitm (reverse)',
      'PASS',
      _plain(),
      _reverseUrl,
    );
    await _case(
      '1b pinned via mitm (reverse)',
      'BLOCKED',
      pinned(h, [_leaf, _backup]),
      _reverseUrl,
    );
  }
  if (_proxy.isNotEmpty) {
    await _case(
      '1c unpinned via mitm (proxy)',
      'PASS',
      _plain(proxy: _proxy),
      _direct,
    );
    await _case(
      '1d pinned via mitm (proxy)',
      'BLOCKED',
      pinned(directHost, [_leaf, _backup], proxy: _proxy, io: true),
      _direct,
    );
  }
  await _case(
    '2a pinned direct, current pin',
    'PASS',
    pinned(directHost, [_leaf, _backup]),
    _direct,
  );
  await _case(
    '2b pinned direct, only backup slot matches',
    'PASS',
    pinned(directHost, [_unknown, _leaf]),
    _direct,
  );
  await _case(
    '2c pinned direct, no pin matches',
    'BLOCKED',
    pinned(directHost, [_unknown, _backup]),
    _direct,
  );
  await _case(
    '2d intermediate pin only',
    stack == 'URLSession' ? 'PASS' : 'BLOCKED',
    pinned(directHost, [_unknown, _inter]),
    _direct,
  );

  // 3: every new connection is checked.
  checks.clear();
  final c = pinned(directHost, [_leaf, _backup]);
  for (var i = 0; i < 3; i++) {
    final r = http.Request('GET', Uri.parse(_direct))
      ..persistentConnection = false
      ..headers.addAll(_headers);
    await (await c.send(r)).stream.drain<void>();
  }
  final closeChecks = checks.length;
  checks.clear();
  for (var i = 0; i < 3; i++) {
    await c.get(Uri.parse(_direct));
  }
  c.close();
  _log(
    '3 checks: $closeChecks for 3 Connection:close requests, ${checks.length} for 3 more keep-alive requests ($stack)',
  );
  _log('DONE');
}

void main() {
  runApp(const MaterialApp(home: _Page()));
}

class _Page extends StatefulWidget {
  const _Page();
  @override
  State<_Page> createState() => _PageState();
}

class _PageState extends State<_Page> {
  @override
  void initState() {
    super.initState();
    _run().then((_) => setState(() {}));
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('pinned_http self-test')),
    body: ListView(
      padding: const EdgeInsets.all(12),
      children: [
        for (final l in _lines) Text(l, style: const TextStyle(fontSize: 12)),
      ],
    ),
  );
}
