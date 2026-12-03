// ignore_for_file: depend_on_referenced_packages (cronet_http and the add-on come from pubspec_overrides.yaml)
// Device self-test for the reading point. Not part of the demo UI.
//
// flutter run -t lib/selftest.dart --dart-define=... (see tool/selftest.sh)
import 'dart:convert';
import 'dart:io';

import 'package:cronet_http/cronet_http.dart';
import 'package:cupertino_http/cupertino_http.dart';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:pinned_http_cronet/pinned_http_cronet.dart';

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
// A root PEM for the pinned clients' extraRootCertificates (Android 7.0
// lacks ISRG Root X1), base64.
const _extraRoot = String.fromEnvironment('EXTRA_ROOT_B64');
// A host that offers HTTP/3, with its pins computed at run time.
const _h3Url = String.fromEnvironment(
  'H3_URL',
  defaultValue: 'https://cloudflare-quic.com/',
);
const _h3Leaf = String.fromEnvironment('H3_LEAF');
const _h3Inter = String.fromEnvironment('H3_INTER');
const _unknown = 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _headers = {'Authorization': 'Bearer demo-token-123'};

final _lines = <String>[];
void _log(String s) {
  _lines.add(s);
  debugPrint('SELFTEST $s');
  // Release builds on a physical iPhone print nowhere a Mac can read, so
  // the lines also go to a file in the app's tmp folder
  // (`xcrun devicectl device copy from ... --source tmp/selftest.txt`).
  File(
    '${Directory.systemTemp.path}/selftest.txt',
  ).writeAsStringSync('${_lines.join('\n')}\n');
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
  } on HandshakeException catch (e) {
    // Normal validation refused the chain before the pin was looked at.
    return 'BLOCKED by validation ${e.toString().split('\n').first}';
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
    onPinCheck: (c) {
      checks.add(c);
      if (!c.trusted) {
        _log(
          'UNTRUSTED ${c.host} matched=${c.matched} '
          'leaf=${c.presentedPins.contains(_leaf)} pins=${c.presentedPins}',
        );
      }
    },
    findProxy: proxy == null ? null : (_) => 'PROXY $proxy',
    forceDartIo: io,
    extraRootCertificates: _extraRoot.isEmpty
        ? null
        : [utf8.decode(base64.decode(_extraRoot))],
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
  try {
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
  } on Exception catch (e) {
    _log('FAIL 3 checks: ${e.toString().split('\n').first}');
  }
  if (Platform.isAndroid) await _cronet(directHost);
  _log('DONE');
}

// C: the Cronet path (pinned_http_cronet). Pins are checked inside Cronet,
// against the whole verified chain, with the local trust anchor bypass off.
Future<void> _cronet(String directHost) async {
  Object? fallback;
  PinnedClient cronet(String host, List<String> pins, {ProtocolCallback? on}) =>
      cronetPinnedClient(
        pins: {host: pins},
        onProtocol: on,
        onFallback: (e) => fallback = e,
      );

  final probe = cronet(directHost, [_leaf, _backup]);
  _log(
    'C0 stack ${probe.stack.name}'
    '${fallback == null ? '' : ' (fallback: ${fallback.toString().split('\n').first})'}',
  );
  probe.close();
  if (probe.stack != PinStack.cronet) {
    _log('FAIL C0: expected cronet, got ${probe.stack.name}');
    return;
  }

  if (_reverseUrl.isNotEmpty) {
    // Needs mitmproxy's CA in the device's user store (debug builds of the
    // example trust user CAs): normal validation then accepts the proxy, and
    // only the pins stop it.
    final h = Uri.parse(_reverseUrl).host;
    await _case(
      'C1a unpinned Cronet via mitm (reverse)',
      'PASS',
      CronetClient.defaultCronetEngine(),
      _reverseUrl,
    );
    await _case(
      'C1b pinned Cronet via mitm (reverse)',
      'BLOCKED',
      cronet(h, [_leaf, _backup]),
      _reverseUrl,
    );
  }
  await _case(
    'C2a Cronet direct, current pin',
    'PASS',
    cronet(directHost, [_leaf, _backup]),
    _direct,
  );
  await _case(
    'C2b Cronet direct, only backup slot matches',
    'PASS',
    cronet(directHost, [_unknown, _leaf]),
    _direct,
  );
  await _case(
    'C2c Cronet direct, no pin matches',
    'BLOCKED',
    cronet(directHost, [_unknown, _backup]),
    _direct,
  );
  await _case(
    'C2d Cronet intermediate pin only (whole chain checked)',
    'PASS',
    cronet(directHost, [_unknown, _inter]),
    _direct,
  );

  if (_h3Leaf.isNotEmpty && _h3Inter.isNotEmpty) {
    final protocols = <String>[];
    final h3Host = Uri.parse(_h3Url).host;
    final c = cronet(h3Host, [
      _h3Leaf,
      _h3Inter,
    ], on: (r) => protocols.add(r.protocol));
    try {
      for (var i = 0; i < 3; i++) {
        await c.get(Uri.parse(_h3Url));
      }
      _log(
        '${protocols.contains('h3') ? 'OK  ' : 'FAIL'} C3 Cronet h3 pinned '
        '$h3Host: protocols $protocols',
      );
    } on Object catch (e) {
      _log(
        'FAIL C3 Cronet h3 pinned $h3Host: ${e.toString().split('\n').first}',
      );
    } finally {
      c.close();
    }
    await _case(
      'C3b Cronet h3 host, no pin matches',
      'BLOCKED',
      cronet(h3Host, [_unknown, _backup]),
      _h3Url,
    );
  } else {
    _log('SKIP C3 h3: no H3_LEAF/H3_INTER (see tool/selftest.sh)');
  }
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
