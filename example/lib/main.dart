// pinned_http example: the same request through an unpinned client and a
// PinnedClient, side by side.
//
// flutter run \
//   --dart-define=URL=https://httpbin.org/get \
//   --dart-define=PINS=sha256/...,sha256/... \
//   --dart-define=PROXY=10.0.2.2:8080          # dart:io only (Android)
//   --dart-define=TRUST_CA_B64=...             # Android: trust a proxy CA in
//                                              # the unpinned client
import 'dart:convert';
import 'dart:io';

import 'package:cupertino_http/cupertino_http.dart';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:pinned_http/pinned_http.dart';

const _url = String.fromEnvironment(
  'URL',
  defaultValue: 'https://httpbin.org/get',
);
const _pins = String.fromEnvironment(
  'PINS',
  // Refresh with: dart run pinned_http:pins httpbin.org
  defaultValue:
      'sha256/FgTQKWduJzm+EU9DWM6ND0SAfAZX/4FkKyqoM34Nqzw=,' // leaf
      'sha256/Az4eIYs4b+DZ4hAyx128UVuxLxXXrmj1BlF+135CQLY=', // backup
);
const _proxy = String.fromEnvironment('PROXY');
const _trustCa = String.fromEnvironment('TRUST_CA_B64');
const _autorun = bool.fromEnvironment('AUTORUN', defaultValue: true);

void main() => runApp(const ExampleApp());

class ExampleApp extends StatelessWidget {
  const ExampleApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'pinned_http',
    theme: ThemeData(colorSchemeSeed: Colors.teal, useMaterial3: true),
    home: const DemoPage(),
  );
}

class DemoPage extends StatefulWidget {
  const DemoPage({super.key});

  @override
  State<DemoPage> createState() => _DemoPageState();
}

class _Result {
  _Result(this.ok, this.text);
  final bool ok;
  final String text;
}

class _DemoPageState extends State<DemoPage> {
  final Uri url = Uri.parse(_url);
  _Result? plain;
  _Result? pinned;
  bool running = false;

  String Function(Uri)? get _findProxy =>
      _proxy.isEmpty ? null : (_) => 'PROXY $_proxy';

  http.Client _plainClient() {
    if (Platform.isIOS || Platform.isMacOS) {
      return CupertinoClient.defaultSessionConfiguration();
    }
    final context = SecurityContext(withTrustedRoots: true);
    if (_trustCa.isNotEmpty) {
      context.setTrustedCertificatesBytes(base64.decode(_trustCa));
    }
    final io = HttpClient(context: context);
    if (_findProxy != null) io.findProxy = _findProxy;
    return IOClient(io);
  }

  http.Client _pinnedClient() => PinnedClient(
    pins: {url.host: _pins.split(',')},
    findProxy: _findProxy,
    onPinCheck: (c) => debugPrint('PINNED_HTTP_CHECK $c'),
  );

  Future<_Result> _call(String name, http.Client client) async {
    try {
      final r = await client.get(
        url,
        headers: {'Authorization': 'Bearer demo-token-123'},
      );
      return _Result(true, 'HTTP ${r.statusCode}, ${r.body.length} bytes');
    } on PinMismatchException catch (e) {
      return _Result(
        false,
        'Blocked: pin mismatch\n${e.presentedPins.join('\n')}',
      );
    } on Object catch (e) {
      return _Result(false, 'Failed: $e');
    } finally {
      client.close();
    }
  }

  Future<void> _run() async {
    setState(() => running = true);
    final a = await _call('plain', _plainClient());
    final b = await _call('pinned', _pinnedClient());
    debugPrint(
      'PINNED_HTTP_RESULT plain ok=${a.ok} ${a.text.split('\n').first}',
    );
    debugPrint(
      'PINNED_HTTP_RESULT pinned ok=${b.ok} ${b.text.split('\n').first}',
    );
    setState(() {
      plain = a;
      pinned = b;
      running = false;
    });
  }

  @override
  void initState() {
    super.initState();
    if (_autorun) _run();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(title: const Text('pinned_http')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Text(url.toString(), style: theme.textTheme.bodySmall),
          if (_proxy.isNotEmpty)
            Text('via proxy $_proxy', style: theme.textTheme.bodySmall),
          const SizedBox(height: 16),
          _Tile(title: 'Unpinned client', result: plain),
          const SizedBox(height: 12),
          _Tile(title: 'PinnedClient', result: pinned),
          const SizedBox(height: 24),
          FilledButton(
            onPressed: running ? null : _run,
            child: Text(running ? 'Sending…' : 'Send both again'),
          ),
        ],
      ),
    );
  }
}

class _Tile extends StatelessWidget {
  const _Tile({required this.title, required this.result});
  final String title;
  final _Result? result;

  @override
  Widget build(BuildContext context) {
    final r = result;
    final color = r == null
        ? Theme.of(context).colorScheme.outline
        : r.ok
        ? Colors.green.shade700
        : Colors.red.shade700;
    return Card(
      child: ListTile(
        leading: Icon(
          r == null
              ? Icons.hourglass_empty
              : (r.ok ? Icons.check_circle : Icons.block),
          color: color,
        ),
        title: Text(title),
        subtitle: Text(r?.text ?? '…'),
      ),
    );
  }
}
