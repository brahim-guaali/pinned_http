// ignore_for_file: depend_on_referenced_packages (cronet_http comes from pubspec_overrides.yaml)
// Native pin config probe: do Android Network Security Config <pin-set> and
// iOS NSPinnedDomains pin the platform clients with no package? And do they
// reach dart:io? Plain clients only, no pinned_http. See tool/native_config.sh.
import 'dart:io';

import 'package:cronet_http/cronet_http.dart';
import 'package:cupertino_http/cupertino_http.dart';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

const _url = String.fromEnvironment('URL', defaultValue: 'https://httpbin.org/get');
const _proxy = String.fromEnvironment('PROXY'); // dart:io only reads it here
const _variant = String.fromEnvironment('VARIANT', defaultValue: '?');

Future<String> _get(String name, http.Client c) async {
  try {
    final r = await c.get(Uri.parse(_url),
        headers: {'Authorization': 'Bearer demo-token-123'});
    return '$name: PASS ${r.statusCode}';
  } on Object catch (e) {
    return '$name: BLOCKED ${e.runtimeType} ${e.toString().split('\n').first}';
  } finally {
    c.close();
  }
}

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final out = <String>['variant $_variant url $_url'];
  final io = HttpClient();
  if (_proxy.isNotEmpty) io.findProxy = (_) => 'PROXY $_proxy';
  out.add(await _get('dart:io IOClient', IOClient(io)));
  if (Platform.isAndroid) {
    out.add(await _get('cronet_http', CronetClient.defaultCronetEngine()));
  } else {
    out.add(await _get('cupertino_http',
        CupertinoClient.defaultSessionConfiguration()));
  }
  for (final l in out) {
    debugPrint('PROBE $l');
  }
  // Also kept in the app's temp folder (read with simctl get_app_container).
  File('${Directory.systemTemp.path}/probe.txt')
      .writeAsStringSync(out.map((l) => 'PROBE $l\n').join());
  runApp(MaterialApp(home: Scaffold(body: Text(out.join('\n')))));
}
