// parseProxySpec follows HttpClient's rules for findProxy answers.
import 'dart:convert';
import 'dart:io';

import 'package:pinned_http/src/io_connect.dart';
import 'package:test/test.dart';

void main() {
  test('DIRECT and empty mean direct', () {
    expect(parseProxySpec('DIRECT').single.host, isNull);
    expect(parseProxySpec('').single.host, isNull);
    expect(parseProxySpec(' ; ').single.host, isNull);
  });

  test('entries keep their order', () {
    final e = parseProxySpec(
      'PROXY a.example:8080; PROXY b.example:3128; DIRECT',
    );
    expect(e.map((p) => p.host), ['a.example', 'b.example', null]);
    expect(e.map((p) => p.port), [8080, 3128, null]);
  });

  test('IPv6 addresses lose their brackets', () {
    final e = parseProxySpec('PROXY [::1]:8080').single;
    expect(e.host, '::1');
    expect(e.port, 8080);
  });

  test('credentials become a Basic header value', () {
    final e = parseProxySpec('PROXY user:pa ss@proxy.example:8080').single;
    expect(e.host, 'proxy.example');
    expect(utf8.decode(base64.decode(e.auth!)), 'user:pa ss');
  });

  for (final bad in [
    'PROXY proxy.example',
    'PROXY proxy.example:',
    'PROXY :8080',
    'PROXY proxy.example:http',
    'PROXY @proxy.example:8080',
    'PROXY user@proxy.example:8080',
    'SOCKS proxy.example:1080',
    'direct',
  ]) {
    test('"$bad" is refused, as HttpClient refuses it', () {
      expect(() => parseProxySpec(bad), throwsA(isA<HttpException>()));
    });
  }
}
