// The redirect rules shared by the URLSession and Cronet paths.
import 'package:http/http.dart' as http;
import 'package:pinned_http/pinned_http.dart';
import 'package:pinned_http/src/redirects.dart';
import 'package:test/test.dart';

import 'fixtures.dart';

void main() {
  final pins = PinSet({
    'api.example.com': [
      unknownPin,
      'sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=',
    ],
  });

  /// A fake stack: answers by path, records what each hop sent.
  Future<http.StreamedResponse> Function(http.BaseRequest) fake(
    List<String> log,
    Map<String, http.Response> answers,
  ) => (hop) async {
    expect(hop.followRedirects, isFalse);
    final body = await hop.finalize().bytesToString();
    final auth = hop.headers['authorization'] ?? '-';
    log.add('${hop.method} ${hop.url} auth=$auth body=$body');
    final a = answers[hop.url.toString()] ?? http.Response('ok', 200);
    return http.StreamedResponse(
      Stream.value(a.bodyBytes),
      a.statusCode,
      headers: a.headers,
      request: hop,
    );
  };

  test('same origin keeps credentials, another origin loses them', () async {
    final log = <String>[];
    final r = await sendFollowingRedirects(
      http.Request('GET', Uri.parse('https://api.example.com/a'))
        ..headers['Authorization'] = 'Bearer t',
      pins,
      fake(log, {
        'https://api.example.com/a': http.Response(
          '',
          301,
          headers: {'location': '/b'},
        ),
        'https://api.example.com/b': http.Response(
          '',
          302,
          headers: {'location': 'https://cdn.example.net/c'},
        ),
      }),
    );
    expect(await r.stream.bytesToString(), 'ok');
    expect(log, [
      'GET https://api.example.com/a auth=Bearer t body=',
      'GET https://api.example.com/b auth=Bearer t body=',
      'GET https://cdn.example.net/c auth=- body=',
    ]);
    expect(
      (r as http.BaseResponseWithUrl).url,
      Uri.parse('https://cdn.example.net/c'),
    );
    expect(r.request!.url, Uri.parse('https://api.example.com/a'));
  });

  test('a port change is another origin', () async {
    final log = <String>[];
    await sendFollowingRedirects(
      http.Request('GET', Uri.parse('https://api.example.com/a'))
        ..headers['Authorization'] = 'Bearer t',
      pins,
      fake(log, {
        'https://api.example.com/a': http.Response(
          '',
          307,
          headers: {'location': 'https://api.example.com:8443/b'},
        ),
      }),
    );
    expect(log.last, 'GET https://api.example.com:8443/b auth=- body=');
  });

  test('refuses a hop to http on a pinned host before sending it', () async {
    final log = <String>[];
    await expectLater(
      sendFollowingRedirects(
        http.Request('GET', Uri.parse('https://cdn.example.net/x')),
        pins,
        fake(log, {
          'https://cdn.example.net/x': http.Response(
            '',
            302,
            headers: {'location': 'http://API.example.com/y'},
          ),
        }),
      ),
      throwsA(isA<http.ClientException>()),
    );
    expect(log, hasLength(1));
  });

  test('POST: 307 comes back, 303 becomes a GET without a body', () async {
    final log = <String>[];
    final answers = {
      'https://api.example.com/307': http.Response(
        '',
        307,
        headers: {'location': '/z'},
      ),
      'https://api.example.com/303': http.Response(
        '',
        303,
        headers: {'location': '/z'},
      ),
    };
    final r = await sendFollowingRedirects(
      http.Request('POST', Uri.parse('https://api.example.com/307'))
        ..body = 'x',
      pins,
      fake(log, answers),
    );
    expect(r.statusCode, 307);
    await sendFollowingRedirects(
      http.Request('POST', Uri.parse('https://api.example.com/303'))
        ..body = 'x',
      pins,
      fake(log, answers),
    );
    expect(log, [
      'POST https://api.example.com/307 auth=- body=x',
      'POST https://api.example.com/303 auth=- body=x',
      'GET https://api.example.com/z auth=- body=',
    ]);
  });

  test('stops at maxRedirects', () async {
    await expectLater(
      sendFollowingRedirects(
        http.Request('GET', Uri.parse('https://api.example.com/loop'))
          ..maxRedirects = 3,
        pins,
        fake([], {
          'https://api.example.com/loop': http.Response(
            '',
            302,
            headers: {'location': '/loop'},
          ),
        }),
      ),
      throwsA(isA<http.ClientException>()),
    );
  });

  test('followRedirects false returns the 3xx as is', () async {
    final r = await sendFollowingRedirects(
      http.Request('GET', Uri.parse('https://api.example.com/a'))
        ..followRedirects = false,
      pins,
      fake([], {
        'https://api.example.com/a': http.Response(
          '',
          302,
          headers: {'location': '/b'},
        ),
      }),
    );
    expect(r.statusCode, 302);
  });
}
