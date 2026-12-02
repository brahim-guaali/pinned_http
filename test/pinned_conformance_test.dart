// The official package:http client suite run through the pinned dart:io
// stack: every request the suite sends to `http://localhost:<port>` goes to
// `https://pinned.localhost:<tls port>`, a TLS front that serves the
// localhost-rsa test certificate and forwards the bytes to the suite's plain
// server. `pinned.localhost` is pinned to that certificate's key, so each new
// connection goes through the pin check, and the suite checks everything
// else (bodies, streaming, headers, redirects, abort, close, isolates).
//
// The front rewrites the Host header back to `localhost:<port>`, and the
// response URL is mapped back, so the suite sees the server it started.
// Redirects to absolute `http://localhost` or `http://127.0.0.1` URLs leave
// the pinned host and go over the unpinned route, as they would in an app.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:http_client_conformance_tests/http_client_conformance_tests.dart';
import 'package:pinned_http/pinned_http.dart';
import 'package:test/test.dart';

import 'fixtures.dart';

const _front = 'pinned.localhost';

/// TLS fronts per plain port, in this isolate.
final _fronts = <int, Future<int>>{};
final _plainPortOf = <int, int>{};

/// Pin checks seen in this isolate, to prove the pinned route ran.
var pinChecks = 0;

Future<int> _tlsPortFor(int plainPort) =>
    _fronts[plainPort] ??= _startFront(plainPort);

Future<int> _startFront(int plainPort) async {
  final ctx = SecurityContext()
    ..useCertificateChain('test/fixtures/ca-localhost.pem')
    ..usePrivateKey('test/fixtures/localhost-rsa.key');
  final server = await SecureServerSocket.bind(
    InternetAddress.loopbackIPv4,
    0,
    ctx,
  );
  _plainPortOf[server.port] = plainPort;
  final from = ascii.encode('$_front:${server.port}');
  final to = ascii.encode('localhost:$plainPort');
  server.listen((downstream) async {
    // In the order the resolver gives (::1 first here), one at a time, so
    // two suite servers sharing a port number on ::1 and 127.0.0.1 cannot
    // race.
    Socket? upstream;
    for (final address in await InternetAddress.lookup('localhost')) {
      try {
        upstream = await Socket.connect(address, plainPort);
        break;
      } on SocketException {
        continue;
      }
    }
    if (upstream == null) {
      downstream.destroy();
      return;
    }
    final up = upstream;
    downstream
        .transform(_Replace(from, to))
        .listen(
          up.add,
          onDone: () => up.close().ignore(),
          onError: (Object _) => up.destroy(),
          cancelOnError: true,
        );
    upstream.listen(
      downstream.add,
      onDone: () => downstream.close().ignore(),
      onError: (Object _) => downstream.destroy(),
      cancelOnError: true,
    );
    // A peer that resets the connection ends the other side too.
    upstream.done.catchError((Object _) => downstream.destroy());
    downstream.done.catchError((Object _) => up.destroy());
  }, onError: (Object _) {});
  return server.port;
}

/// Replaces [from] with [to] in a byte stream, holding back only a tail that
/// could be the start of [from], so a streamed body is never delayed.
class _Replace extends StreamTransformerBase<Uint8List, List<int>> {
  _Replace(this.from, this.to);
  final List<int> from;
  final List<int> to;

  @override
  Stream<List<int>> bind(Stream<Uint8List> stream) async* {
    var held = <int>[];
    await for (final chunk in stream) {
      final data = [...held, ...chunk];
      final out = <int>[];
      var i = 0;
      while (i < data.length) {
        if (_matchesAt(data, i, from.length)) {
          out.addAll(to);
          i += from.length;
        } else if (_matchesAt(data, i, data.length - i)) {
          break; // a partial match at the end: wait for more
        } else {
          out.add(data[i++]);
        }
      }
      held = data.sublist(i);
      if (out.isNotEmpty) yield out;
    }
    if (held.isNotEmpty) yield held;
  }

  bool _matchesAt(List<int> data, int at, int n) {
    if (n <= 0 || n > from.length || at + n > data.length) return false;
    for (var k = 0; k < n; k++) {
      if (data[at + k] != from[k]) return false;
    }
    return true;
  }
}

/// Sends the suite's localhost requests to their TLS front through a
/// [PinnedClient] on the dart:io path, and maps the response back.
class _ViaPinnedFront extends http.BaseClient {
  _ViaPinnedFront()
    : _inner = PinnedClient(
        pins: {
          _front: [expectedPins['localhost-rsa']!, unknownPin],
        },
        onPinCheck: (c) {
          if (c.matched) pinChecks++;
        },
        forceDartIo: true,
        extraRootCertificates: testRoots,
      );

  final PinnedClient _inner;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    var url = request.url;
    if (url.isScheme('http') && url.host == 'localhost') {
      url = url.replace(
        scheme: 'https',
        host: _front,
        port: await _tlsPortFor(url.port),
      );
    }
    final body = request.finalize();
    final copy =
        _Copy(
            request.method,
            url,
            body,
            request is http.Abortable ? request.abortTrigger : null,
          )
          ..headers.addAll(request.headers)
          ..contentLength = request.contentLength
          ..followRedirects = request.followRedirects
          ..maxRedirects = request.maxRedirects
          ..persistentConnection = request.persistentConnection;
    final http.StreamedResponse response;
    try {
      response = await _inner.send(copy);
    } on http.ClientException catch (e) {
      if (e is PinMismatchException || e is http.RequestAbortedException) {
        rethrow;
      }
      throw http.ClientException(e.message, request.url);
    }
    final answered = (response as http.BaseResponseWithUrl).url;
    final plain = _plainPortOf[answered.port];
    return _Mapped(
      response,
      request,
      answered.host == _front && plain != null
          ? answered.replace(scheme: 'http', host: 'localhost', port: plain)
          : answered,
    );
  }

  @override
  void close() => _inner.close();
}

class _Copy extends http.BaseRequest with http.Abortable {
  _Copy(super.method, super.url, this._body, this.abortTrigger);
  final Stream<List<int>> _body;
  @override
  final Future<void>? abortTrigger;
  @override
  http.ByteStream finalize() {
    super.finalize();
    return http.ByteStream(_body);
  }
}

class _Mapped extends IOStreamedResponse implements http.BaseResponseWithUrl {
  _Mapped(http.StreamedResponse r, http.BaseRequest request, this.url)
    : super(
        r.stream,
        r.statusCode,
        contentLength: r.contentLength,
        request: request,
        headers: r.headers,
        isRedirect: r.isRedirect,
        persistentConnection: r.persistentConnection,
        reasonPhrase: r.reasonPhrase,
      );
  @override
  final Uri url;
}

void main() {
  test(
    'the front really goes through the pin check',
    skip: noLocalhostSubdomains,
    () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((r) => r.response.close());
      final before = pinChecks;
      final c = _ViaPinnedFront();
      final r = await c.get(Uri.http('localhost:${server.port}', '/'));
      expect(r.statusCode, 200);
      expect(pinChecks, greaterThan(before));
      c.close();
      await server.close(force: true);
    },
  );

  // Windows does not resolve `*.localhost` names, so the front cannot be
  // reached there; the pinned dart:io path is still covered on Windows by
  // use_cases_test.dart. Registered conditionally because some upstream
  // tests set `skip: false`, which overrides a group-level skip.
  if (Platform.isWindows) return;
  group('pinned dart:io path, through a TLS front', () {
    testRequestBody(_ViaPinnedFront.new);
    testRequestBodyStreamed(_ViaPinnedFront.new);
    // IOClient in http 1.6.0 sends `transfer-encoding: chunked` for a
    // StreamedRequest with no body (dart-lang/sdk#60333); plain IOClient
    // fails these two the same way, and http's next release fixes it.
    group('', () {
      testBodylessRequests(_ViaPinnedFront.new);
    }, skip: 'IOClient 1.6.0 limitation, same as plain IOClient');
    testResponseBody(_ViaPinnedFront.new);
    testResponseBodyStreamed(_ViaPinnedFront.new, supportsAbort: true);
    testRequestHeaders(_ViaPinnedFront.new);
    testRequestMethods(_ViaPinnedFront.new, preservesMethodCase: false);
    testResponseHeaders(
      _ViaPinnedFront.new,
      correctlyHandlesNullHeaderValues: false,
    );
    testResponseStatusLine(_ViaPinnedFront.new);
    // Absolute redirects to http://localhost leave the front, so to the suite
    // they look cross-origin (credentials and cookies are dropped, as they
    // should be) and scheme-relative ones keep https; the cross-host cases
    // run in mode (a) and in use_cases_test.dart over TLS instead.
    testRedirect(_ViaPinnedFront.new);
    testServerErrors(_ViaPinnedFront.new);
    testCompressedResponseBody(_ViaPinnedFront.new);
    testMultipleClients(_ViaPinnedFront.new);
    testMultipartRequests(_ViaPinnedFront.new, supportsMultipartRequest: true);
    testClose(_ViaPinnedFront.new);
    testIsolate(_ViaPinnedFront.new);
    testRequestCookies(_ViaPinnedFront.new, canSendCookieHeaders: true);
    testResponseCookies(_ViaPinnedFront.new, canReceiveSetCookieHeaders: true);
    testAbort(_ViaPinnedFront.new, supportsAbort: true);
  }, skip: noLocalhostSubdomains);
}
