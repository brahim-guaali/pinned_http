// The dart:io path: Android, Linux, Windows, and anywhere `forceDartIo` is set.
import 'dart:async';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

import 'pins.dart';
import 'spki.dart';

/// Sends requests to pinned hosts through an [HttpClient] that trusts no
/// certificate authority, so `badCertificateCallback` runs for every new TLS
/// connection and accepts it only when the leaf's SPKI matches a pin and the
/// leaf is within its validity dates. Requests to hosts that are not pinned
/// go through a normal [HttpClient] with the system's trust store.
///
/// Redirects are followed here, one hop at a time, so that every hop is
/// routed again: a redirect from an unpinned host into a pinned one is
/// pin-checked, and one from a pinned host to an unpinned one gets normal
/// validation.
///
/// `HttpClient` speaks HTTP/1.1 only, so `onProtocol` always gets `http/1.1`,
/// once per hop, when that hop's response body has been read or drained.
class IoPinnedClient extends http.BaseClient {
  /// Creates the dart:io client for [_pins].
  IoPinnedClient(
    this._pins, {
    PinCheckCallback? onPinCheck,
    ProtocolCallback? onProtocol,
    String Function(Uri url)? findProxy,
  }) : _onPinCheck = onPinCheck,
       _onProtocol = onProtocol {
    final pinned = HttpClient(context: SecurityContext(withTrustedRoots: false))
      ..badCertificateCallback = _check;
    final plain = HttpClient();
    if (findProxy != null) {
      pinned.findProxy = findProxy;
      plain.findProxy = findProxy;
    }
    _pinned = IOClient(pinned);
    _plain = IOClient(plain);
  }

  final PinSet _pins;
  final PinCheckCallback? _onPinCheck;
  final ProtocolCallback? _onProtocol;
  late final IOClient _pinned;
  late final IOClient _plain;

  /// The latest failed check per host, with when it happened. A failed
  /// request to that host that started before it is a pin mismatch.
  final _mismatches = <String, (DateTime, List<String>)>{};

  bool _check(X509Certificate cert, String host, int port) {
    final presented = <String>[];
    var matched = false;
    try {
      presented.add(spkiPinOfCertificate(cert.der));
      final pins = _pins.forHost(host);
      final now = DateTime.now();
      matched =
          pins != null &&
          pins.contains(presented.first) &&
          !now.isBefore(cert.startValidity) &&
          !now.isAfter(cert.endValidity);
    } on FormatException {
      matched = false;
    }
    if (!matched) {
      _mismatches[host.toLowerCase()] = (DateTime.now(), presented);
    }
    reportPinCheck(
      _onPinCheck,
      PinCheck(
        host: host,
        port: port,
        matched: matched,
        presentedPins: List.unmodifiable(presented),
        stack: PinStack.dartIo,
      ),
    );
    return matched;
  }

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final follow =
        request.followRedirects &&
        (request.method == 'GET' || request.method == 'HEAD');
    final body = await request.finalize().toBytes();
    var url = request.url;
    for (var hops = 0; ; hops++) {
      final hop = http.Request(request.method, url)
        ..headers.addAll(request.headers)
        ..followRedirects = false
        ..persistentConnection = request.persistentConnection;
      if (body.isNotEmpty) hop.bodyBytes = body;
      final response = await _sendOne(hop);
      final location = response.headers['location'];
      if (!follow || !_isRedirect(response.statusCode) || location == null) {
        return _reportingDone(response, url);
      }
      await response.stream.drain<void>();
      _report(url);
      if (hops >= request.maxRedirects) {
        throw http.ClientException('Redirect limit exceeded', request.url);
      }
      url = url.resolve(location);
      if (url.isScheme('http') && _pins.isPinned(url.host)) {
        throw http.ClientException(
          'Redirect to a pinned host over plain http',
          url,
        );
      }
    }
  }

  void _report(Uri url) => reportProtocol(
    _onProtocol,
    ProtocolReport(url: url, protocol: 'http/1.1', stack: PinStack.dartIo),
  );

  /// [response], with [_report] called once its body has been read.
  http.StreamedResponse _reportingDone(
    http.StreamedResponse response,
    Uri url,
  ) {
    if (_onProtocol == null) return response;
    return http.StreamedResponse(
      response.stream.transform(
        StreamTransformer.fromHandlers(
          handleDone: (sink) {
            _report(url);
            sink.close();
          },
        ),
      ),
      response.statusCode,
      contentLength: response.contentLength,
      request: response.request,
      headers: response.headers,
      isRedirect: response.isRedirect,
      persistentConnection: response.persistentConnection,
      reasonPhrase: response.reasonPhrase,
    );
  }

  static bool _isRedirect(int status) =>
      status == 301 ||
      status == 302 ||
      status == 303 ||
      status == 307 ||
      status == 308;

  Future<http.StreamedResponse> _sendOne(http.Request request) async {
    final host = request.url.host.toLowerCase();
    if (!request.url.isScheme('https') || !_pins.isPinned(host)) {
      return _plain.send(request);
    }
    final started = DateTime.now();
    try {
      return await _pinned.send(request);
    } on Exception {
      // IOClient passes HandshakeException through unwrapped.
      final failure = _mismatches[host];
      if (failure != null && !failure.$1.isBefore(started)) {
        throw PinMismatchException(
          host: host,
          presentedPins: failure.$2,
          uri: request.url,
        );
      }
      rethrow;
    }
  }

  @override
  void close() {
    _pinned.close();
    _plain.close();
  }
}
