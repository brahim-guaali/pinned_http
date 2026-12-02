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

  /// The latest failed check per host: when it happened, the pins
  /// presented, and whether the key matched (so only the dates failed). A
  /// failed request to that host that started before it failed this check.
  final _mismatches = <String, (DateTime, List<String>, bool)>{};

  bool _check(X509Certificate cert, String host, int port) {
    final presented = <String>[];
    var keyMatched = false;
    var matched = false;
    try {
      presented.add(spkiPinOfCertificate(cert.der));
      final pins = _pins.forHost(host);
      final now = DateTime.now();
      keyMatched = pins != null && pins.contains(presented.first);
      matched =
          keyMatched &&
          !now.isBefore(cert.startValidity) &&
          !now.isAfter(cert.endValidity);
    } on FormatException {
      matched = false;
    }
    if (!matched) {
      _mismatches[host.toLowerCase()] = (DateTime.now(), presented, keyMatched);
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
    // The body is streamed, never buffered: like HttpClient, only GET and
    // HEAD are re-sent on a redirect, and 303 turns any method into a GET
    // without a body, so no hop ever needs the body twice.
    final abortTrigger = switch (request) {
      http.Abortable(:final abortTrigger) => abortTrigger,
      _ => null,
    };
    // finalize() first: MultipartRequest sets its content-type there.
    Stream<List<int>>? body = request.finalize();
    var method = request.method;
    var url = request.url;
    final headers = {...request.headers};
    var contentLength = request.contentLength;
    for (var hops = 0; ; hops++) {
      final hop = _Hop(method, url, body, abortTrigger)
        ..headers.addAll(headers)
        ..contentLength = contentLength
        ..followRedirects = false
        ..persistentConnection = request.persistentConnection;
      final response = await _sendOne(hop);
      final location = response.headers['location'];
      final next = request.followRedirects && location != null
          ? _redirectMethod(method, response.statusCode)
          : null;
      if (next == null) {
        return _PinnedResponse(
          response,
          request: request,
          url: url,
          onDone: _onProtocol == null ? null : () => _report(url),
        );
      }
      await response.stream.drain<void>();
      _report(url);
      if (hops >= request.maxRedirects) {
        throw http.ClientException('Redirect limit exceeded', request.url);
      }
      final target = url.resolve(location!);
      if (target.isScheme('http') && _pins.isPinned(target.host)) {
        throw http.ClientException(
          'Redirect to a pinned host over plain http',
          target,
        );
      }
      if (!_sameOrigin(url, target)) {
        // Credentials stay with the origin they were sent to, as HttpClient
        // and browsers do.
        headers.removeWhere(
          (k, _) => _credentialHeaders.contains(k.toLowerCase()),
        );
      }
      // The next hop is a GET or HEAD without a body.
      headers.removeWhere((k, _) => _bodyHeaders.contains(k.toLowerCase()));
      method = next;
      url = target;
      body = null;
      contentLength = null;
    }
  }

  static const _credentialHeaders = {
    'authorization',
    'cookie',
    'proxy-authorization',
  };
  static const _bodyHeaders = {
    'content-type',
    'content-length',
    'content-encoding',
    'transfer-encoding',
  };

  static bool _sameOrigin(Uri a, Uri b) =>
      a.scheme == b.scheme &&
      a.host.toLowerCase() == b.host.toLowerCase() &&
      a.port == b.port;

  /// The method of the next hop after a [status] answer to [method], or
  /// `null` when the redirect is not followed. The same rules as
  /// `HttpClient`: GET and HEAD follow every redirect; any other method
  /// follows only 303, as a GET without a body.
  static String? _redirectMethod(String method, int status) {
    if (!_isRedirect(status)) return null;
    final m = method.toUpperCase();
    if (m == 'GET' || m == 'HEAD') return m;
    return status == 303 ? 'GET' : null;
  }

  void _report(Uri url) => reportProtocol(
    _onProtocol,
    ProtocolReport(url: url, protocol: 'http/1.1', stack: PinStack.dartIo),
  );

  static bool _isRedirect(int status) =>
      status == 301 ||
      status == 302 ||
      status == 303 ||
      status == 307 ||
      status == 308;

  Future<IOStreamedResponse> _sendOne(_Hop request) async {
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
        if (failure.$3) {
          // The key is pinned; the certificate is out of its dates. That is
          // not a pin mismatch: report it as a plain client would.
          throw HandshakeException(
            'Certificate for $host is expired or not yet valid',
          );
        }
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

/// One hop of a request: its own URL and method, the caller's body stream
/// (first hop only) and abort trigger.
class _Hop extends http.BaseRequest with http.Abortable {
  _Hop(super.method, super.url, this._body, this.abortTrigger);

  final Stream<List<int>>? _body;

  @override
  final Future<void>? abortTrigger;

  @override
  http.ByteStream finalize() {
    super.finalize();
    return http.ByteStream(_body ?? const Stream.empty());
  }
}

/// The last hop's response as the caller's: `request` is the caller's
/// request, `url` the URL that answered, and [detachSocket] still works.
/// [onDone] runs once the body has been read.
class _PinnedResponse extends IOStreamedResponse
    implements http.BaseResponseWithUrl {
  _PinnedResponse(
    IOStreamedResponse inner, {
    required http.BaseRequest request,
    required this.url,
    void Function()? onDone,
  }) : _inner = inner,
       super(
         onDone == null
             ? inner.stream
             : inner.stream.transform(
                 StreamTransformer.fromHandlers(
                   handleDone: (sink) {
                     onDone();
                     sink.close();
                   },
                 ),
               ),
         inner.statusCode,
         contentLength: inner.contentLength,
         request: request,
         headers: inner.headers,
         isRedirect: inner.isRedirect,
         persistentConnection: inner.persistentConnection,
         reasonPhrase: inner.reasonPhrase,
       );

  final IOStreamedResponse _inner;

  @override
  final Uri url;

  @override
  Future<Socket> detachSocket() => _inner.detachSocket();
}
