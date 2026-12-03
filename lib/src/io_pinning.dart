// The dart:io path: Android, Linux, Windows, and anywhere `forceDartIo` is set.
import 'dart:async';
import 'dart:convert';
import 'dart:developer' as developer;
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

import 'io_connect.dart';
import 'pins.dart';
import 'redirects.dart';
import 'spki.dart';

/// Sends requests to pinned hosts through an [HttpClient] whose
/// `connectionFactory` opens every connection itself:
///
/// * By default, the TLS handshake validates the chain against the system's
///   trust store (plus [extraRootCertificates]) and checks the host name,
///   exactly as a plain client does; then the leaf's SPKI must match a pin.
///   The pin is checked on that socket before `HttpClient` writes a byte to
///   it. A proxy from `findProxy` is reached with a `CONNECT` tunnel opened
///   here, so a proxied connection gets the same two checks.
/// * With `pinOnly`, the handshake trusts no certificate authority, and the
///   connection is kept when the leaf's SPKI matches a pin and the leaf is
///   within its validity dates, checked the same way before a byte is
///   written. For servers without a publicly trusted certificate. The host
///   name is not compared.
///
/// Requests to hosts that are not pinned go through a normal [HttpClient]
/// with the system's trust store.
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
    bool pinOnly = false,
    bool reportOnly = false,
    List<String>? extraRootCertificates,
    Duration? connectionTimeout,
  }) : _onPinCheck = onPinCheck,
       _onProtocol = onProtocol,
       _reportOnly = reportOnly {
    if (pinOnly && (reportOnly || _pins.expires != null)) {
      throw ArgumentError(
        'pinOnly cannot be combined with reportOnly or expires: without '
        'normal validation, a pin that is not enforced accepts any '
        'certificate',
      );
    }
    final roots = extraRootCertificates ?? const [];
    SecurityContext trust() {
      if (roots.isEmpty) return SecurityContext.defaultContext;
      final ctx = SecurityContext(withTrustedRoots: true);
      for (final pem in roots) {
        ctx.setTrustedCertificatesBytes(utf8.encode(pem));
      }
      return ctx;
    }

    final context = pinOnly
        ? SecurityContext(withTrustedRoots: false)
        : trust();
    final choose = findProxy ?? HttpClient.findProxyFromEnvironment;
    final pinned = _sdkHttpClient(null)
      // Proxies are handled in the factory (see io_connect.dart):
      // HttpClient's own CONNECT tunnel would skip the pin check.
      ..findProxy = ((_) => 'DIRECT')
      ..connectionFactory = (uri, _, _) async {
        void Function()? cancel;
        var cancelled = false;
        // The abort trigger of the request that asked for this connection
        // (see _sendOne).
        final abort = Zone.current[_abortKey] as Future<void>?;
        final socket = connectVerified(
          uri.host,
          uri.port,
          context: context,
          proxies: parseProxySpec(choose(uri)),
          skipValidation: pinOnly,
          verify: (leaf) => pinOnly
              ? _verifyPinOnly(leaf, uri.host, uri.port)
              : _verifyTrusted(leaf, uri.host, uri.port),
          onUntrusted: (leaf) => _reportUntrusted(leaf, uri.host, uri.port),
          onCancelable: (c) {
            cancel = c;
            if (cancelled) c();
          },
        );
        void cancelAll() {
          cancelled = true;
          cancel?.call();
        }

        if (abort != null) unawaited(abort.then((_) => cancelAll()));
        return ConnectionTask.fromSocket(
          connectionTimeout == null
              ? socket
              : socket.timeout(
                  connectionTimeout,
                  onTimeout: () {
                    cancelAll();
                    // A handshake that still completes is closed at once.
                    unawaited(
                      socket.then((s) => s.destroy(), onError: (Object _) {}),
                    );
                    throw SocketException(
                      'Connection to ${uri.host}:${uri.port} timed out '
                      'after ${connectionTimeout.inMilliseconds} ms',
                    );
                  },
                ),
          cancelAll,
        );
      };
    // Unpinned hosts use whatever HttpOverrides the app installed (Flutter's
    // widget tests block the network that way); pinned hosts never do.
    final plain = HttpClient(context: roots.isEmpty ? null : trust())
      ..connectionTimeout = connectionTimeout;
    if (findProxy != null) plain.findProxy = findProxy;
    _pinned = IOClient(pinned);
    _plain = IOClient(plain);
  }

  /// The default mode's check, after normal validation passed: the leaf's
  /// key must match a pin. Throws [PinMismatchException] otherwise.
  void _verifyTrusted(X509Certificate leaf, String host, int port) {
    final presented = <String>[];
    var matched = false;
    try {
      presented.add(spkiPinOfCertificate(leaf.der));
      matched = _pins.forHost(host)?.contains(presented.first) ?? false;
    } on FormatException {
      matched = false;
    }
    final expired = _pins.expired;
    reportPinCheck(
      _onPinCheck,
      PinCheck(
        host: host,
        port: port,
        matched: matched,
        presentedPins: List.unmodifiable(presented),
        stack: PinStack.dartIo,
        expired: expired,
      ),
    );
    if (!matched && !_reportOnly && !expired) {
      throw PinMismatchException(
        host: host,
        presentedPins: List.unmodifiable(presented),
        uri: Uri(scheme: 'https', host: host, port: port),
      );
    }
  }

  /// Reports a pinned host whose chain failed normal validation; the
  /// handshake fails on that.
  void _reportUntrusted(X509Certificate leaf, String host, int port) {
    final presented = <String>[];
    var matched = false;
    try {
      presented.add(spkiPinOfCertificate(leaf.der));
      matched = _pins.forHost(host)?.contains(presented.first) ?? false;
    } on FormatException {
      matched = false;
    }
    reportPinCheck(
      _onPinCheck,
      PinCheck(
        host: host,
        port: port,
        matched: matched,
        presentedPins: List.unmodifiable(presented),
        stack: PinStack.dartIo,
        trusted: false,
        expired: _pins.expired,
      ),
    );
    assert(() {
      if (matched) {
        developer.log(
          '$host presents a pinned key, but its certificate failed normal '
          'validation. For a self-signed server use pinOnly: true; for a '
          'private CA pass its root in extraRootCertificates.',
          name: 'pinned_http',
          level: 900,
        );
      }
      return true;
    }());
  }

  final PinSet _pins;
  final bool _reportOnly;
  final PinCheckCallback? _onPinCheck;
  final ProtocolCallback? _onProtocol;
  late final IOClient _pinned;
  late final IOClient _plain;

  /// The `pinOnly` check, with no normal validation: the leaf's key must
  /// match a pin and the leaf must be within its dates. The host name is not
  /// compared.
  void _verifyPinOnly(X509Certificate leaf, String host, int port) {
    final presented = <String>[];
    var keyMatched = false;
    try {
      presented.add(spkiPinOfCertificate(leaf.der));
      keyMatched = _pins.forHost(host)?.contains(presented.first) ?? false;
    } on FormatException {
      keyMatched = false;
    }
    final now = DateTime.now();
    final inDates =
        !now.isBefore(leaf.startValidity) && !now.isAfter(leaf.endValidity);
    reportPinCheck(
      _onPinCheck,
      PinCheck(
        host: host,
        port: port,
        matched: keyMatched,
        presentedPins: List.unmodifiable(presented),
        stack: PinStack.dartIo,
      ),
    );
    if (!keyMatched) {
      throw PinMismatchException(
        host: host,
        presentedPins: List.unmodifiable(presented),
        uri: Uri(scheme: 'https', host: host, port: port),
      );
    }
    if (!inDates) {
      // The key is pinned; the certificate is out of its dates. That is not
      // a pin mismatch: report it as a plain client would.
      throw HandshakeException(
        'Certificate for $host is expired or not yet valid',
      );
    }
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
          ? redirectMethod(method, response.statusCode)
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
      final target = redirectTarget(
        request: request,
        pins: _pins,
        hops: hops,
        from: url,
        location: location!,
        headers: headers,
      );
      method = next;
      url = target;
      body = null;
      contentLength = null;
    }
  }

  void _report(Uri url) => reportProtocol(
    _onProtocol,
    ProtocolReport(url: url, protocol: 'http/1.1', stack: PinStack.dartIo),
  );

  Future<IOStreamedResponse> _sendOne(_Hop request) {
    final host = request.url.host;
    if (!request.url.isScheme('https') || !_pins.isPinned(host)) {
      return _plain.send(request);
    }
    final abort = request.abortTrigger;
    if (abort == null) return _pinned.send(request);
    // IOClient honours an abort only once the connection is open: fail at
    // once, and cancel the connection being opened for this request.
    return Future.any([
      runZoned(() => _pinned.send(request), zoneValues: {_abortKey: abort}),
      abort.then<IOStreamedResponse>((_) {
        // Nothing will send the body now: drain it, so the caller's sink
        // still accepts data and closes. If HttpClient already listens to
        // it, it is being consumed there.
        try {
          unawaited(request.body?.drain<void>().catchError((Object _) {}));
        } on StateError {
          // Already listened to.
        }
        throw http.RequestAbortedException(request.url);
      }),
    ]);
  }

  @override
  void close() {
    _pinned.close();
    _plain.close();
  }
}

/// The SDK's own [HttpClient], whatever `HttpOverrides` the app installed:
/// an override that wraps the client could drop `connectionFactory` and,
/// with it, the pin check.
HttpClient _sdkHttpClient(SecurityContext? context) =>
    HttpOverrides.runWithHttpOverrides(
      () => HttpClient(context: context),
      _SdkHttpOverrides(),
    );

class _SdkHttpOverrides extends HttpOverrides {}

/// Zone key for the abort trigger of the request opening a connection.
final _abortKey = Object();

/// One hop of a request: its own URL and method, the caller's body stream
/// (first hop only) and abort trigger.
class _Hop extends http.BaseRequest with http.Abortable {
  _Hop(super.method, super.url, this._body, this.abortTrigger);

  final Stream<List<int>>? _body;

  /// The body stream, for draining it after an early abort.
  Stream<List<int>>? get body => _body;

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
