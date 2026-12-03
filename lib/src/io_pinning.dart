// The dart:io path: Android, Linux, Windows, and anywhere `forceDartIo` is set.
import 'dart:async';
import 'dart:convert';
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
/// * With `pinOnly`, the client trusts no certificate authority and accepts
///   a connection when the leaf's SPKI matches a pin and the leaf is within
///   its validity dates (`badCertificateCallback`). For servers without a
///   publicly trusted certificate. The host name is not compared.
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
  }) : _onPinCheck = onPinCheck,
       _onProtocol = onProtocol,
       _reportOnly = reportOnly {
    if (pinOnly && reportOnly) {
      throw ArgumentError(
        'pinOnly and reportOnly together would accept any certificate',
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

    final HttpClient pinned;
    if (pinOnly) {
      pinned = _sdkHttpClient(SecurityContext(withTrustedRoots: false))
        ..badCertificateCallback = _check;
      if (findProxy != null) pinned.findProxy = findProxy;
    } else {
      final context = trust();
      final choose = findProxy ?? HttpClient.findProxyFromEnvironment;
      pinned = _sdkHttpClient(null)
        // Proxies are handled in the factory (see io_connect.dart):
        // HttpClient's own CONNECT tunnel would skip the pin check.
        ..findProxy = ((_) => 'DIRECT')
        ..connectionFactory = (uri, _, _) async {
          void Function()? cancel;
          var cancelled = false;
          final socket = connectVerified(
            uri.host,
            uri.port,
            context: context,
            proxies: parseProxySpec(choose(uri)),
            verify: (leaf) => _verifyTrusted(leaf, uri.host, uri.port),
            onUntrusted: (leaf) => _reportUntrusted(leaf, uri.host, uri.port),
            onCancelable: (c) {
              cancel = c;
              if (cancelled) c();
            },
          );
          return ConnectionTask.fromSocket(socket, () {
            cancelled = true;
            cancel?.call();
          });
        };
    }
    final plain = _sdkHttpClient(roots.isEmpty ? null : trust());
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
    if (!matched && !_reportOnly) {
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
      ),
    );
  }

  final PinSet _pins;
  final bool _reportOnly;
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
      if (!sameOrigin(url, target)) {
        // Credentials stay with the origin they were sent to, as HttpClient
        // and browsers do.
        headers.removeWhere(
          (k, _) => credentialHeaders.contains(k.toLowerCase()),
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

  static const _bodyHeaders = {
    'content-type',
    'content-length',
    'content-encoding',
    'transfer-encoding',
  };

  void _report(Uri url) => reportProtocol(
    _onProtocol,
    ProtocolReport(url: url, protocol: 'http/1.1', stack: PinStack.dartIo),
  );

  Future<IOStreamedResponse> _sendOne(_Hop request) async {
    final host = request.url.host.toLowerCase();
    if (!request.url.isScheme('https') || !_pins.isPinned(host)) {
      return _plain.send(request);
    }
    final started = DateTime.now();
    try {
      return await _pinned.send(request);
    } on TlsException {
      // IOClient passes HandshakeException through unwrapped. Only a TLS
      // error can be a pin failure: a timeout or reset on another request
      // to the same host keeps its own error.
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

/// The SDK's own [HttpClient], whatever `HttpOverrides` the app installed:
/// an override that wraps the client could drop `connectionFactory` and,
/// with it, the pin check.
HttpClient _sdkHttpClient(SecurityContext? context) =>
    HttpOverrides.runWithHttpOverrides(
      () => HttpClient(context: context),
      _SdkHttpOverrides(),
    );

class _SdkHttpOverrides extends HttpOverrides {}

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
