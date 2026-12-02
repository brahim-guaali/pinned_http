// The Cronet path: Android.
import 'dart:async';
import 'dart:io';

import 'package:cronet_http/cronet_http.dart';
import 'package:http/http.dart' as http;
import 'package:pinned_http/pinned_http.dart';
import 'package:pinned_http/stack.dart';

import 'mapping.dart';

/// Creates a [PinnedClient] that sends through Cronet on Android, with
/// [pins] enforced by Cronet's own certificate verifier.
///
/// Takes the same arguments as [PinnedClient], plus [onFallback].
///
/// * Android: a `CronetEngine` built with every pin, HTTP/2 on, and the
///   local trust anchor bypass **off** (a user-installed CA, such as an
///   intercepting proxy's, does not get past the pins). With [preferHttp3],
///   QUIC is on and every exact pinned host gets a QUIC hint, so the first
///   request can already be h3. [PinnedClient.stack] is [PinStack.cronet].
/// * Android where Cronet cannot start (no Google Play Services, as on
///   Huawei devices, unless the app bundles embedded Cronet; or the Flutter
///   binding is not initialized yet): the dart:io path of [PinnedClient],
///   still pinned. [onFallback] gets the reason once, and
///   [PinnedClient.stack] is [PinStack.dartIo].
/// * Elsewhere, or with [forceDartIo]: exactly `PinnedClient(...)`.
///
/// On Cronet, [onPinCheck] is never called: the check runs inside the
/// engine, which does not report the keys it saw, and a failure becomes a
/// [PinMismatchException] with empty `presentedPins`. [findProxy] is ignored:
/// Cronet follows the system proxy settings. Unpinned hosts get Cronet's
/// normal certificate validation.
///
/// Call `WidgetsFlutterBinding.ensureInitialized()` (or `runApp`) first:
/// `cronet_http` needs the Android application context.
PinnedClient cronetPinnedClient({
  required Map<String, List<String>> pins,
  PinCheckCallback? onPinCheck,
  ProtocolCallback? onProtocol,
  bool preferHttp3 = true,
  String Function(Uri url)? findProxy,
  bool forceDartIo = false,
  void Function(Object error)? onFallback,
}) {
  PinnedClient plain() => PinnedClient(
    pins: pins,
    onPinCheck: onPinCheck,
    onProtocol: onProtocol,
    preferHttp3: preferHttp3,
    findProxy: findProxy,
    forceDartIo: forceDartIo,
  );
  if (forceDartIo || !Platform.isAndroid) return plain();
  // Validate first, so a bad pin is an ArgumentError, not a fallback.
  final pinSet = PinSet(pins);
  final CronetEngine engine;
  try {
    engine = buildPinnedEngine(pinSet, preferHttp3: preferHttp3);
  } on Object catch (error) {
    try {
      onFallback?.call(error);
    } on Object {
      // Never let an observer change which client is returned.
    }
    return plain();
  }
  return pinnedClientFromStack(
    pins: pinSet,
    client: CronetPinnedClient(
      pinSet,
      CronetClient.fromCronetEngine(engine, closeEngine: true),
      onProtocol: onProtocol,
    ),
    stack: PinStack.cronet,
  );
}

/// The `CronetEngine` behind [cronetPinnedClient].
CronetEngine buildPinnedEngine(PinSet pins, {required bool preferHttp3}) =>
    CronetEngine.build(
      publicKeyPins: cronetPublicKeyPins(pins, now: DateTime.now()),
      enablePublicKeyPinningBypassForLocalTrustAnchors: false,
      enableHttp2: true,
      enableQuic: preferHttp3,
      quicHints: preferHttp3 ? cronetQuicHints(pins) : null,
    );

/// Sends through [_inner] (a `CronetClient` whose engine has the pins) and
/// adds what Cronet does not do for pinned hosts:
///
/// * Redirects of `GET` and `HEAD` are followed here, one hop at a time, so a
///   redirect to `http://` on a pinned host is refused before anything is
///   sent in the clear. Other methods get the 3xx response back, as on the
///   dart:io path.
/// * A Cronet pin failure becomes a [PinMismatchException] for the host of
///   the hop that failed.
/// * [onProtocol] gets Cronet's negotiated protocol once per hop, when that
///   hop's response body has been read or drained.
class CronetPinnedClient extends http.BaseClient {
  /// Creates the client. [protocolOf] reads a response's protocol; tests
  /// replace it, since Cronet's responses cannot be built off-device.
  CronetPinnedClient(
    this._pins,
    this._inner, {
    this.onProtocol,
    String Function(http.StreamedResponse response)? protocolOf,
  }) : _protocolOf = protocolOf ?? cronetProtocol;

  final PinSet _pins;
  final http.Client _inner;

  /// Called once per hop with the protocol Cronet negotiated.
  final ProtocolCallback? onProtocol;
  final String Function(http.StreamedResponse) _protocolOf;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    if (!request.followRedirects) {
      return _reportingDone(await _sendOne(request), request.url);
    }
    final trigger = request is http.Abortable ? request.abortTrigger : null;
    if (request.method != 'GET' && request.method != 'HEAD') {
      // Keep the body streaming; only stop Cronet from following.
      final copy =
          http.AbortableStreamedRequest(
              request.method,
              request.url,
              abortTrigger: trigger,
            )
            ..headers.addAll(request.headers)
            ..contentLength = request.contentLength
            ..persistentConnection = request.persistentConnection
            ..followRedirects = false;
      unawaited(request.finalize().pipe(copy.sink).catchError((Object _) {}));
      return _reportingDone(await _sendOne(copy), request.url);
    }
    final body = await request.finalize().toBytes();
    var url = request.url;
    for (var hops = 0; ; hops++) {
      final hop =
          http.AbortableRequest(request.method, url, abortTrigger: trigger)
            ..headers.addAll(request.headers)
            ..followRedirects = false
            ..persistentConnection = request.persistentConnection;
      if (body.isNotEmpty) hop.bodyBytes = body;
      final response = await _sendOne(hop);
      final location = response.headers['location'];
      if (!_isRedirect(response.statusCode) || location == null) {
        return _reportingDone(response, url);
      }
      await response.stream.drain<void>();
      _report(url, response);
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

  Future<http.StreamedResponse> _sendOne(http.BaseRequest request) async {
    try {
      return await _inner.send(request);
    } on Object catch (error) {
      if (isCronetPinFailure(error)) {
        throw PinMismatchException(
          host: request.url.host.toLowerCase(),
          presentedPins: const [],
          uri: request.url,
        );
      }
      rethrow;
    }
  }

  void _report(Uri url, http.StreamedResponse response) => reportProtocol(
    onProtocol,
    ProtocolReport(
      url: url,
      protocol: _protocolOf(response),
      stack: PinStack.cronet,
    ),
  );

  /// [response], with [_report] called once its body has been read.
  http.StreamedResponse _reportingDone(
    http.StreamedResponse response,
    Uri url,
  ) {
    if (onProtocol == null) return response;
    return http.StreamedResponse(
      response.stream.transform(
        StreamTransformer.fromHandlers(
          handleDone: (sink) {
            _report(url, response);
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

  @override
  void close() => _inner.close();
}
