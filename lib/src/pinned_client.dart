import 'package:http/http.dart' as http;

import 'pins.dart';
import 'platform_stub.dart' if (dart.library.io) 'platform_io.dart';

/// An [http.Client] that only talks to pinned hosts when their certificate's
/// public key (SPKI) matches one of the pins.
///
/// ```dart
/// final client = PinnedClient(pins: {
///   'api.example.com': [
///     'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', // current key
///     'sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=', // backup key
///   ],
/// });
/// ```
///
/// * iOS and macOS: `URLSession` through `cupertino_http`. The system's normal
///   trust evaluation runs first, then one certificate in the chain (leaf,
///   intermediate or root) must match a pin.
/// * Android, Linux, Windows: `dart:io`. The leaf certificate's key must match
///   a pin; certificate authorities are not consulted for pinned hosts.
///
/// Hosts that are not in [pins] are not pinned: they get normal certificate
/// validation. Plain `http://` requests to a pinned host are refused, and
/// redirects are checked hop by hop. A request to a pinned host whose certificate does not match
/// fails with a [PinMismatchException].
class PinnedClient extends http.BaseClient {
  PinnedClient({
    required Map<String, List<String>> pins,
    PinCheckCallback? onPinCheck,
    String Function(Uri url)? findProxy,
    bool useDartIo = false,
  }) : this._(PinSet(pins), onPinCheck, findProxy, useDartIo);

  PinnedClient._(
    this.pins,
    PinCheckCallback? onPinCheck,
    String Function(Uri url)? findProxy,
    bool useDartIo,
  ) : _inner = createPinnedClient(
        pins,
        onPinCheck: onPinCheck,
        findProxy: findProxy,
        useDartIo: useDartIo,
      );

  /// The validated pins.
  final PinSet pins;
  final http.Client _inner;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    if (request.url.isScheme('http') && pins.isPinned(request.url.host)) {
      throw http.ClientException(
        'Refusing plain http to a pinned host; use https',
        request.url,
      );
    }
    return _inner.send(request);
  }

  @override
  void close() => _inner.close();
}
