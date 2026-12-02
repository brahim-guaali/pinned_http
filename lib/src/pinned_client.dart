import 'package:http/http.dart' as http;

import 'pins.dart';
import 'platform_stub.dart' if (dart.library.io) 'platform_io.dart';

/// An [http.Client] that talks to pinned hosts only when their certificate's
/// public key (SPKI) matches one of the pins.
///
/// ```dart
/// final client = PinnedClient(pins: {
///   'api.example.com': [
///     'sha256/FgTQKWduJzm+EU9DWM6ND0SAfAZX/4FkKyqoM34Nqzw=', // current key
///     'sha256/Az4eIYs4b+DZ4hAyx128UVuxLxXXrmj1BlF+135CQLY=', // backup key
///   ],
/// });
/// ```
///
/// * iOS and macOS: `URLSession` through `cupertino_http`. The system's normal
///   trust evaluation runs first, then one certificate in the chain (leaf,
///   intermediate or root) must match a pin.
/// * Android, Linux, Windows: `dart:io`. The leaf certificate's key must match
///   a pin and the leaf must be within its validity dates; certificate
///   authorities are not consulted for pinned hosts.
///
/// Hosts that are not in `pins` are not pinned: they get normal certificate
/// validation. Plain `http://` requests to a pinned host are refused, and
/// redirects are checked hop by hop. A request to a pinned host whose
/// certificate does not match fails with a [PinMismatchException].
class PinnedClient extends http.BaseClient {
  /// Creates a client that enforces [pins].
  ///
  /// * `pins`: host name (`api.example.com`, or `*.example.com` for one level
  ///   of subdomains) to at least two `sha256/<base64>` SPKI pins. Host names
  ///   only: no scheme, no port. Validated at once; see [PinSet].
  /// * `onPinCheck`: called after every check, matched or not. Use it to log
  ///   or count checks. Exceptions it throws are ignored.
  /// * `findProxy`: proxy selection for the dart:io path only (same contract
  ///   as `HttpClient.findProxy`). `URLSession` follows the system settings.
  /// * `forceDartIo`: use the dart:io path on iOS and macOS too, for tests or
  ///   to reproduce Android behavior on a Mac.
  PinnedClient({
    required Map<String, List<String>> pins,
    PinCheckCallback? onPinCheck,
    String Function(Uri url)? findProxy,
    bool forceDartIo = false,
  }) : this._(PinSet(pins), onPinCheck, findProxy, forceDartIo);

  PinnedClient._(
    this.pins,
    PinCheckCallback? onPinCheck,
    String Function(Uri url)? findProxy,
    bool forceDartIo,
  ) : _inner = createPinnedClient(
        pins,
        onPinCheck: onPinCheck,
        findProxy: findProxy,
        forceDartIo: forceDartIo,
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
