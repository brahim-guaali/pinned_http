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
/// * Android, Linux, Windows: `dart:io`. Normal validation runs first (the
///   system's trust store, the host name, the dates), then the leaf
///   certificate's key must match a pin, checked on the same connection
///   before the request is written. `pinOnly` drops the first step.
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
  /// * `onProtocol`: called once per completed request with the HTTP version
  ///   it used (`http/1.1`, `h2` or `h3`) and the stack that sent it.
  ///   Exceptions it throws are ignored. On the dart:io path it is always
  ///   `http/1.1`, reported for each redirect hop when its response body has
  ///   been read.
  /// * `preferHttp3`: on Cronet (Android), try QUIC (h3) first for pinned
  ///   hosts. It has no effect on `URLSession`, which moves to h3 by itself
  ///   once a server advertises it with `Alt-Svc`, nor on dart:io, which
  ///   speaks HTTP/1.1 only.
  /// * `findProxy`: proxy selection for the dart:io path only (same contract
  ///   as `HttpClient.findProxy`). `URLSession` follows the system settings.
  /// * `forceDartIo`: use the dart:io path on iOS and macOS too, for tests or
  ///   to reproduce Android behavior on a Mac.
  /// * `pinOnly` (dart:io path only, off by default): accept a pinned leaf key
  ///   *instead of* normal validation, with no certificate authority, host
  ///   name, Certificate Transparency or revocation check; only the key and
  ///   the dates. For servers without a publicly trusted certificate
  ///   (self-signed, a private CA). It makes your private keys, including the
  ///   offline backup, as sensitive as a certificate authority's.
  /// * `extraRootCertificates` (dart:io path only): PEM certificates trusted
  ///   as roots in addition to the system's, for a private CA. Prefer it to
  ///   `pinOnly`: the chain and host name are still checked.
  PinnedClient({
    required Map<String, List<String>> pins,
    PinCheckCallback? onPinCheck,
    ProtocolCallback? onProtocol,
    bool preferHttp3 = true,
    String Function(Uri url)? findProxy,
    bool forceDartIo = false,
    bool pinOnly = false,
    List<String>? extraRootCertificates,
  }) : this._(
         PinSet(pins),
         onPinCheck,
         onProtocol,
         preferHttp3,
         findProxy,
         forceDartIo,
         pinOnly,
         extraRootCertificates,
       );

  PinnedClient._(
    this.pins,
    PinCheckCallback? onPinCheck,
    ProtocolCallback? onProtocol,
    bool preferHttp3,
    String Function(Uri url)? findProxy,
    bool forceDartIo,
    bool pinOnly,
    List<String>? extraRootCertificates,
  ) : stack = defaultStack(forceDartIo: forceDartIo),
      _inner = createPinnedClient(
        pins,
        onPinCheck: onPinCheck,
        onProtocol: onProtocol,
        findProxy: findProxy,
        forceDartIo: forceDartIo,
        preferHttp3: preferHttp3,
        pinOnly: pinOnly,
        extraRootCertificates: extraRootCertificates,
      );

  PinnedClient._fromStack(this.pins, this._inner, this.stack);

  /// The validated pins.
  final PinSet pins;

  /// The HTTP stack that sends this client's requests and enforces its pins.
  ///
  /// `PinnedClient` itself picks [PinStack.urlSession] on iOS and macOS and
  /// [PinStack.dartIo] elsewhere. The `pinned_http_cronet` add-on gives
  /// [PinStack.cronet] on Android, or [PinStack.dartIo] when Cronet cannot
  /// start there.
  final PinStack stack;

  final http.Client _inner;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    // async: a refusal is a failed Future, never a synchronous throw.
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

/// Wraps [client], which must enforce every pin in [pins] itself, as a
/// [PinnedClient] reporting [stack].
///
/// For add-on packages that bring another HTTP stack (such as
/// `pinned_http_cronet`). The wrapper only adds what every stack shares:
/// plain `http://` requests to a pinned host are refused. Exported from
/// `package:pinned_http/stack.dart`, not from the main library.
PinnedClient pinnedClientFromStack({
  required PinSet pins,
  required http.Client client,
  required PinStack stack,
}) => PinnedClient._fromStack(pins, client, stack);
