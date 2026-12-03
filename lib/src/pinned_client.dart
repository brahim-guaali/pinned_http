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
  /// * `onPinCheck`: called after every check, matched or not, and when a
  ///   pinned host's chain fails normal validation (`PinCheck.trusted` is
  ///   then `false`). Use it to log or count checks. Exceptions it throws
  ///   are ignored.
  /// * `onProtocol`: called once per completed request with the HTTP version
  ///   it used (`http/1.1`, `h2` or `h3`) and the stack that sent it.
  ///   Exceptions it throws are ignored. On the dart:io path it is always
  ///   `http/1.1`, reported for each redirect hop when its response body has
  ///   been read.
  /// * `findProxy`: proxy selection for the dart:io path only (same contract
  ///   as `HttpClient.findProxy`). `URLSession` follows the system settings.
  /// * `forceDartIo`: use the dart:io path on iOS and macOS too, for tests or
  ///   to reproduce Android behavior on a Mac.
  /// * `pinOnly` (dart:io path only, off by default): accept a pinned leaf key
  ///   *instead of* normal validation, with no certificate authority, host
  ///   name or chain check; only the key and the dates. For servers without a publicly trusted certificate
  ///   (self-signed, a private CA). It makes your private keys, including the
  ///   offline backup, as sensitive as a certificate authority's.
  /// * `extraRootCertificates` (dart:io path only): PEM certificates trusted
  ///   as roots in addition to the system's, for a private CA. Prefer it to
  ///   `pinOnly`: the chain and host name are still checked.
  /// * `expires`: when the pins stop being enforced. From then on checks
  ///   still run and are reported (`PinCheck.expired`) but a mismatch is let
  ///   through, so an app that is never updated cannot stay locked out by a
  ///   lost key past that date. Normal validation still applies. Not with
  ///   `pinOnly`. Pick a date a few months
  ///   after your next planned release, and move it with each release.
  /// * `reportOnly` (not with `pinOnly`): run and report every check through
  ///   `onPinCheck`, but let mismatches through. Normal validation still
  ///   applies. For rolling pinning out: ship it reporting, read the reports,
  ///   then enforce.
  /// * `connectionTimeout` (dart:io path only): how long opening a
  ///   connection may take. For pinned hosts it covers TCP, the proxy tunnel
  ///   and the TLS handshake together; unpinned hosts get
  ///   `HttpClient.connectionTimeout`. A request that times out (or is
  ///   aborted) during the TLS handshake fails at once, but dart:io cannot
  ///   stop a handshake under way: that socket closes when the handshake
  ///   ends or the server drops it, as with `HttpClient` itself. Without a
  ///   timeout, the operating system's TCP timeout applies. On iOS and
  ///   macOS, `URLSession`'s own timeouts apply.
  PinnedClient({
    required Map<String, List<String>> pins,
    PinCheckCallback? onPinCheck,
    ProtocolCallback? onProtocol,
    String Function(Uri url)? findProxy,
    bool forceDartIo = false,
    bool pinOnly = false,
    List<String>? extraRootCertificates,
    DateTime? expires,
    bool reportOnly = false,
    Duration? connectionTimeout,
  }) : this._(
         _checked(PinSet(pins, expires: expires), pinOnly, reportOnly),
         onPinCheck,
         onProtocol,
         findProxy,
         forceDartIo,
         pinOnly,
         extraRootCertificates,
         reportOnly,
         connectionTimeout,
       );

  PinnedClient._(
    this.pins,
    PinCheckCallback? onPinCheck,
    ProtocolCallback? onProtocol,
    String Function(Uri url)? findProxy,
    bool forceDartIo,
    bool pinOnly,
    List<String>? extraRootCertificates,
    bool reportOnly,
    Duration? connectionTimeout,
  ) : stack = defaultStack(forceDartIo: forceDartIo),
      _inner = createPinnedClient(
        pins,
        onPinCheck: onPinCheck,
        onProtocol: onProtocol,
        findProxy: findProxy,
        forceDartIo: forceDartIo,
        pinOnly: pinOnly,
        reportOnly: reportOnly,
        extraRootCertificates: extraRootCertificates,
        connectionTimeout: connectionTimeout,
      );

  static PinSet _checked(PinSet pins, bool pinOnly, bool reportOnly) {
    // Checked here, on every platform, so a configuration that works on iOS
    // cannot throw only on Android.
    if (pinOnly && (reportOnly || pins.expires != null)) {
      throw ArgumentError(
        'pinOnly cannot be combined with reportOnly or expires: without '
        'normal validation, a pin that is not enforced accepts any '
        'certificate',
      );
    }
    return pins;
  }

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
