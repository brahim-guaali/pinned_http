// The URLSession path: iOS and macOS.
import 'package:cupertino_http/cupertino_http.dart';
import 'package:http/http.dart' as http;

import 'pins.dart';
import 'redirects.dart';
import 'spki.dart';

/// A client over URLSession whose server trust challenges first run the
/// system's normal evaluation (trust store, hostname, expiry, revocation
/// policy) and then, for pinned hosts, require one certificate in the
/// evaluated chain to have a pinned SPKI.
///
/// * Pinned hosts go through their own ephemeral session, one per distinct
///   set of pins, so a connection checked against one host's pins (or only
///   against the system trust store) is never reused for a host with other
///   pins. Unpinned hosts go through a separate ephemeral session.
/// * Redirects are followed here, one hop at a time, with the rules of
///   [sendFollowingRedirects]: a hop to `http://` on a pinned host is
///   refused, and credentials are dropped when a hop leaves the origin.
///
/// [onProtocol] gets the last transaction's `networkProtocolName` once per
/// request, from the task metrics.
///
/// `assumesHTTP3Capable` cannot be set here: `CupertinoClient` builds each
/// `URLRequest` itself and offers no hook to change it, and
/// `URLSessionConfiguration` has no HTTP/3 setting. URLSession still moves to
/// h3 on its own once a server advertises it with `Alt-Svc`.
http.Client cupertinoPinnedClient(
  PinSet pins, {
  PinCheckCallback? onPinCheck,
  ProtocolCallback? onProtocol,
  bool reportOnly = false,
}) => _CupertinoPinnedClient(pins, onPinCheck, onProtocol, reportOnly);

class _CupertinoPinnedClient extends http.BaseClient {
  _CupertinoPinnedClient(
    this._pins,
    this._onPinCheck,
    this._onProtocol,
    this._reportOnly,
  );

  final PinSet _pins;
  final bool _reportOnly;
  final PinCheckCallback? _onPinCheck;
  final ProtocolCallback? _onProtocol;
  final _sessions = <String, http.Client>{};
  http.Client? _plainClient;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      sendFollowingRedirects(request, _pins, _sendOne);

  Future<http.StreamedResponse> _sendOne(http.BaseRequest hop) {
    final hostPins = _pins.forHost(hop.url.host);
    if (hostPins == null || !hop.url.isScheme('https')) {
      return (_plainClient ??= _session(null)).send(hop);
    }
    final key = ([...hostPins]..sort()).join(',');
    return _sessions.putIfAbsent(key, () => _session(hostPins)).send(hop);
  }

  /// An ephemeral session: its own in-memory cache, cookie store and TLS
  /// session cache, so nothing stored by another client is served here.
  /// With [hostPins], every server trust challenge must match them.
  http.Client _session(Set<String>? hostPins) =>
      CupertinoClient.fromSessionConfiguration(
        URLSessionConfiguration.ephemeralSessionConfiguration(),
        onMetrics: _onProtocol == null ? null : _metrics,
        onChallenge: hostPins == null
            ? null
            : (session, task, challenge) =>
                  _challenge(hostPins, task, challenge),
      );

  void _metrics(
    http.BaseRequest request,
    URLSessionTask task,
    URLSessionTaskMetrics metrics,
  ) {
    final name = metrics.transactionMetrics.lastOrNull?.networkProtocolName;
    // No response (TLS or pin failure, cancelled): nothing completed.
    if (name == null || task.response == null) return;
    reportProtocol(
      _onProtocol,
      ProtocolReport(
        url: request.url,
        protocol: normalizeProtocol(name),
        stack: PinStack.urlSession,
      ),
    );
  }

  (NSURLSessionAuthChallengeDisposition, URLCredential?) _challenge(
    Set<String> hostPins,
    URLSessionTask task,
    URLAuthenticationChallenge challenge,
  ) {
    const performDefault = NSURLSessionAuthChallengeDisposition
        .NSURLSessionAuthChallengePerformDefaultHandling;
    final space = challenge.protectionSpace;
    if (space.authenticationMethod != NSURLAuthenticationMethodServerTrust ||
        space.isProxy) {
      return (performDefault, null);
    }
    final trust = space.serverTrust;
    if (trust == null) {
      // A pinned host with nothing to check: fail closed.
      throw PinMismatchException(
        host: space.host,
        presentedPins: const [],
        uri: task.currentRequest?.url,
      );
    }
    final trusted = trust.evaluate().trusted;
    final presented = <String>[];
    for (final cert in trust.certificateChain) {
      try {
        presented.add(spkiPinOfCertificate(cert.der));
      } on FormatException {
        // Skip a certificate we cannot parse; it cannot match.
      }
    }
    final matched = presented.any(hostPins.contains);
    // Read once, so the report and the decision agree.
    final expired = _pins.expired;
    reportPinCheck(
      _onPinCheck,
      PinCheck(
        host: space.host,
        port: space.port,
        matched: matched,
        presentedPins: List.unmodifiable(presented),
        stack: PinStack.urlSession,
        trusted: trusted,
        expired: expired,
      ),
    );
    if (!trusted) {
      // Fail it here rather than hand it back to the system, so an App
      // Transport Security exception in the app cannot let it through.
      // Throwing cancels the challenge (cupertino_http >= 3.2.0).
      throw http.ClientException(
        'The certificate of ${space.host} failed normal validation '
        '(trust store, host name or dates)',
        task.currentRequest?.url,
      );
    }
    if (!matched && !_reportOnly && !expired) {
      // Throwing cancels the challenge and fails the request with this
      // error (cupertino_http >= 3.2.0).
      throw PinMismatchException(
        host: space.host,
        presentedPins: presented,
        uri: task.currentRequest?.url,
      );
    }
    return (
      NSURLSessionAuthChallengeDisposition
          .NSURLSessionAuthChallengeUseCredential,
      URLCredential.forTrust(trust),
    );
  }

  @override
  void close() {
    _plainClient?.close();
    for (final c in _sessions.values) {
      c.close();
    }
    _sessions.clear();
  }
}
