// The URLSession path: iOS and macOS.
import 'package:cupertino_http/cupertino_http.dart';
import 'package:http/http.dart' as http;

import 'pins.dart';
import 'spki.dart';

/// A [CupertinoClient] whose server trust challenges first run the system's
/// normal evaluation (trust store, hostname, expiry, revocation policy) and
/// then, for pinned hosts, require one certificate in the evaluated chain to
/// have a pinned SPKI.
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
}) {
  const performDefault = NSURLSessionAuthChallengeDisposition
      .NSURLSessionAuthChallengePerformDefaultHandling;
  return CupertinoClient.fromSessionConfiguration(
    // Ephemeral: its own in-memory cache, cookie store and TLS session
    // cache, so nothing stored by an unpinned client is served here.
    URLSessionConfiguration.ephemeralSessionConfiguration(),
    onMetrics: onProtocol == null
        ? null
        : (request, task, metrics) {
            final name =
                metrics.transactionMetrics.lastOrNull?.networkProtocolName;
            // No response (TLS or pin failure, cancelled): nothing completed.
            if (name == null || task.response == null) return;
            reportProtocol(
              onProtocol,
              ProtocolReport(
                url: request.url,
                protocol: normalizeProtocol(name),
                stack: PinStack.urlSession,
              ),
            );
          },
    onChallenge: (session, task, challenge) {
      final space = challenge.protectionSpace;
      if (space.authenticationMethod != NSURLAuthenticationMethodServerTrust ||
          space.isProxy) {
        return (performDefault, null);
      }
      final hostPins = pins.forHost(space.host);
      final trust = space.serverTrust;
      if (hostPins == null || trust == null) {
        // Not pinned: the system decides, exactly as without this package.
        return (performDefault, null);
      }
      if (!trust.evaluate().trusted) {
        // Let the system reject it with its usual error.
        return (performDefault, null);
      }
      final presented = <String>[];
      for (final cert in trust.certificateChain) {
        try {
          presented.add(spkiPinOfCertificate(cert.der));
        } on FormatException {
          // Skip a certificate we cannot parse; it cannot match.
        }
      }
      final matched = presented.any(hostPins.contains);
      reportPinCheck(
        onPinCheck,
        PinCheck(
          host: space.host,
          port: space.port,
          matched: matched,
          presentedPins: List.unmodifiable(presented),
          stack: PinStack.urlSession,
        ),
      );
      if (!matched) {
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
    },
  );
}
