// The dart:io path: Android, Linux, Windows, and anywhere `useDartIo` is set.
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
class IoPinnedClient extends http.BaseClient {
  IoPinnedClient(
    this._pins, {
    PinCheckCallback? onPinCheck,
    String Function(Uri url)? findProxy,
  }) : _onPinCheck = onPinCheck {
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
  late final IOClient _pinned;
  late final IOClient _plain;

  /// The last mismatch per host, turned into a [PinMismatchException] when
  /// the request fails.
  final _mismatches = <String, List<String>>{};

  bool _check(X509Certificate cert, String host, int port) {
    final presented = <String>[];
    var matched = false;
    try {
      presented.add(spkiPinOfCertificate(cert.der));
      final pins = _pins.forHost(host);
      final now = DateTime.now();
      matched =
          pins != null &&
          pins.contains(presented.first) &&
          !now.isBefore(cert.startValidity) &&
          !now.isAfter(cert.endValidity);
    } on FormatException {
      matched = false;
    }
    if (!matched) {
      _mismatches[host.toLowerCase()] = presented;
    }
    _onPinCheck?.call(
      PinCheck(
        host: host,
        port: port,
        matched: matched,
        presentedPins: List.unmodifiable(presented),
        stack: 'dart:io',
      ),
    );
    return matched;
  }

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final host = request.url.host.toLowerCase();
    if (!request.url.isScheme('https') || !_pins.isPinned(host)) {
      return _plain.send(request);
    }
    _mismatches.remove(host);
    try {
      return await _pinned.send(request);
    } on Exception {
      // IOClient passes HandshakeException through unwrapped.
      final presented = _mismatches.remove(host);
      if (presented != null) {
        throw PinMismatchException(
          host: host,
          presentedPins: presented,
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
