import 'dart:convert';

import 'package:http/http.dart' as http;

import 'spki.dart';

/// The pins of every pinned host, validated.
///
/// Keys are host names (`api.example.com`) or one-level wildcards
/// (`*.example.com`, which matches `a.example.com` but not `example.com` or
/// `a.b.example.com`). Values are `sha256/<base64>` SPKI hashes.
///
/// Every host needs at least two different pins: the key in use and a backup
/// key kept offline. With a single pin, losing or rotating that key locks
/// every installed copy of the app out of the server until users update.
class PinSet {
  /// Validates [pins] and throws [ArgumentError] when a host or pin is
  /// malformed, or a host has fewer than two different pins.
  PinSet(Map<String, List<String>> pins) : _pins = _validate(pins);

  final Map<String, Set<String>> _pins;

  /// The pins for [host], or `null` when [host] is not pinned.
  Set<String>? forHost(String host) {
    final h = _normalizeHost(host);
    final exact = _pins[h];
    if (exact != null) return exact;
    final dot = h.indexOf('.');
    if (dot > 0) return _pins['*${h.substring(dot)}'];
    return null;
  }

  /// Whether [host] has pins.
  bool isPinned(String host) => forHost(host) != null;

  static Map<String, Set<String>> _validate(Map<String, List<String>> pins) {
    if (pins.isEmpty) {
      throw ArgumentError.value(pins, 'pins', 'must pin at least one host');
    }
    final result = <String, Set<String>>{};
    pins.forEach((host, list) {
      final h = _normalizeHost(host);
      if (h.isEmpty || h.contains('/') || h.contains(':')) {
        throw ArgumentError.value(host, 'pins', 'is not a host name');
      }
      if (h.codeUnits.any((c) => c > 0x7e || c <= 0x20)) {
        throw ArgumentError.value(
          host,
          'pins',
          'must be ASCII: write internationalized names in punycode '
              '(xn--...)',
        );
      }
      if (h.contains('*') &&
          (!h.startsWith('*.') ||
              h.substring(2).contains('*') ||
              !h.substring(2).contains('.'))) {
        throw ArgumentError.value(
          host,
          'pins',
          'wildcards must look like *.example.com',
        );
      }
      final set = <String>{};
      for (final pin in list) {
        _checkPin(pin, host);
        set.add(pin);
      }
      if (set.length < 2) {
        throw ArgumentError(
          'pins["$host"] has ${set.length} distinct pin${set.length == 1 ? '' : 's'} '
          '(${set.join(', ')}); every host needs at least two: the current '
          'key and a backup key. See "Backup pins" in the README.',
        );
      }
      if (result.containsKey(h)) {
        throw ArgumentError.value(host, 'pins', 'is listed twice');
      }
      result[h] = Set.unmodifiable(set);
    });
    return result;
  }

  static void _checkPin(String pin, String host) {
    if (!pin.startsWith(pinPrefix)) {
      throw ArgumentError.value(
        pin,
        'pins["$host"]',
        'must start with "$pinPrefix"',
      );
    }
    List<int> bytes;
    try {
      bytes = base64.decode(pin.substring(pinPrefix.length));
    } on FormatException {
      throw ArgumentError.value(pin, 'pins["$host"]', 'is not valid base64');
    }
    if (bytes.length != 32) {
      throw ArgumentError.value(
        pin,
        'pins["$host"]',
        'is not a SHA-256 hash (32 bytes)',
      );
    }
  }
}

String _normalizeHost(String host) {
  var h = host.trim().toLowerCase();
  if (h.endsWith('.')) h = h.substring(0, h.length - 1);
  return h;
}

/// Thrown when a pinned host presents no certificate whose public key
/// matches one of its pins.
///
/// It is a [http.ClientException], so code that already catches
/// `ClientException` keeps working.
class PinMismatchException extends http.ClientException {
  /// Creates the exception for [host], listing the pins that were checked.
  PinMismatchException({
    required this.host,
    required this.presentedPins,
    Uri? uri,
  }) : super(
         'Certificate pin mismatch for $host: no pinned key in '
         '${presentedPins.isEmpty ? 'the certificate' : presentedPins.join(', ')}',
         uri,
       );

  /// The host whose pins did not match.
  final String host;

  /// The SPKI pins that were checked: on iOS and macOS, every certificate in
  /// the chain the system built (leaf first, possibly ending with a root from
  /// the trust store); on the dart:io path, the leaf only.
  final List<String> presentedPins;
}

/// The HTTP stack that ran a pin check.
enum PinStack {
  /// `dart:io` `HttpClient`: Android, Linux, Windows, or `forceDartIo`.
  dartIo,

  /// `URLSession`, through `cupertino_http`: iOS and macOS.
  urlSession,
}

/// One pin check, reported to `PinnedClient`'s `onPinCheck`.
class PinCheck {
  /// Creates a report of one check.
  const PinCheck({
    required this.host,
    required this.port,
    required this.matched,
    required this.presentedPins,
    required this.stack,
  });

  /// The host that was checked, as the request URL names it.
  final String host;

  /// The port of the connection.
  final int port;

  /// Whether a presented certificate matched a pin.
  final bool matched;

  /// The SPKI pins of the certificates that were checked (see
  /// [PinMismatchException.presentedPins]).
  final List<String> presentedPins;

  /// The stack that ran the check.
  final PinStack stack;

  @override
  String toString() =>
      'PinCheck(${stack.name} $host:$port '
      '${matched ? 'matched' : 'MISMATCH'} $presentedPins)';
}

/// Called after every pin check. Exceptions it throws are ignored, so a bug
/// in logging code cannot break requests.
///
/// On the dart:io path with BoringSSL (Android, Linux, Windows) it can run
/// more than once for one handshake, once per verification error (for
/// example an unknown issuer and a name mismatch); every call checks the
/// same certificate and reaches the same result.
typedef PinCheckCallback = void Function(PinCheck check);

/// Calls [callback] with [check], ignoring anything it throws.
void reportPinCheck(PinCheckCallback? callback, PinCheck check) {
  if (callback == null) return;
  try {
    callback(check);
  } on Object {
    // Never let an observer change the outcome of a check.
  }
}
