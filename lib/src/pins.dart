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
        throw ArgumentError.value(
          list,
          'pins["$host"]',
          'needs at least two different pins: the current key and a backup '
              'key. See "Backup pins" in the README',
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
  PinMismatchException({
    required this.host,
    required this.presentedPins,
    Uri? uri,
  }) : super(
         'Certificate pin mismatch for $host: the server presented '
         '${presentedPins.isEmpty ? 'no certificate' : presentedPins.join(', ')}'
         ', none of which is pinned',
         uri,
       );

  /// The host whose pins did not match.
  final String host;

  /// The SPKI pins of the certificates the server presented. On the
  /// dart:io path this is only the leaf certificate.
  final List<String> presentedPins;
}

/// One pin check, reported to `PinnedClient.onPinCheck`.
class PinCheck {
  const PinCheck({
    required this.host,
    required this.port,
    required this.matched,
    required this.presentedPins,
    required this.stack,
  });

  final String host;
  final int port;

  /// Whether a presented certificate matched a pin.
  final bool matched;

  /// The SPKI pins of the certificates the server presented.
  final List<String> presentedPins;

  /// `'dart:io'` or `'URLSession'`.
  final String stack;

  @override
  String toString() =>
      'PinCheck($stack $host:$port ${matched ? 'matched' : 'MISMATCH'} '
      '$presentedPins)';
}

/// Called after every pin check.
typedef PinCheckCallback = void Function(PinCheck check);
