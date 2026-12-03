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
///
/// With [expires], the pins stop being enforced at that time, as with
/// Android's `<pin-set expiration>`: checks still run and are reported
/// (`PinCheck.expired`), a mismatch is let through, and normal certificate
/// validation still applies. Plain `http://` to a pinned host stays refused.
/// It caps how long an app that is never updated can be locked out by a lost
/// key.
class PinSet {
  /// Validates [pins] and throws [ArgumentError] when a host or pin is
  /// malformed, or a host has fewer than two different pins.
  PinSet(Map<String, List<String>> pins, {this.expires})
    : _pins = _validate(pins);

  final Map<String, Set<String>> _pins;

  /// When the pins stop being enforced, or `null` for never.
  final DateTime? expires;

  /// Whether [expires] has passed.
  bool get expired {
    final e = expires;
    return e != null && !DateTime.now().isBefore(e);
  }

  /// The pins for [host], or `null` when [host] is not pinned. Expired pins
  /// are still returned: see [expired].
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

  /// Every pinned host name (normalised to lower case, `*.example.com` for a
  /// wildcard) with its pins. For stacks that take the pins up front, such as
  /// Cronet, which must also apply [expires].
  Map<String, Set<String>> get byHost => Map.unmodifiable(_pins);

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
  return _canonicalIPv4(h) ?? h;
}

final _ipv4Part = RegExp(r'^(0x[0-9a-f]*|[0-9]+)$');

/// [host] as a dotted-quad IPv4 address when it is one written another way
/// that resolvers accept (`127.1`, `0x7f000001`, `0177.0.0.1`,
/// `127.000.000.001`), so a pinned address cannot be reached unpinned by
/// spelling it differently. `null` when [host] is not such an address.
String? _canonicalIPv4(String host) {
  final parts = host.split('.');
  if (parts.length > 4 || !parts.every(_ipv4Part.hasMatch)) return null;
  final values = <int>[];
  for (final p in parts) {
    final int? v;
    if (p.startsWith('0x')) {
      v = p.length == 2 ? 0 : int.tryParse(p.substring(2), radix: 16);
    } else if (p.length > 1 && p.startsWith('0')) {
      v = int.tryParse(p, radix: 8) ?? int.tryParse(p);
    } else {
      v = int.tryParse(p);
    }
    if (v == null) return null;
    values.add(v);
  }
  // The last part fills the remaining bytes, as in inet_aton.
  final last = values.removeLast();
  if (values.any((v) => v > 255)) return null;
  final restBytes = 4 - values.length;
  if (last >= (1 << (8 * restBytes))) return null;
  final bytes = [...values];
  for (var i = restBytes - 1; i >= 0; i--) {
    bytes.add((last >> (8 * i)) & 0xff);
  }
  return bytes.join('.');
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

  /// Cronet, through `cronet_http`: Android.
  cronet,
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
    this.trusted = true,
    this.expired = false,
  });

  /// The host that was checked, as the request URL names it.
  final String host;

  /// The port of the connection.
  final int port;

  /// Whether a presented certificate's key matched a pin. With `pinOnly`, a
  /// matching key on a certificate outside its dates still fails, with a
  /// `HandshakeException`.
  final bool matched;

  /// Whether the pins had expired (`PinnedClient.expires`): the check was
  /// only reported, a mismatch did not block the request. A chain that
  /// failed normal validation (`trusted` false) is still blocked.
  final bool expired;

  /// Whether the chain passed normal validation (trust store, host name,
  /// dates). When it did not, the connection fails on that, whatever
  /// [matched] says: a report with `trusted: false` shows an interception by
  /// a CA the device does not trust, or a broken server certificate.
  /// Always `true` with `pinOnly`, which skips normal validation.
  final bool trusted;

  /// The SPKI pins of the certificates that were checked (see
  /// [PinMismatchException.presentedPins]).
  final List<String> presentedPins;

  /// The stack that ran the check.
  final PinStack stack;

  @override
  String toString() =>
      'PinCheck(${stack.name} $host:$port '
      '${trusted ? '' : 'UNTRUSTED '}${expired ? 'EXPIRED ' : ''}'
      '${matched ? 'matched' : 'MISMATCH'} $presentedPins)';
}

/// Called after every pin check. Exceptions it throws are ignored, so a bug
/// in logging code cannot break requests.
///
/// It runs once per check: on dart:io, once per new connection; on
/// `URLSession`, once per trust challenge.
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

/// The HTTP version one completed request used, reported to `PinnedClient`'s
/// `onProtocol`.
class ProtocolReport {
  /// Creates a report for the request to [url].
  const ProtocolReport({
    required this.url,
    required this.protocol,
    required this.stack,
  });

  /// The URL of the request. On the dart:io path, each redirect hop is
  /// reported with its own URL.
  final Uri url;

  /// The protocol, normalised to `http/1.1`, `h2` or `h3` (see
  /// [normalizeProtocol]), or the raw name when the stack reports one this
  /// package does not know.
  final String protocol;

  /// The stack that sent the request.
  final PinStack stack;

  @override
  String toString() => 'ProtocolReport(${stack.name} $protocol $url)';
}

/// Called once per completed request with the protocol it used. Exceptions
/// it throws are ignored, so a bug in logging code cannot break requests.
typedef ProtocolCallback = void Function(ProtocolReport report);

/// Normalises a protocol name reported by an HTTP stack to `http/1.1`, `h2`
/// or `h3`. Draft HTTP/3 names (`h3-29`) become `h3`; unknown names are
/// returned unchanged.
String normalizeProtocol(String raw) {
  final p = raw.trim().toLowerCase();
  if (p == 'http/1.1') return 'http/1.1';
  if (p == 'h2' || p == 'http/2' || p == 'http/2.0') return 'h2';
  if (p == 'h3' || p.startsWith('h3-') || p == 'http/3' || p == 'quic') {
    return 'h3';
  }
  return raw;
}

/// Calls [callback] with [report], ignoring anything it throws.
void reportProtocol(ProtocolCallback? callback, ProtocolReport report) {
  if (callback == null) return;
  try {
    callback(report);
  } on Object {
    // Never let an observer change the outcome of a request.
  }
}
