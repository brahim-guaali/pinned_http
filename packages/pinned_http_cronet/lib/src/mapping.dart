// Pure mappings between pinned_http and Cronet, testable off-device.
import 'dart:convert';

import 'package:cronet_http/cronet_http.dart';
import 'package:http/http.dart' as http;
import 'package:pinned_http/pinned_http.dart';
import 'package:pinned_http/stack.dart';

/// How long Cronet keeps pins that have no `PinSet.expires`: far enough away
/// never to lapse in an app's life.
const pinLifetime = Duration(days: 3653); // about ten years

/// Chromium's net error for a pinned host whose verified chain has no pinned
/// key (`net/base/net_error_list.h`).
const errSslPinnedKeyNotInCertChain = -150;

/// The Cronet pins for [pins], expiring at `pins.expires`, or [pinLifetime]
/// after [now] when it has none.
///
/// * `api.example.com` pins exactly that host (`includeSubdomains: false`).
/// * `*.example.com` becomes `example.com` with `includeSubdomains: true`.
///   Cronet has no one-level wildcard, so this is stricter than `PinSet`:
///   the apex `example.com` and deeper names (`a.b.example.com`) are pinned
///   too, with the same pins.
/// * Pinning both `example.com` and `*.example.com` needs the same pins on
///   both: Cronet takes one entry per host, so they become one entry with
///   `includeSubdomains: true`. Different pins on the two would let each name
///   accept the other's keys, so that throws an [ArgumentError].
///
/// A more specific entry wins in Cronet, so `a.example.com` pinned exactly
/// keeps its own pins under `*.example.com`.
List<PublicKeyPins> cronetPublicKeyPins(PinSet pins, {required DateTime now}) {
  final merged = <String, (Set<String>, bool)>{};
  pins.byHost.forEach((name, hostPins) {
    final wildcard = name.startsWith('*.');
    final host = wildcard ? name.substring(2) : name;
    final previous = merged[host];
    if (previous != null &&
        (previous.$1.length != hostPins.length ||
            !previous.$1.containsAll(hostPins))) {
      throw ArgumentError.value(
        name,
        'pins',
        'Cronet cannot pin $host and *.$host with different pins; '
            'give both the same pins or pin only one of them',
      );
    }
    merged[host] = (
      {...?previous?.$1, ...hostPins},
      wildcard || (previous?.$2 ?? false),
    );
  });
  final expiration = pins.expires ?? now.add(pinLifetime);
  return [
    for (final MapEntry(key: host, value: (hostPins, subdomains))
        in merged.entries)
      PublicKeyPins(
        host: host,
        pinsSha256: [
          for (final pin in hostPins.toList()..sort())
            base64.decode(pin.substring(pinPrefix.length)),
        ],
        includeSubdomains: subdomains,
        expirationDate: expiration,
      ),
  ];
}

/// QUIC hints `(host, 443, 443)` for every exact pinned host, so Cronet tries
/// HTTP/3 on the first request instead of waiting for `Alt-Svc`.
List<(String, int, int)> cronetQuicHints(PinSet pins) => [
  for (final host in pins.byHost.keys)
    if (!host.startsWith('*.')) (host, 443, 443),
];

/// Whether [error], thrown by `CronetClient`, is Cronet refusing a pinned
/// host's certificate chain.
///
/// Cronet reports it as a `NetworkException` (or its `QuicException`
/// subclass) whose `cronetInternalErrorCode` is
/// [errSslPinnedKeyNotInCertChain]. The message check is a second line for
/// any other wrapper: Cronet writes `net::ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN`
/// and `InternalErrorCode=-150` into it.
bool isCronetPinFailure(Object error) {
  if (error is NetworkException &&
      error.cronetInternalErrorCode == errSslPinnedKeyNotInCertChain) {
    return true;
  }
  if (error is! http.ClientException) return false;
  final message = error.message;
  return message.contains('ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN') ||
      message.contains('InternalErrorCode=$errSslPinnedKeyNotInCertChain,') ||
      message.endsWith('InternalErrorCode=$errSslPinnedKeyNotInCertChain');
}

/// The protocol of a Cronet response for `onProtocol`: `h3`, `h2` or
/// `http/1.1` (see `normalizeProtocol`), or `unknown` when Cronet reports
/// none (it gives an empty string or `unknown` for some HTTP/1.1 responses).
String cronetProtocol(http.StreamedResponse response) {
  final raw = response is CronetStreamedResponse
      ? response.negotiatedProtocol
      : '';
  if (raw.isEmpty) return 'unknown';
  return normalizeProtocol(raw);
}
