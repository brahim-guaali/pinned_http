// Pure Dart: no Flutter, no dart:io. Used by the client and by the CLI.
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// Prefix of every pin string.
const pinPrefix = 'sha256/';

/// Returns the pin (`sha256/<base64>`) of the SubjectPublicKeyInfo of the
/// DER-encoded X.509 certificate [certificateDer].
///
/// Throws [FormatException] if [certificateDer] is not a certificate.
String spkiPinOfCertificate(List<int> certificateDer) =>
    spkiPinOfSpki(extractSpki(certificateDer));

/// Returns the pin (`sha256/<base64>`) of DER-encoded SubjectPublicKeyInfo
/// bytes.
String spkiPinOfSpki(List<int> spkiDer) =>
    '$pinPrefix${base64.encode(sha256.convert(spkiDer).bytes)}';

/// Extracts the DER bytes (tag, length and value) of the
/// SubjectPublicKeyInfo of a DER-encoded X.509 certificate.
///
/// ```text
/// Certificate  ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }
/// TBSCertificate ::= SEQUENCE {
///   [0] EXPLICIT version OPTIONAL, serialNumber, signature, issuer,
///   validity, subject, subjectPublicKeyInfo, ... }
/// ```
Uint8List extractSpki(List<int> certificateDer) {
  final der = certificateDer is Uint8List
      ? certificateDer
      : Uint8List.fromList(certificateDer);
  final cert = _readTlv(der, 0, der.length);
  _expectTag(cert, 0x30, 'Certificate');
  if (cert.end != der.length) {
    throw const FormatException('Trailing bytes after the certificate');
  }
  final tbs = _readTlv(der, cert.valueStart, cert.end);
  _expectTag(tbs, 0x30, 'TBSCertificate');

  var offset = tbs.valueStart;
  var field = _readTlv(der, offset, tbs.end);
  if (field.tag == 0xa0) {
    // Explicit version tag.
    offset = field.end;
    field = _readTlv(der, offset, tbs.end);
  }
  _expectTag(field, 0x02, 'serialNumber');
  const names = ['signature', 'issuer', 'validity', 'subject'];
  for (final name in names) {
    offset = field.end;
    field = _readTlv(der, offset, tbs.end);
    _expectTag(field, 0x30, name);
  }
  offset = field.end;
  final spki = _readTlv(der, offset, tbs.end);
  _expectTag(spki, 0x30, 'subjectPublicKeyInfo');
  // Sanity check: SPKI ::= SEQUENCE { AlgorithmIdentifier, BIT STRING }.
  final alg = _readTlv(der, spki.valueStart, spki.end);
  _expectTag(alg, 0x30, 'AlgorithmIdentifier');
  final key = _readTlv(der, alg.end, spki.end);
  _expectTag(key, 0x03, 'subjectPublicKey');
  if (key.end != spki.end) {
    throw const FormatException('Unexpected data in subjectPublicKeyInfo');
  }
  return Uint8List.sublistView(der, spki.start, spki.end);
}

/// Decodes every certificate in a PEM text to DER.
List<Uint8List> pemToDer(String pem) {
  final re = RegExp(
    r'-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----',
  );
  return [
    for (final m in re.allMatches(pem))
      base64.decode(m.group(1)!.replaceAll(RegExp(r'\s'), '')),
  ];
}

class _Tlv {
  _Tlv(this.tag, this.start, this.valueStart, this.end);
  final int tag;
  final int start;
  final int valueStart;
  final int end;
}

void _expectTag(_Tlv tlv, int tag, String name) {
  if (tlv.tag != tag) {
    throw FormatException(
      'Expected $name (tag 0x${tag.toRadixString(16)}), '
      'found tag 0x${tlv.tag.toRadixString(16)} at offset ${tlv.start}',
    );
  }
}

_Tlv _readTlv(Uint8List der, int offset, int limit) {
  if (offset + 2 > limit) {
    throw FormatException('Truncated DER at offset $offset');
  }
  final tag = der[offset];
  if (tag & 0x1f == 0x1f) {
    throw FormatException('High tag numbers are not used in X.509 ($offset)');
  }
  var pos = offset + 1;
  var length = der[pos++];
  if (length & 0x80 != 0) {
    final count = length & 0x7f;
    if (count == 0 || count > 4) {
      throw FormatException('Unsupported DER length at offset $offset');
    }
    if (pos + count > limit) {
      throw FormatException('Truncated DER length at offset $offset');
    }
    length = 0;
    for (var i = 0; i < count; i++) {
      length = (length << 8) | der[pos++];
    }
    if (length < 0x80) {
      throw FormatException('Non-minimal DER length at offset $offset');
    }
  }
  final end = pos + length;
  if (end > limit) {
    throw FormatException('DER value runs past its container ($offset)');
  }
  return _Tlv(tag, offset, pos, end);
}
