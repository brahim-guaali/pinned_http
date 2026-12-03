import 'package:http/http.dart' as http;

import 'pins.dart';

/// The stack `createPinnedClient` uses here: none on the web.
PinStack defaultStack({required bool forceDartIo}) =>
    throw UnsupportedError('pinned_http does not support the web.');

/// Creates the platform client behind `PinnedClient`.
http.Client createPinnedClient(
  PinSet pins, {
  PinCheckCallback? onPinCheck,
  ProtocolCallback? onProtocol,
  String Function(Uri url)? findProxy,
  required bool forceDartIo,
  bool preferHttp3 = true,
  bool pinOnly = false,
  bool reportOnly = false,
  Duration? connectionTimeout,
  List<String>? extraRootCertificates,
}) => throw UnsupportedError(
  'pinned_http does not support the web: browsers do not let pages pin '
  'certificates.',
);
