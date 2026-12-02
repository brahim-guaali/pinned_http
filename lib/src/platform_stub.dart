import 'package:http/http.dart' as http;

import 'pins.dart';

/// Creates the platform client behind `PinnedClient`.
http.Client createPinnedClient(
  PinSet pins, {
  PinCheckCallback? onPinCheck,
  ProtocolCallback? onProtocol,
  String Function(Uri url)? findProxy,
  required bool forceDartIo,
  bool preferHttp3 = true,
}) => throw UnsupportedError(
  'pinned_http does not support the web: browsers do not let pages pin '
  'certificates.',
);
