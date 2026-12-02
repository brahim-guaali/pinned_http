import 'package:http/http.dart' as http;

import 'pins.dart';

/// Creates the platform client behind `PinnedClient`.
http.Client createPinnedClient(
  PinSet pins, {
  PinCheckCallback? onPinCheck,
  String Function(Uri url)? findProxy,
  required bool forceDartIo,
}) => throw UnsupportedError(
  'pinned_http does not support the web: browsers do not let pages pin '
  'certificates.',
);
