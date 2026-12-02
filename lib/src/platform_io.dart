import 'dart:io';

import 'package:http/http.dart' as http;

import 'cupertino_pinning.dart';
import 'io_pinning.dart';
import 'pins.dart';

/// Creates the platform client behind `PinnedClient`.
http.Client createPinnedClient(
  PinSet pins, {
  PinCheckCallback? onPinCheck,
  String Function(Uri url)? findProxy,
  required bool forceDartIo,
}) {
  if (!forceDartIo && (Platform.isIOS || Platform.isMacOS)) {
    return cupertinoPinnedClient(pins, onPinCheck: onPinCheck);
  }
  return IoPinnedClient(pins, onPinCheck: onPinCheck, findProxy: findProxy);
}
