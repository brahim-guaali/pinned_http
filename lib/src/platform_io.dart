import 'dart:io';

import 'package:http/http.dart' as http;

import 'cupertino_pinning.dart';
import 'io_pinning.dart';
import 'pins.dart';

http.Client createPinnedClient(
  PinSet pins, {
  PinCheckCallback? onPinCheck,
  String Function(Uri url)? findProxy,
  required bool useDartIo,
}) {
  if (!useDartIo && (Platform.isIOS || Platform.isMacOS)) {
    return cupertinoPinnedClient(pins, onPinCheck: onPinCheck);
  }
  return IoPinnedClient(pins, onPinCheck: onPinCheck, findProxy: findProxy);
}
