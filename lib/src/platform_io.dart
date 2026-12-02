import 'dart:io';

import 'package:http/http.dart' as http;

import 'cupertino_pinning.dart';
import 'io_pinning.dart';
import 'pins.dart';

/// Creates the platform client behind `PinnedClient`.
http.Client createPinnedClient(
  PinSet pins, {
  PinCheckCallback? onPinCheck,
  ProtocolCallback? onProtocol,
  String Function(Uri url)? findProxy,
  required bool forceDartIo,
  bool preferHttp3 = true,
}) {
  if (!forceDartIo && (Platform.isIOS || Platform.isMacOS)) {
    // preferHttp3 has no effect here: see cupertinoPinnedClient.
    return cupertinoPinnedClient(
      pins,
      onPinCheck: onPinCheck,
      onProtocol: onProtocol,
    );
  }
  return IoPinnedClient(
    pins,
    onPinCheck: onPinCheck,
    onProtocol: onProtocol,
    findProxy: findProxy,
  );
}
