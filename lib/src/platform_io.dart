import 'dart:io';

import 'package:http/http.dart' as http;

import 'cupertino_pinning.dart';
import 'io_pinning.dart';
import 'pins.dart';

/// The stack `createPinnedClient` uses here.
PinStack defaultStack({required bool forceDartIo}) =>
    !forceDartIo && (Platform.isIOS || Platform.isMacOS)
    ? PinStack.urlSession
    : PinStack.dartIo;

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
  List<String>? extraRootCertificates,
  Duration? connectionTimeout,
}) {
  if (defaultStack(forceDartIo: forceDartIo) == PinStack.urlSession) {
    // preferHttp3 has no effect here: see cupertinoPinnedClient.
    return cupertinoPinnedClient(
      pins,
      onPinCheck: onPinCheck,
      onProtocol: onProtocol,
      reportOnly: reportOnly,
    );
  }
  return IoPinnedClient(
    pins,
    onPinCheck: onPinCheck,
    onProtocol: onProtocol,
    findProxy: findProxy,
    pinOnly: pinOnly,
    reportOnly: reportOnly,
    extraRootCertificates: extraRootCertificates,
    connectionTimeout: connectionTimeout,
  );
}
