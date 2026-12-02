// Connections to pinned hosts on the dart:io path, in the default mode:
// normal certificate validation first, then the pin, on the same socket,
// before any request byte is sent.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// One entry of a `findProxy` answer: direct, or a proxy with optional
/// basic-auth credentials.
typedef ProxyEntry = ({String? host, int? port, String? auth});

/// Parses a `findProxy` answer (`"PROXY host:port; DIRECT"`, with optional
/// `user:password@` before the host) into entries, in order. Unknown entries
/// are skipped; an answer with no usable entry means direct.
List<ProxyEntry> parseProxySpec(String spec) {
  final out = <ProxyEntry>[];
  for (final raw in spec.split(';')) {
    final entry = raw.trim();
    if (entry.isEmpty) continue;
    if (entry.toUpperCase() == 'DIRECT') {
      out.add((host: null, port: null, auth: null));
      continue;
    }
    if (!entry.toUpperCase().startsWith('PROXY ')) continue;
    var rest = entry.substring(6).trim();
    String? auth;
    final at = rest.lastIndexOf('@');
    if (at >= 0) {
      auth = base64.encode(utf8.encode(rest.substring(0, at)));
      rest = rest.substring(at + 1);
    }
    final colon = rest.lastIndexOf(':');
    final host = colon < 0 ? rest : rest.substring(0, colon);
    final port = colon < 0 ? 1080 : int.tryParse(rest.substring(colon + 1));
    if (host.isEmpty || port == null) continue;
    out.add((host: host, port: port, auth: auth));
  }
  return out.isEmpty ? [(host: null, port: null, auth: null)] : out;
}

/// Opens a TLS connection to [host]:[port] (through the first proxy in
/// [proxies] that accepts a TCP connection, with an HTTP `CONNECT` tunnel),
/// validated against [context] with the host name checked, and returns it
/// only after [verify] accepts its leaf certificate. On a rejection the
/// socket is destroyed and [verify]'s exception is thrown: nothing has been
/// written to the TLS connection.
Future<SecureSocket> connectVerified(
  String host,
  int port, {
  required SecurityContext context,
  required List<ProxyEntry> proxies,
  required void Function(X509Certificate leaf) verify,
  required void Function(void Function() cancel) onCancelable,
}) async {
  Object? lastError;
  StackTrace? lastTrace;
  for (final proxy in proxies) {
    Socket? tcp;
    try {
      if (proxy.host == null) {
        final task = await SecureSocket.startConnect(
          host,
          port,
          context: context,
        );
        onCancelable(task.cancel);
        return _verified(await task.socket, verify);
      }
      final task = await Socket.startConnect(proxy.host, proxy.port!);
      onCancelable(task.cancel);
      tcp = await task.socket;
    } on SocketException catch (e, s) {
      // Could not reach this proxy (or the host): try the next entry, as
      // HttpClient does.
      lastError = e;
      lastTrace = s;
      continue;
    }
    await _tunnel(tcp, host, port, proxy.auth);
    final secure = await SecureSocket.secure(tcp, host: host, context: context);
    return _verified(secure, verify);
  }
  Error.throwWithStackTrace(lastError!, lastTrace!);
}

SecureSocket _verified(
  SecureSocket socket,
  void Function(X509Certificate leaf) verify,
) {
  try {
    final leaf = socket.peerCertificate;
    if (leaf == null) {
      throw const HandshakeException('The server sent no certificate');
    }
    verify(leaf);
    return socket;
  } catch (_) {
    socket.destroy();
    rethrow;
  }
}

/// Sends `CONNECT host:port` on [socket] and waits for a 2xx answer.
Future<void> _tunnel(Socket socket, String host, int port, String? auth) {
  final target = host.contains(':') ? '[$host]:$port' : '$host:$port';
  socket.write(
    'CONNECT $target HTTP/1.1\r\n'
    'Host: $target\r\n'
    '${auth == null ? '' : 'Proxy-Authorization: Basic $auth\r\n'}'
    '\r\n',
  );
  final done = Completer<void>();
  final received = BytesBuilder(copy: false);
  void fail(Object e) {
    if (done.isCompleted) return;
    socket.destroy();
    done.completeError(e);
  }

  socket.listen(
    (data) {
      if (done.isCompleted) return;
      received.add(data);
      final bytes = received.toBytes();
      final end = _headerEnd(bytes);
      if (end < 0) {
        if (bytes.length > 16 * 1024) {
          fail(const HttpException('Proxy sent an oversized CONNECT answer'));
        }
        return;
      }
      final status = latin1.decode(bytes.sublist(0, end)).split('\r\n').first;
      final code = int.tryParse(status.split(' ').elementAtOrNull(1) ?? '');
      if (code == null || code < 200 || code > 299) {
        fail(HttpException('Proxy failed to establish tunnel ($status)'));
      } else if (end + 4 != bytes.length) {
        // The server speaks only after our TLS ClientHello: bytes here mean
        // the proxy is not a plain tunnel.
        fail(const HttpException('Proxy sent data before the TLS handshake'));
      } else {
        done.complete();
      }
    },
    onError: fail,
    onDone: () => fail(
      const SocketException('Proxy closed the connection during CONNECT'),
    ),
  );
  return done.future;
}

int _headerEnd(Uint8List b) {
  for (var i = 0; i + 3 < b.length; i++) {
    if (b[i] == 13 && b[i + 1] == 10 && b[i + 2] == 13 && b[i + 3] == 10) {
      return i;
    }
  }
  return -1;
}
