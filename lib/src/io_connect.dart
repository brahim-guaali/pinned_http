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
/// `user:password@` before the host and `[...]` around an IPv6 address) into
/// entries, in order, with the rules `HttpClient` uses: a malformed entry
/// throws an [HttpException]. An empty answer means direct.
List<ProxyEntry> parseProxySpec(String spec) {
  Never invalid([String extra = '']) =>
      throw HttpException('Invalid proxy configuration $spec$extra');
  final out = <ProxyEntry>[];
  for (final raw in spec.split(';')) {
    final entry = raw.trim();
    if (entry.isEmpty) continue;
    if (entry == 'DIRECT') {
      out.add((host: null, port: null, auth: null));
      continue;
    }
    if (!entry.startsWith('PROXY ')) invalid();
    var rest = entry.substring(6).trim();
    String? auth;
    final at = rest.lastIndexOf('@');
    if (at >= 0) {
      final userinfo = rest.substring(0, at).trim();
      final colon = userinfo.indexOf(':');
      if (colon <= 0 || colon == userinfo.length - 1) invalid();
      final user = userinfo.substring(0, colon).trim();
      final password = userinfo.substring(colon + 1).trim();
      auth = base64.encode(utf8.encode('$user:$password'));
      rest = rest.substring(at + 1).trim();
    }
    final colon = rest.lastIndexOf(':');
    if (colon <= 0 || colon == rest.length - 1) invalid();
    var host = rest.substring(0, colon).trim();
    if (host.startsWith('[') && host.endsWith(']')) {
      host = host.substring(1, host.length - 1);
    }
    final portString = rest.substring(colon + 1).trim();
    final port = int.tryParse(portString);
    if (port == null) invalid(", invalid port '$portString'");
    out.add((host: host, port: port, auth: auth));
  }
  return out.isEmpty ? [(host: null, port: null, auth: null)] : out;
}

/// How long a proxy may take to answer `CONNECT`, by default.
const defaultTunnelTimeout = Duration(seconds: 30);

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
  void Function(X509Certificate leaf)? onUntrusted,
  Duration tunnelTimeout = defaultTunnelTimeout,
  bool skipValidation = false,
}) async {
  // Called by BoringSSL on a verification error, with the certificate where
  // validation failed, which may be an intermediate rather than the leaf.
  // The handshake is let through so the leaf can be read; without
  // [skipValidation] the connection is then destroyed before anything is
  // written to it, and [onUntrusted] gets the real leaf.
  var untrustedSeen = false;
  bool untrusted(X509Certificate _) {
    untrustedSeen = true;
    return true;
  }

  Object? lastError;
  StackTrace? lastTrace;
  for (final proxy in proxies) {
    // TCP first, then TLS on that socket. Cancelling closes the TCP
    // connection up to the start of the handshake (and the proxy tunnel);
    // once SecureSocket.secure has taken the socket, dart:io gives no handle
    // to stop the handshake, as with HttpClient itself.
    Socket tcp;
    try {
      final task = await Socket.startConnect(
        proxy.host ?? host,
        proxy.port ?? port,
      );
      onCancelable(task.cancel);
      tcp = await task.socket;
    } on SocketException catch (e, s) {
      // Could not reach this proxy (or the host): try the next entry, as
      // HttpClient does.
      lastError = e;
      lastTrace = s;
      continue;
    }
    final connected = tcp;
    onCancelable(connected.destroy);
    if (proxy.host != null) {
      await _tunnel(tcp, host, port, proxy.auth, tunnelTimeout);
    }
    final secure = await SecureSocket.secure(
      tcp,
      host: host,
      context: context,
      onBadCertificate: untrusted,
    );
    if (untrustedSeen && !skipValidation) {
      _rejectUntrusted(secure, host, onUntrusted);
    }
    return _verified(secure, verify);
  }
  Error.throwWithStackTrace(lastError!, lastTrace!);
}

/// Destroys [socket], whose chain failed normal validation, after passing
/// its leaf to [onUntrusted], and throws a [HandshakeException] as a failed
/// handshake would.
Never _rejectUntrusted(
  SecureSocket socket,
  String host,
  void Function(X509Certificate leaf)? onUntrusted,
) {
  final leaf = socket.peerCertificate;
  socket.destroy();
  if (leaf != null) onUntrusted?.call(leaf);
  throw HandshakeException(
    'CERTIFICATE_VERIFY_FAILED: the certificate of $host failed normal '
    'validation (trust store, host name or dates)',
  );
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
Future<void> _tunnel(
  Socket socket,
  String host,
  int port,
  String? auth,
  Duration tunnelTimeout,
) {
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
    // Complete first: destroying the socket can call onDone, and with it
    // fail, again.
    done.completeError(e);
    socket.destroy();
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
  final timer = Timer(
    tunnelTimeout,
    () => fail(
      SocketException(
        'Proxy did not answer CONNECT within ${tunnelTimeout.inSeconds} s',
      ),
    ),
  );
  return done.future.whenComplete(timer.cancel);
}

int _headerEnd(Uint8List b) {
  for (var i = 0; i + 3 < b.length; i++) {
    if (b[i] == 13 && b[i + 1] == 10 && b[i + 2] == 13 && b[i + 3] == 10) {
      return i;
    }
  }
  return -1;
}
