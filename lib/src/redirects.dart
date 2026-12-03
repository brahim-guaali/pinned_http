// Redirects followed one hop at a time, for stacks that would otherwise
// follow them on their own (URLSession, Cronet).
import 'dart:async';

import 'package:http/http.dart' as http;

import 'pins.dart';

/// Sends [request] through [sendOne], following its redirects here, one hop
/// at a time, with the same rules on every stack:
///
/// * `GET` and `HEAD` follow every redirect (301, 302, 303, 307, 308); any
///   other method follows only a `303`, as a `GET` without a body, and gets
///   the other 3xx responses back, as `HttpClient` does.
/// * A hop to `http://` on a pinned host is refused before anything is sent.
/// * `Authorization`, `Cookie` and `Proxy-Authorization` are dropped when a
///   hop leaves the origin (scheme, host and port) they were sent to.
/// * At most `request.maxRedirects` hops.
///
/// [sendOne] gets requests with `followRedirects` false and must not follow
/// redirects itself. [onHop] is called for every redirect response, after
/// its body is drained, with the URL it came from.
Future<http.StreamedResponse> sendFollowingRedirects(
  http.BaseRequest request,
  PinSet pins,
  Future<http.StreamedResponse> Function(http.BaseRequest hop) sendOne, {
  void Function(Uri url, http.StreamedResponse response)? onHop,
}) async {
  final trigger = request is http.Abortable ? request.abortTrigger : null;
  // finalize() first: MultipartRequest sets its content-type there.
  Stream<List<int>>? body = request.finalize();
  var method = request.method;
  var url = request.url;
  final headers = {...request.headers};
  var contentLength = request.contentLength;
  for (var hops = 0; ; hops++) {
    final hop =
        http.AbortableStreamedRequest(method, url, abortTrigger: trigger)
          ..headers.addAll(headers)
          ..contentLength = contentLength
          ..followRedirects = false
          ..persistentConnection = request.persistentConnection;
    if (body != null) {
      unawaited(body.pipe(hop.sink).catchError((Object _) {}));
    } else {
      unawaited(hop.sink.close());
    }
    final response = await sendOne(hop);
    final location = response.headers['location'];
    final next = request.followRedirects && location != null
        ? redirectMethod(method, response.statusCode)
        : null;
    if (next == null) {
      return finalResponse(response, request: request, url: url);
    }
    await response.stream.drain<void>();
    onHop?.call(url, response);
    final target = redirectTarget(
      request: request,
      pins: pins,
      hops: hops,
      from: url,
      location: location!,
      headers: headers,
    );
    method = next;
    url = target;
    body = null;
    contentLength = null;
  }
}

/// The rules every stack applies to a redirect it follows from [from] to
/// [location] (already allowed by [redirectMethod]): throws a
/// [http.ClientException] past `request.maxRedirects` hops or for a hop to
/// `http://` on a pinned host; removes from [headers] the credentials when
/// the hop leaves the origin, and the body headers (the next hop is a `GET`
/// or `HEAD` without a body). Returns the next URL.
Uri redirectTarget({
  required http.BaseRequest request,
  required PinSet pins,
  required int hops,
  required Uri from,
  required String location,
  required Map<String, String> headers,
}) {
  if (hops >= request.maxRedirects) {
    throw http.ClientException('Redirect limit exceeded', request.url);
  }
  final target = from.resolve(location);
  if (target.isScheme('http') && pins.isPinned(target.host)) {
    throw http.ClientException(
      'Redirect to a pinned host over plain http',
      target,
    );
  }
  if (!sameOrigin(from, target)) {
    // Credentials stay with the origin they were sent to, as HttpClient
    // and browsers do.
    headers.removeWhere((k, _) => credentialHeaders.contains(k.toLowerCase()));
  }
  headers.removeWhere((k, _) => _bodyHeaders.contains(k.toLowerCase()));
  return target;
}

/// Headers dropped when a redirect leaves the origin.
const credentialHeaders = {'authorization', 'cookie', 'proxy-authorization'};

const _bodyHeaders = {
  'content-type',
  'content-length',
  'content-encoding',
  'transfer-encoding',
};

/// Whether [a] and [b] have the same scheme, host and port.
bool sameOrigin(Uri a, Uri b) =>
    a.scheme == b.scheme &&
    a.host.toLowerCase() == b.host.toLowerCase() &&
    a.port == b.port;

/// The method of the next hop after a [status] answer to [method], or
/// `null` when the redirect is not followed. The same rules as
/// `HttpClient`: GET and HEAD follow every redirect; any other method
/// follows only 303, as a GET without a body.
String? redirectMethod(String method, int status) {
  if (!isRedirect(status)) return null;
  final m = method.toUpperCase();
  if (m == 'GET' || m == 'HEAD') return m;
  return status == 303 ? 'GET' : null;
}

/// Whether [status] is a redirect this package follows.
bool isRedirect(int status) =>
    status == 301 ||
    status == 302 ||
    status == 303 ||
    status == 307 ||
    status == 308;

/// [response] as the answer to the caller's [request], with the [url] it
/// finally came from, and [onDone] called once its body has been read.
http.StreamedResponse finalResponse(
  http.StreamedResponse response, {
  required http.BaseRequest request,
  required Uri url,
  void Function()? onDone,
}) => _FinalResponse(
  onDone == null
      ? response.stream
      : response.stream.transform(
          StreamTransformer.fromHandlers(
            handleDone: (sink) {
              onDone();
              sink.close();
            },
          ),
        ),
  response.statusCode,
  url: url,
  contentLength: response.contentLength,
  request: request,
  headers: response.headers,
  isRedirect: response.isRedirect,
  persistentConnection: response.persistentConnection,
  reasonPhrase: response.reasonPhrase,
);

class _FinalResponse extends http.StreamedResponse
    implements http.BaseResponseWithUrl {
  _FinalResponse(
    super.stream,
    super.statusCode, {
    required this.url,
    super.contentLength,
    super.request,
    super.headers,
    super.isRedirect,
    super.persistentConnection,
    super.reasonPhrase,
  });

  @override
  final Uri url;
}
