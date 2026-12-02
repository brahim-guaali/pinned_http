import 'package:pinned_http/pinned_http.dart';
import 'package:test/test.dart';

void main() {
  group('normalizeProtocol', () {
    for (final (raw, want) in [
      ('http/1.1', 'http/1.1'),
      ('HTTP/1.1', 'http/1.1'),
      ('h2', 'h2'),
      ('http/2', 'h2'),
      ('h3', 'h3'),
      ('h3-29', 'h3'),
      ('h3-Q050', 'h3'),
      ('http/3', 'h3'),
      ('quic', 'h3'),
      ('http/1.0', 'http/1.0'),
      ('spdy/3', 'spdy/3'),
      ('', ''),
    ]) {
      test('"$raw" -> "$want"', () => expect(normalizeProtocol(raw), want));
    }
  });

  test('ProtocolReport.toString names the stack and protocol', () {
    final r = ProtocolReport(
      url: Uri.parse('https://a.example/'),
      protocol: 'h3',
      stack: PinStack.urlSession,
    );
    expect(r.toString(), 'ProtocolReport(urlSession h3 https://a.example/)');
  });
}
