@TestOn('vm')
library;

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:pinned_http/pinned_http.dart';
import 'package:pinned_http/stack.dart';
import 'package:test/test.dart';

const _pins = [
  'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
  'sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=',
];

void main() {
  test('PinnedClient reports the default stack', () {
    final client = PinnedClient(pins: {'a.example': _pins}, forceDartIo: true);
    expect(client.stack, PinStack.dartIo);
    client.close();
  });

  test(
    'pinnedClientFromStack reports its stack and refuses plain http',
    () async {
      var sent = 0;
      final client = pinnedClientFromStack(
        pins: PinSet({'a.example': _pins}),
        client: MockClient((_) async {
          sent++;
          return http.Response('ok', 200);
        }),
        stack: PinStack.cronet,
      );
      expect(client.stack, PinStack.cronet);
      expect(
        () => client.get(Uri.parse('http://a.example/')),
        throwsA(isA<http.ClientException>()),
      );
      expect((await client.get(Uri.parse('https://a.example/'))).body, 'ok');
      expect((await client.get(Uri.parse('http://b.example/'))).body, 'ok');
      expect(sent, 2);
    },
  );

  test('PinSet.byHost lists normalised hosts', () {
    final set = PinSet({'A.Example.': _pins, '*.b.example': _pins});
    expect(set.byHost.keys, unorderedEquals(['a.example', '*.b.example']));
    expect(set.byHost['a.example'], _pins.toSet());
  });
}
