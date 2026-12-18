// Ключи MTProto из записи Vault: разложены могут быть по-разному.
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';

void main() {
  const hash = '0123456789abcdef0123456789abcdef';

  test('api_id логином, хеш значением', () {
    expect(parseTgApi('1234567', '', hash), (1234567, hash));
  });

  test('оба в значении', () {
    expect(parseTgApi('me', '', 'api_id: 7654321\napi_hash: ${hash.toUpperCase()}'),
        (7654321, hash));
  });

  test('id в описании', () {
    expect(parseTgApi('', 'app 99887766', hash), (99887766, hash));
  });

  test('без хеша или id — null', () {
    expect(parseTgApi('123456', '', 'nope'), isNull);
    expect(parseTgApi('', '', hash), isNull);
  });
}
