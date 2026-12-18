// Умная сверка импорта Bitwarden — сердце фичи: не плодить копии,
// дописывать недостающее, не двоить пасскеи.
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/bitwarden.dart';
import 'package:xfloat/models.dart';

VaultRecord rec(String name, String addr, List<String> auth,
        {String user = '', bool totp = false}) =>
    VaultRecord(name, 'web', 'norm', user, null, auth, addr, '', '', 0,
        false, false, 0, false, totp);

void main() {
  test('разбор: логины, семя из otpauth, пасскеи', () {
    final logins = parseBitwarden({
      'items': [
        {
          'type': 1, 'name': 'GitHub', 'notes': 'зам',
          'login': {
            'username': 'ivan', 'password': 'p@ss',
            'totp': 'otpauth://totp/GitHub?secret=ABCD2345&issuer=GitHub',
            'uris': [{'uri': 'https://github.com/login'}],
            'fido2Credentials': [{
              'rpId': 'github.com', 'userName': 'ivan',
              'userHandle': 'aGFuZGxl', 'credentialId': 'Y3JlZA',
              'keyValue': 'a2V5cGtjczg',
            }],
          },
        },
        {'type': 2, 'name': 'заметка', 'notes': 'не логин'},
      ],
    });
    expect(logins.length, 1);
    final g = logins.first;
    expect(g.name, 'GitHub');
    expect(g.host, 'github.com');
    expect(g.password, 'p@ss');
    expect(g.totp, 'ABCD2345', reason: 'секрет вынут из otpauth');
    expect(g.passkeys.length, 1);
    expect(g.passkeys.first.keyPkcs8, 'a2V5cGtjczg');
  });

  test('сверка: новая, дописать пароль/семя, пропуск полной', () {
    final logins = parseBitwarden({
      'items': [
        {'type': 1, 'name': 'Новый', 'login': {'password': 'x', 'uris': [{'uri': 'new.example'}]}},
        {'type': 1, 'name': 'Есть без пароля', 'login': {'password': 'y', 'uris': [{'uri': 'a.example'}]}},
        {'type': 1, 'name': 'Полная', 'login': {'password': 'z', 'totp': 'S', 'uris': [{'uri': 'b.example'}]}},
      ],
    });
    final existing = [
      rec('a запись', 'a.example', const []),        // есть, но без пароля
      rec('b запись', 'b.example', const ['pass'], totp: true), // полная
    ];
    final plan = planBitwardenImport(logins, existing);
    final kinds = plan.map((a) => a.kind).toList();
    expect(kinds.contains(BwActKind.createLogin), true, reason: 'new.example — новая');
    expect(kinds.contains(BwActKind.addPass), true, reason: 'a.example — дописать пароль');
    expect(kinds.where((k) => k == BwActKind.skipDup).isNotEmpty, true,
        reason: 'b.example — полная, пропуск');
    // В a.example НЕ заводим копию — дописываем в существующую.
    final addP = plan.firstWhere((a) => a.kind == BwActKind.addPass);
    expect(addP.into, 'a запись');
  });

  test('пасскеи: новый заводим, дубль — пропуск', () {
    final logins = parseBitwarden({
      'items': [
        {'type': 1, 'name': 'S1', 'login': {
          'username': 'u1',
          'uris': [{'uri': 'site1.example'}],
          'fido2Credentials': [{'rpId': 'site1.example', 'userName': 'u1', 'keyValue': 'k1'}],
        }},
        {'type': 1, 'name': 'S2', 'login': {
          'username': 'u2',
          'uris': [{'uri': 'site2.example'}],
          'fido2Credentials': [{'rpId': 'site2.example', 'userName': 'u2', 'keyValue': 'k2'}],
        }},
      ],
    });
    final existing = [
      rec('site2 пасскей', 'site2.example', const ['passkey_soft'], user: 'u2'),
    ];
    final plan = planBitwardenImport(logins, existing);
    final pk = plan.where((a) => a.passkey != null).toList();
    expect(pk.firstWhere((a) => a.passkey!.rpId == 'site1.example').kind,
        BwActKind.createPasskey, reason: 'site1 — новый пасскей');
    expect(pk.firstWhere((a) => a.passkey!.rpId == 'site2.example').kind,
        BwActKind.skipDup, reason: 'site2 — дубль, пропуск');
  });
}
