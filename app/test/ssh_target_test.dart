// Разбор адреса для команды `ssh`.
//
// Ошибка тут ТИХАЯ: промахнувшись мимо порта, ssh уходит на 22 и просто
// не подключается — ровно то, что случилось с карточкой shop, где
// порт 3322 стоял в заметке, а не в адресе. Адреса в Vault разношёрстные,
// поэтому разбор проверяем на всех живых формах.
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/platform.dart';

void main() {
  test('порт берётся из адреса, когда он там есть', () {
    expect(sshHostPort('crm.shop.example:3322'), ('crm.shop.example', 3322));
    expect(sshHostPort('203.0.113.60:9217'), ('203.0.113.60', 9217));
  });

  test('без порта — null, а не 22 молча', () {
    expect(sshHostPort('gate.lab.example'), ('gate.lab.example', null));
    expect(sshHostPort('10.0.0.254'), ('10.0.0.254', null));
  });

  test('схема и путь отбрасываются', () {
    expect(sshHostPort('https://panel.example:8443/app'), ('panel.example', 8443));
    expect(sshHostPort('ssh://host.example'), ('host.example', null));
  });

  test('логин в адресе не дублируется', () {
    // Иначе получилось бы «sbat@sbat@host»: логин подставляет вызывающий.
    expect(sshHostPort('root@host.example:2222'), ('host.example', 2222));
  });

  test('мусор вместо порта не ломает хост', () {
    expect(sshHostPort('host.example:abc'), ('host.example:abc', null));
    expect(sshHostPort('host.example:99999'), ('host.example:99999', null));
    expect(sshHostPort('  host.example  '), ('host.example', null));
  });
}
