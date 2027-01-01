import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/platform.dart';

const beg = '# >>> xFloat — управляется приложением, не правьте >>>';
const end = '# <<< xFloat <<<';
const routeLine =
    'Match exec "test -x ~/.ssh/xfloat-cm/.ssh-route && ~/.ssh/xfloat-cm/.ssh-route ssh-route \'%h\' \'%p\' \'%r\'"';

void main() {
  test('блока нет, агентов нет, добавлять нечего — файл не трогаем', () {
    expect(sshConfigWithBlock('Host a\n  User b\n', agents: false, windows: false), isNull);
    expect(sshConfigWithBlock('', agents: false, windows: false), isNull);
  });

  test('к xFloat подключали ИИ — блок заводится со строкой соединений', () {
    final out = sshConfigWithBlock('Host a\n  User b\n', agents: true, windows: false)!;
    expect(out, startsWith('Host a\n  User b\n\n$beg\n$routeLine\n'));
    expect(out, contains('  ControlMaster no\n  ControlPath ~/.ssh/xfloat-cm/h-%r@%h:%p\n$end\n'));
    // Удержания нет: хостов в блоке нет.
    expect(out, isNot(contains('Match host')));
    // Повторный проход ничего не меняет.
    expect(sshConfigWithBlock(out, agents: true, windows: false), out);
  });

  test('блок старой версии получает строку соединений перед удержанием', () {
    const old = 'Host other\n  User x\n\n$beg\n'
        'Host 192.0.2.75\n  User app\n  IdentityAgent "/s/ssh-agent.sock"\n\n'
        'Host 192.0.2.77\n  User deploy\n  IdentityAgent "/s/ssh-agent.sock"\n\n'
        'Match host 192.0.2.75,192.0.2.77 exec "test -e ~/.ssh/xfloat-cm/.on"\n'
        '  ControlMaster auto\n  ControlPath ~/.ssh/xfloat-cm/%C\n  ControlPersist yes\n$end\n';
    final out = sshConfigWithBlock(old, agents: false, windows: false)!;
    final route = out.indexOf(routeLine);
    final hold = out.indexOf('Match host 192.0.2.75,192.0.2.77 exec "test -e ~/.ssh/xfloat-cm/.on"');
    // У ssh побеждает первое значение ControlPath — строка агентов выше.
    expect(route, greaterThan(0));
    expect(hold, greaterThan(route));
    // Записи хостов целы и стоят до обеих строк Match.
    expect(out.indexOf('Host 192.0.2.77\n  User deploy'), lessThan(route));
    expect('Match '.allMatches(out).length, 2);
    expect(out, startsWith('Host other\n  User x\n\n$beg\n'));
    expect(out, endsWith('  ControlPersist yes\n$end\n'));
    expect(sshConfigWithBlock(out, agents: false, windows: false), out);
  });

  test('новый хост добавляется, прежняя запись того же хоста заменяется', () {
    const e1 = 'Host 10.0.0.5\n  User root\n  IdentityAgent "/s/a.sock"';
    final one = sshConfigWithBlock('', entry: e1, host: '10.0.0.5', agents: false, windows: false)!;
    expect(one, contains('$beg\n$e1\n\n$routeLine'));
    expect(one, contains('Match host 10.0.0.5 exec'));
    const e2 = 'Host 10.0.0.5\n  User admin\n  Port 2222\n  IdentityAgent "/s/a.sock"';
    final two = sshConfigWithBlock(one, entry: e2, host: '10.0.0.5', agents: false, windows: false)!;
    expect(two, contains(e2));
    expect(two, isNot(contains('User root')));
    expect('Host 10.0.0.5'.allMatches(two).length, 1);
    expect('Match '.allMatches(two).length, 2);
  });

  test('Windows: общих соединений ssh нет — хвост не пишем', () {
    const e1 = 'Host 10.0.0.5\n  User root\n  IdentityAgent "//./pipe/xfloat-ssh-agent-u"';
    final out = sshConfigWithBlock('', entry: e1, host: '10.0.0.5', agents: true, windows: true)!;
    expect(out, '$beg\n$e1\n$end\n');
    expect(sshConfigWithBlock('', agents: true, windows: true), isNull);
  });
}
