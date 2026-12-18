// Команда ssh для терминала: ключ входа, запасной ключ YubiKey, «через».
//
// Проверяем не строку глазами, а тем, кто её будет читать: оболочка
// разбирает её на слова, ssh (`ssh -G`, без соединения) — на настройки.
// Путь каталога службы на маке с пробелом («Application Support») —
// без кавычек ssh отказывался от него целиком.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/ssh_cmd.dart';

const _sock = '/Users/user/Library/Application Support/secrets-yubikey/k-1/a.sock';
const _pub = '/Users/user/Library/Application Support/secrets-yubikey/k-1/id.pub';
const _yk = '/Users/user/Library/Application Support/secrets-yubikey/ssh-agent.sock';

/// Слова, на которые оболочка разберёт команду (без SSH_AUTH_SOCK=…).
Future<List<String>> _words(String cmd) async {
  final r = await Process.run('sh', ['-c', 'set -- ${cmd.substring(cmd.indexOf(' ssh ') + 1)}; '
      r'for w in "$@"; do printf "%s\n" "$w"; done']);
  return (r.stdout as String).trim().split('\n');
}

/// Что ssh поймёт из слов (`ssh -G` ничего не соединяет).
Future<String> _ssh(List<String> words) async {
  final r = await Process.run('ssh', ['-G', ...words.skip(1)]);
  return '${r.stdout}${r.stderr}';
}

void main() {
  test('без ключа — ключ YubiKey из нашего агента', () async {
    final c = sshTerminalCommand(agentSock: _yk, host: '10.0.0.5', port: 2222, at: 'root@');
    expect(c, "SSH_AUTH_SOCK='$_yk' ssh -p 2222 root@10.0.0.5");
    expect(c, isNot(contains('IdentityAgent')));
  });

  test('закрытый ключ входа — только он, из разового агента', () async {
    final c = sshTerminalCommand(agentSock: _yk, host: 'h.example', at: 'deploy@', key: const SshKeyAgent(_sock, _pub));
    final w = await _words(c);
    expect(w, containsAllInOrder(['ssh', '-o', 'IdentityAgent="$_sock"', '-o', 'IdentitiesOnly=yes', '-o',
        'IdentityFile="$_pub"', 'deploy@h.example']));
    final g = await _ssh(w);
    expect(g, isNot(contains('extra arguments')));
    expect(g, contains('identityagent $_sock'));
    expect(g, contains('identityfile $_pub'));
    expect(g, contains('identitiesonly yes'));
  });

  test('через промежуточный без ключа — ProxyJump ключом YubiKey', () async {
    final c = sshTerminalCommand(agentSock: _yk, host: '10.0.0.71', port: 22, at: 'admin@',
        hop: const SshHop('203.0.113.30', 2200, 'jump'));
    final w = await _words(c);
    expect(w, containsAllInOrder(['-o', 'ProxyJump=jump@203.0.113.30:2200', '-p', '22', 'admin@10.0.0.71']));
    expect(await _ssh(w), contains('proxyjump jump@[203.0.113.30]:2200'));
  });

  test('промежуточный со своим ключом — свой ssh со своим агентом', () async {
    const jsock = '/Users/user/Library/Application Support/secrets-yubikey/k-2/a.sock';
    const jpub = '/Users/user/Library/Application Support/secrets-yubikey/k-2/id.pub';
    final c = sshTerminalCommand(agentSock: _yk, host: '10.0.0.71', at: 'admin@',
        key: const SshKeyAgent(_sock, _pub), hop: const SshHop('203.0.113.30', 22, 'jump', key: SshKeyAgent(jsock, jpub)));
    final w = await _words(c);
    final pc = w.firstWhere((x) => x.startsWith('ProxyCommand='));
    // Команду промежуточного запустит оболочка — разбираем и её.
    final inner = await Process.run('sh', ['-c', 'set -- ${pc.substring('ProxyCommand='.length)}; '
        r'for w in "$@"; do printf "%s\n" "$w"; done']);
    final iw = (inner.stdout as String).trim().split('\n');
    expect(iw, containsAllInOrder(['ssh', '-o', 'IdentityAgent="$jsock"', '-o', 'IdentitiesOnly=yes', '-o',
        'IdentityFile="$jpub"', '-p', '22', '-W', '[%h]:%p', 'jump@203.0.113.30']));
    final g = await _ssh(w);
    expect(g, contains('identityagent $_sock'), reason: 'целевой — своим ключом');
    expect(g, contains('proxycommand ssh -o'));
    expect(g, isNot(contains('proxyjump')));
  });

  test('«ходить через» по имени карточки', () {
    const recs = [
      VaultRecord('Бастион', 'srv', 'norm', '', 'work', ['ssh'], 'bastion.example:2222', '', '', 0, false, false, 0,
          false, false, false, [
        Access('a1', 'web', 'admin', 'norm', ['pass']),
        Access('a2', 'ssh', 'ops', 'norm', ['ssh']),
        Access('a3', 'ssh', 'jump', 'crit', ['ssh'], addr: '10.0.0.1', keyFp: 'SHA256:x'),
      ]),
      VaultRecord('Старый шлюз', 'net', 'norm', '', 'work', ['ssh'], 'admin@gw.example'),
    ];
    final e = sshJumpEnd(recs, 'Бастион')!;
    expect((e.host, e.port, e.user, e.acc?.id), ('10.0.0.1', 22, 'jump', 'a3'), reason: 'вход с ключом — первым');
    final f = sshJumpEnd(recs, 'Старый шлюз')!;
    expect((f.host, f.port, f.user, f.acc), ('gw.example', 22, 'admin', null));
    expect(sshJumpEnd(recs, 'Нет такой'), isNull);
  });

  test('кавычка в слове не ломает оболочку', () {
    expect(shWord("a'b"), r"'a'\''b'");
    expect(shWord('root@10.0.0.5'), 'root@10.0.0.5');
    expect(shWord(''), "''");
  });
}
