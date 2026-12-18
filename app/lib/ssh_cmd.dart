// Команда ssh для терминала: чем входить и через кого.
//
// Один сборщик на «Войти» карточки и «Терминал» в «Серверах»: у входа
// свой закрытый ключ — разовый агент службы (`IdentityAgent` +
// `IdentitiesOnly` + `IdentityFile` с открытой половиной), иначе ключ
// YubiKey через наш ssh-agent (SSH_AUTH_SOCK). «Ходить через»: у
// промежуточного свой ключ — ProxyCommand со СВОИМ ssh и своим агентом
// (ProxyJump не передаёт промежуточному флаги `-o` внешнего ssh), без
// ключа — ProxyJump ключом YubiKey.
//
// Пути — в кавычках ssh: каталог службы на маке «Application Support»,
// с пробелом, и без кавычек ssh режет путь на слова («extra arguments at
// end of line») — вход ключом не шёл вовсе.
import 'models.dart';
import 'platform.dart' as plat;

/// Разовый агент службы: сокет и открытая половина ключа.
class SshKeyAgent {
  final String sock, pub;
  const SshKeyAgent(this.sock, this.pub);
}

class SshAs {
  final String name, access;
  final List<int>? digits;
  const SshAs(this.name, this.access, {this.digits});
}

/// Промежуточный хост и, если есть, разовый агент его ключа.
class SshHop {
  final String host, user;
  final int port;
  final SshKeyAgent? key;
  const SshHop(this.host, this.port, this.user, {this.key});
}

/// Слово для оболочки: простое — как есть, иначе в одинарных кавычках.
String shWord(String w) {
  if (w.isNotEmpty && RegExp(r'^[A-Za-z0-9_\-./:=@%,+]+$').hasMatch(w)) return w;
  return "'${w.replaceAll("'", r"'\''")}'";
}

/// Путь в значении `-o Ключ=…` — в двойных кавычках ssh.
String sshCfgPath(String p) => '"${plat.sshCfgForm(p.replaceAll('"', ''))}"';

/// `-o` разового агента: только этот ключ, только из этого агента.
List<String> sshIdentityOpts(SshKeyAgent k) => [
      '-o', 'IdentityAgent=${sshCfgPath(k.sock)}',
      '-o', 'IdentitiesOnly=yes',
      '-o', 'IdentityFile=${sshCfgPath(k.pub)}',
    ];

/// `-o` промежуточного хоста.
List<String> sshHopOpts(SshHop h) {
  final k = h.key;
  if (k == null) return ['-o', 'ProxyJump=${h.user}@${h.host}:${h.port}'];
  final inner = ['ssh', ...sshIdentityOpts(k), '-p', '${h.port}', '-W', '[%h]:%p', '${h.user}@${h.host}'];
  return ['-o', 'ProxyCommand=${inner.map(shWord).join(' ')}'];
}

/// Строка для терминала: `SSH_AUTH_SOCK=… ssh … user@host`. [at] — логин
/// с «@» или пусто (тогда ssh возьмёт свой).
String sshTerminalCommand({
  required String agentSock,
  required String host,
  int? port,
  String at = '',
  SshKeyAgent? key,
  SshHop? hop,
}) {
  final args = [
    'ssh',
    if (key != null) ...sshIdentityOpts(key),
    if (hop != null) ...sshHopOpts(hop),
    if (port != null) ...['-p', '$port'],
    '$at$host',
  ];
  return 'SSH_AUTH_SOCK=${shWord(agentSock)} ${args.map(shWord).join(' ')}';
}

/// Промежуточный хост по имени карточки: её SSH-вход (с закрытым ключом —
/// предпочтительно), адрес входа или карточки, логин из адреса, поля
/// входа, иначе root. Нет карточки или адреса — null.
({VaultRecord rec, Access? acc, String host, int port, String user})? sshJumpEnd(
    List<VaultRecord> records, String name) {
  final r = records.where((x) => x.name == name).firstOrNull;
  if (r == null) return null;
  final ssh = [for (final a in r.creds) if (a.kind == 'ssh') a];
  final a = ssh.where((x) => x.hasKey).firstOrNull ?? ssh.firstOrNull;
  final addr = (a != null && a.addr.trim().isNotEmpty) ? a.addr.trim() : r.addr.trim();
  final (host, port) = plat.sshHostPort(addr);
  if (host.isEmpty) return null;
  final bare = addr.replaceFirst(RegExp(r'^[a-z][a-z0-9+.\-]*://', caseSensitive: false), '').split('/').first;
  final inAddr = bare.contains('@') ? bare.substring(0, bare.lastIndexOf('@')) : '';
  final user = [inAddr, a?.username ?? r.username].firstWhere((u) => u.isNotEmpty, orElse: () => 'root');
  return (rec: r, acc: a, host: host, port: port ?? 22, user: user);
}
