// Кроссплатформенный слой приложения: пути и запуск внешних программ.
// macOS, Linux и Windows расходятся ровно здесь; остальной UI их не знает.
//
// Пути ЗЕРКАЛЯТ демона (rust/agent/src/daemon.rs::dir): macOS —
// ~/Library/Application Support/secrets-yubikey, Linux — XDG_DATA_HOME
// или ~/.local/share/secrets-yubikey. Разъедутся — GUI не найдёт сокет.
import 'dart:io';

import 'i18n.dart';

/// Windows: %LOCALAPPDATA%\xFloat — и данные службы, и настройки окна
/// (как на маке, одним каталогом; daemon.rs::dir под cfg(windows)).
String _winDir() {
  final env = Platform.environment;
  final base = env['LOCALAPPDATA'] ?? '${env['USERPROFILE'] ?? ''}\\AppData\\Local';
  return '$base\\xFloat';
}

/// Каталог данных демона (сокеты, копия Vault, выданные файлы).
String agentDir() {
  if (Platform.isWindows) return _winDir();
  final home = Platform.environment['HOME'] ?? '';
  if (Platform.isLinux) {
    final xdg = Platform.environment['XDG_DATA_HOME'];
    final base = (xdg != null && xdg.isNotEmpty) ? xdg : '$home/.local/share';
    return '$base/secrets-yubikey';
  }
  return '$home/Library/Application Support/secrets-yubikey';
}

/// Каталог настроек приложения (тема, вид окна, реестр).
String configDir() {
  if (Platform.isWindows) return _winDir();
  final home = Platform.environment['HOME'] ?? '';
  if (Platform.isLinux) {
    final xdg = Platform.environment['XDG_CONFIG_HOME'];
    final base = (xdg != null && xdg.isNotEmpty) ? xdg : '$home/.config';
    return '$base/secrets-yubikey';
  }
  return '$home/Library/Application Support/secrets-yubikey';
}

String agentSocket() => '${agentDir()}/agent.sock';

/// ssh-agent службы. Windows: свой именованный канал (служба —
/// ssh.rs::socket_path), имя — от имени пользователя тем же правилом,
/// что plat.rs::pipe_user_suffix: всё, кроме букв, цифр, `_ . -`, → `_`.
String sshAgentSocket() {
  if (Platform.isWindows) {
    return '\\\\.\\pipe\\xfloat-ssh-agent-${pipeUser(Platform.environment['USERNAME'] ?? '')}';
  }
  return '${agentDir()}/ssh-agent.sock';
}

/// Хвост имени канала ssh-agent (зеркало plat.rs::pipe_user_suffix).
String pipeUser(String user) {
  final s = user.trim().replaceAll(RegExp(r'[^\p{L}\p{N}_.\-]', unicode: true), '_');
  return s.isEmpty ? 'user' : s;
}

/// Путь для ssh_config: канал Windows `\\.\pipe\x` → `//./pipe/x` (в
/// кавычках ssh съел бы обратные косые как экранирование).
String sshCfgForm(String p) =>
    p.startsWith(r'\\.\pipe\') ? '//./pipe/${p.substring(9)}' : p;

/// Домашний каталог: на Windows HOME нет — USERPROFILE.
String _home() => Platform.isWindows
    ? (Platform.environment['USERPROFILE'] ?? '')
    : (Platform.environment['HOME'] ?? '');

/// Прописать хост в ~/.ssh/config с IdentityAgent на НАШ агент — в
/// управляемом блоке между маркерами. Это документированный путь, которым
/// ключ достаёт и обычный `ssh` из терминала, и Remote-SSH редактора:
/// env-переменная до расширения в уже запущенном редакторе не доезжает,
/// а ssh_config читают все. Идемпотентно; чужие строки не трогаем.
void ensureSshHost(String host, String user, int port) =>
    _writeSshBlock('Host $host\n'
        '  User $user\n'
        '${port == 22 ? '' : '  Port $port\n'}'
        '  IdentityAgent "${sshCfgForm(sshAgentSocket())}"', host);

/// Переписать управляемый блок без новых хостов — при запуске окна, чтобы
/// блок старой версии получил свежий хвост (соединения агентов, удержание).
void syncSshBlock() {
  try {
    _writeSshBlock(null, null);
  } catch (_) {/* нет ~/.ssh или прав — вход по ключу всё равно работает */}
}

/// Каталог мастер-соединений; флаг `.on` в нём ставит служба, пока у
/// какого-либо агента действует доступ с «одним касанием».
const _sshHold = '~/.ssh/xfloat-cm';

const _sshMarkBeg = '# >>> xFloat — управляется приложением, не правьте >>>';
const _sshMarkEnd = '# <<< xFloat <<<';

/// Новый текст ~/.ssh/config с управляемым блоком xFloat — или `null`,
/// если писать нечего (блока нет и добавлять нечего).
///
/// [entry]/[host] — запись `Host …`, которую надо добавить или заменить;
/// [agents] — на этом компьютере есть каталог соединений агентов (к xFloat
/// подключали ИИ): тогда блок заводим и без записей — ради строки
/// соединений; [windows] — там нет общих соединений ssh, хвост не пишем.
String? sshConfigWithBlock(String before,
    {String? entry, String? host, required bool agents, required bool windows}) {
  var text = before;
  // Достаём текущий управляемый блок (если есть).
  var managed = '';
  final b = text.indexOf(_sshMarkBeg);
  if (b >= 0) {
    final e = text.indexOf(_sshMarkEnd, b);
    if (e >= 0) {
      managed = text.substring(b + _sshMarkBeg.length, e).trim();
      text = (text.substring(0, b) + text.substring(e + _sshMarkEnd.length)).trim();
    }
  }
  final tail = !windows;
  if (b < 0 && entry == null && !(agents && tail)) return null;
  // Хвост (соединения агентов и удержание) пересобираем всегда заново.
  final m = managed.indexOf('\nMatch ');
  if (m >= 0) managed = managed.substring(0, m).trim();
  if (managed.startsWith('Match ')) managed = '';
  if (entry != null && host != null) {
    final blocks = managed.split(RegExp(r'\n\s*\n'))
        .where((x) => x.trim().isNotEmpty && !x.trimLeft().startsWith('Host $host\n') &&
            x.trimLeft() != 'Host $host')
        .toList();
    managed = [...blocks, entry].join('\n\n').trim();
  }
  final route = !tail
      ? ''
      : 'Match exec "test -x $_sshHold/.ssh-route && $_sshHold/.ssh-route ssh-route \'%h\' \'%p\' \'%r\'"\n'
          '  ControlMaster no\n'
          '  ControlPath $_sshHold/h-%r@%h:%p';
  final hosts = [
    for (final x in RegExp(r'^Host (\S+)', multiLine: true).allMatches(managed)) x.group(1)!
  ];
  // Windows: Win32-OpenSSH не умеет мастер-соединений (ControlMaster),
  // а `test` там нет — хвост не пишем вовсе.
  final hold = hosts.isEmpty || !tail
      ? ''
      : 'Match host ${hosts.join(',')} exec "test -e $_sshHold/.on"\n'
          '  ControlMaster auto\n'
          '  ControlPath $_sshHold/%C\n'
          // До конца доступа: закрывает служба (отзыв, срок, перезапуск).
          // 4 часа простоя рвали ночные работы агентов — снова касание.
          '  ControlPersist yes';
  final body = [managed, route, hold].where((x) => x.isNotEmpty).join('\n\n');
  // Хвост чужой части файла — без лишних пустых строк перед блоком.
  final head = text.trimRight();
  return '${head.isEmpty ? '' : '$head\n\n'}$_sshMarkBeg\n$body\n$_sshMarkEnd\n';
}

void _writeSshBlock(String? entry, String? host) {
  final f = File('${_home()}/.ssh/config');
  final before = f.existsSync() ? f.readAsStringSync() : '';
  final out = sshConfigWithBlock(before,
      entry: entry,
      host: host,
      agents: Directory('${_home()}/.ssh/xfloat-cm').existsSync(),
      windows: Platform.isWindows);
  if (out == null || out == before) return;
  f.parent.createSync(recursive: true);
  // Одним переименованием, не поверх: ssh читает конфиг построчно, и
  // агент может запустить его в ту же секунду. Файл, переписанный под
  // читающим ssh, тот разбирает с середины и падает. Ссылку (dotfiles)
  // не трогаем — меняем сам файл.
  final real = f.existsSync() ? f.resolveSymbolicLinksSync() : f.path;
  final tmp = File('${File(real).parent.path}/.config.xfloat-$pid');
  try {
    tmp.writeAsStringSync(out, flush: true);
    // Windows: права — ACL профиля; chmod там нет.
    if (!Platform.isWindows) Process.runSync('chmod', ['600', tmp.path]);
    tmp.renameSync(real);
  } catch (_) {
    try {
      tmp.deleteSync();
    } catch (_) {/* временного файла уже нет */}
    rethrow;
  }
}

/// Белый список клиентов сокета. Его удаление — аварийный выход из
/// строгого режима, когда он отрезал и само приложение.
String trustFile() => '${agentDir()}/trust.json';

/// Открыть URL/файл штатным обработчиком ОС. macOS — open, Linux — xdg-open.
Future<bool> openUrl(String target) async {
  if (Platform.isWindows) {
    // explorer.exe отдаёт адрес обработчику по умолчанию и не тащит за
    // собой разбор командной строки cmd (а `start` — тащит: & и ^ в
    // адресе стали бы командами).
    final r = await Process.run('explorer.exe', [target]);
    // explorer отвечает 1 и на успех — верить коду нельзя.
    return r.exitCode == 0 || r.exitCode == 1;
  }
  final cmd = Platform.isLinux ? 'xdg-open' : 'open';
  final r = await Process.run(cmd, [target]);
  return r.exitCode == 0;
}

/// Открыть ссылку В КОНКРЕТНОЙ программе — кнопки мастера ведут человека
/// прямо на нужную страницу нужного браузера, чтобы он ничего не искал.
///
/// macOS: `open -a` с внутренними адресами браузеров работает — проверено
/// запуском на Chrome (открылся сразу на chrome://extensions/, вкладку
/// подтвердил сам Chrome). У Firefox есть оговорка: адрес принимается
/// только БЕЗ фрагмента — голый `about:debugging` открывается, а
/// `about:debugging#/setup` даёт «Проблема при загрузке страницы».
/// Поэтому фрагменты сюда не передаём (см. browser.rs::Found::page).
///
/// Linux: Flatpak-браузер запускается через `flatpak run` — его опознаём
/// по точке в имени (это идентификатор песочницы, а не имя бинаря).
Future<bool> openInApp(String app, String url) async {
  if (Platform.isWindows) {
    // Имя exe (chrome.exe, msedge.exe…) Start-Process находит по «App
    // Paths» реестра, как Win+R. Значения — из службы (browser.rs::opener),
    // кавычек в них нет.
    try {
      final r = await Process.run('powershell.exe', [
        '-NoProfile', '-NonInteractive', '-Command',
        "Start-Process -FilePath '${app.replaceAll("'", "''")}' -ArgumentList '${url.replaceAll("'", "''")}'",
      ]);
      return r.exitCode == 0;
    } catch (_) {
      return false;
    }
  }
  if (Platform.isLinux) {
    final (bin, args) = app.contains('.')
        ? ('flatpak', ['run', app, url])
        : (app, [url]);
    try {
      final r = await Process.run(bin, args);
      return r.exitCode == 0;
    } catch (_) {
      return false;
    }
  }
  final r = await Process.run('open', ['-a', app, url]);
  return r.exitCode == 0;
}

/// Положить текст в буфер обмена. Секретов здесь не бывает: мастер кладёт
/// только пути, которые человека просят вставить.
Future<bool> copyText(String text) async {
  try {
    final p = await Process.start(
      Platform.isLinux ? 'wl-copy' : 'pbcopy',
      const [],
    );
    p.stdin.write(text);
    await p.stdin.close();
    if (await p.exitCode == 0) return true;
  } catch (_) {/* на X11 нет wl-copy — пробуем xclip ниже */}
  if (!Platform.isLinux) return false;
  try {
    final p = await Process.start('xclip', const ['-selection', 'clipboard']);
    p.stdin.write(text);
    await p.stdin.close();
    return await p.exitCode == 0;
  } catch (_) {
    return false;
  }
}

/// Показать файл в файловом менеджере. macOS — open -R (Finder),
/// Linux — открыть содержащий каталог через xdg-open.
Future<void> revealFile(String path) async {
  if (Platform.isWindows) {
    await Process.run('explorer.exe', ['/select,', path]);
    return;
  }
  if (Platform.isLinux) {
    final dir = path.contains('/') ? path.substring(0, path.lastIndexOf('/')) : '.';
    await Process.run('xdg-open', [dir]);
  } else {
    await Process.run('open', ['-R', path]);
  }
}

/// Каталоги, где лежат `.desktop` установленных программ.
List<String> _appDirs() {
  final home = Platform.environment['HOME'] ?? '';
  return [
    '/usr/share/applications',
    '/usr/local/share/applications',
    '/var/lib/flatpak/exports/share/applications',
    '$home/.local/share/applications',
    '$home/.local/share/flatpak/exports/share/applications',
  ];
}

/// Категории freedesktop, которыми программа сама себя объявляет.
/// Терминал ставит `TerminalEmulator`, файловый менеджер — `FileManager`.
/// Это и есть способ УЗНАТЬ, что стоит на машине, вместо перечисления в
/// коде того, «что бывает на свете»: перечисление устаревает молча — так
/// Ptyxis год пробыл штатным терминалом Fedora, а в списке его не было, и
/// строка терминалов стояла перечёркнутой целиком.
const _roleCategories = {
  'term': ['TerminalEmulator'],
  'folder': ['FileManager'],
  'pencil': ['IDE', 'TextEditor'],
  'monitor': ['RemoteAccess'],
};

/// Родовые имена: GNOME зовёт свои программы «Terminal», «Files», и три
/// таких в списке не различить. Тогда показываем бренд из идентификатора:
/// `org.gnome.Ptyxis` → `Ptyxis`.
const _genericNames = {
  'terminal', 'files', 'console', 'text editor', 'editor', 'file manager',
  'терминал', 'файлы', 'редактор текста',
};

String _displayName(String name, String id) {
  final parts = id.split('.');
  // Родовое имя — берём бренд из идентификатора: org.gnome.Ptyxis → Ptyxis.
  if (_genericNames.contains(name.toLowerCase())) {
    final last = parts.last;
    return last.isEmpty ? name : last;
  }
  if (!name.contains(' ') && parts.length >= 3) {
    final vendor = parts[parts.length - 2];
    if (vendor.length > 2 && vendor.toLowerCase() != name.toLowerCase()) {
      final v = switch (vendor.toLowerCase()) {
        'gnome' => 'GNOME',
        'kde' => 'KDE',
        'xfce' => 'XFCE',
        _ => vendor[0].toUpperCase() + vendor.substring(1),
      };
      return '$v $name';
    }
  }
  return name;
}

/// Что на этой машине умеет делать работу этой строки реестра.
///
/// Возвращает человеческие имена, готовые к показу. Пусто — либо роль
/// категориями не ловится (Winbox, NCALayer такой метки не носят), либо
/// ничего подходящего не стоит.
List<String> scanRole(String row) {
  if (!Platform.isLinux) return const [];
  final cats = _roleCategories[row];
  if (cats == null) return const [];
  final out = <String>{};
  for (final d in _appDirs()) {
    final dir = Directory(d);
    if (!dir.existsSync()) continue;
    for (final f in dir.listSync()) {
      if (!f.path.endsWith('.desktop')) continue;
      try {
        final lines = File(f.path).readAsLinesSync();
        // Служебные записи меню людям не показывают — и нам не надо.
        if (lines.any((l) => l.trim() == 'NoDisplay=true')) continue;
        final cat = lines.firstWhere((l) => l.startsWith('Categories='),
            orElse: () => '');
        if (!cats.any(cat.contains)) continue;
        final nameLine =
            lines.firstWhere((l) => l.startsWith('Name='), orElse: () => '');
        if (nameLine.length <= 5) continue;
        final id = f.path.split('/').last.replaceAll('.desktop', '');
        out.add(_displayName(nameLine.substring(5).trim(), id));
      } catch (_) {/* нечитаемый .desktop — пропускаем */}
    }
  }
  final list = out.toList()..sort();
  return list;
}

List<String> installedApps() {
  final out = <String>{};
  final home = Platform.environment['HOME'] ?? '';
  if (Platform.isLinux) {
    for (final d in [
      '/usr/share/applications',
      '/var/lib/flatpak/exports/share/applications',
      '$home/.local/share/applications',
    ]) {
      final dir = Directory(d);
      if (!dir.existsSync()) continue;
      for (final f in dir.listSync()) {
        if (!f.path.endsWith('.desktop')) continue;
        try {
          final lines = File(f.path).readAsLinesSync();
          // Служебные записи меню людям не показывают.
          if (lines.contains('NoDisplay=true')) continue;
          final name = lines
              .firstWhere((l) => l.startsWith('Name='), orElse: () => '');
          if (name.length > 5) out.add(name.substring(5).trim());
        } catch (_) {/* нечитаемый .desktop — пропускаем */}
      }
    }
  } else {
    for (final d in [
      '/Applications',
      '$home/Applications',
      '/System/Applications',
      '/System/Applications/Utilities',
    ]) {
      final dir = Directory(d);
      if (!dir.existsSync()) continue;
      for (final f in dir.listSync()) {
        final n = f.path.split('/').last;
        if (n.endsWith('.app') && !n.startsWith('.')) {
          out.add(n.substring(0, n.length - 4));
        }
      }
    }
  }
  return out.toList()
    ..sort((x, y) => x.toLowerCase().compareTo(y.toLowerCase()));
}

const _probes = {
  'Visual Studio Code': ['code', 'visual-studio-code', 'vscode'],
  'VSCodium': ['codium', 'vscodium'],
  'Cursor': ['cursor'],
  'Ptyxis': ['ptyxis', 'org.gnome.ptyxis'],
  'GNOME Terminal': ['gnome-terminal', 'org.gnome.terminal'],
  'Konsole': ['konsole', 'org.kde.konsole'],
  'Nautilus': ['nautilus', 'org.gnome.nautilus'],
  'Dolphin': ['dolphin', 'org.kde.dolphin'],
  'WezTerm': ['wezterm', 'org.wezfurlong.wezterm'],
  'Ghostty': ['ghostty', 'com.mitchellh.ghostty'],
  'Foot': ['foot', 'org.codeberg.dnkl.foot'],
  'FreeRDP': ['freerdp', 'xfreerdp', 'wlfreerdp'],
  'NCALayer': ['ncalayer'],
};

bool appInstalled(String app) {
  if (Platform.isLinux) {
    // Путь к исполняемому — для того, что стандартными путями не находится
    // вовсе: собранное из исходников, AppImage, обёртка в своём каталоге.
    // Проверяем существование и право на запуск, а не имя.
    if (app.startsWith('/')) {
      final f = File(app);
      if (!f.existsSync()) return false;
      try {
        return Process.runSync('test', ['-x', app]).exitCode == 0;
      } catch (_) {
        return true; // нечем проверить право — считаем, что есть
      }
    }
    final probes = _probes[app] ?? [app.toLowerCase().replaceAll(' ', '-')];
    for (final d in _appDirs()) {
      final dir = Directory(d);
      if (dir.existsSync()) {
        for (final f in dir.listSync()) {
          final n = f.path.toLowerCase();
          if (n.endsWith('.desktop') && probes.any(n.contains)) return true;
        }
      }
    }
    // Бинарь в PATH.
    for (final p in (Platform.environment['PATH'] ?? '').split(':')) {
      if (p.isEmpty) continue;
      if (probes.any((q) => File('$p/$q').existsSync())) return true;
    }
    return false;
  }
  return Directory('/Applications/$app.app').existsSync() ||
      Directory('/System/Applications/$app.app').existsSync() ||
      Directory('/System/Applications/Utilities/$app.app').existsSync();
}

/// Открыть терминал с командой. macOS — Terminal/iTerm через osascript,
/// Linux — первый доступный эмулятор.
/// Возвращает, открылся ли терминал: молчаливый отказ выглядел как
/// сломанная кнопка (ревизия плейбуков).
/// Терминалы, которым мы умеем ПЕРЕДАТЬ команду на исполнение.
///
/// Список закрытый не по лени: флаг «выполни вот это» у каждого свой —
/// `--` у GNOME-семейства, `-e` у konsole и xterm, у kitty и foot команда
/// идёт без флага вовсе. Угадать его для незнакомой программы нельзя, а
/// ошибиться — значит открыть пустое окно вместо работы.
///
/// Отсюда правило: «Открыть сервер в терминале» слушается выбора человека,
/// а плейбуки берут терминал ИЗ ЭТОГО списка — им нужно именно выполнить
/// команду. Иначе выбор незнакомого терминала молча ломал бы плейбуки.
const termRunners = <String, (String, List<String>)>{
  'Ptyxis': ('ptyxis', ['--']),
  'GNOME Terminal': ('gnome-terminal', ['--']),
  'Konsole': ('konsole', ['-e']),
  'Alacritty': ('alacritty', ['-e']),
  'Tilix': ('tilix', ['-e']),
  'Ghostty': ('ghostty', ['-e']),
  'WezTerm': ('wezterm', ['start', '--']),
  'Kitty': ('kitty', []),
  'Foot': ('foot', []),
  'XTerm': ('xterm', ['-e']),
};

/// В каком терминале запустятся ПЛЕЙБУКИ: первый установленный из тех,
/// кому мы умеем передать команду. `null` — такого на машине нет.
Future<String?> playbookTerminal() async {
  if (!Platform.isLinux) return null;
  for (final e in termRunners.entries) {
    if ((await Process.run('which', [e.value.$1])).exitCode == 0) return e.key;
  }
  return null;
}

/// Отвечает ли сервер по SSH: null — да; иначе причина словами.
Future<String?> sshReach(String host, int port) async {
  try {
    final s = await Socket.connect(host, port, timeout: const Duration(seconds: 4));
    s.destroy();
    return null;
  } on SocketException catch (e) {
    final m = '${e.message} ${e.osError?.message ?? ''}'.toLowerCase();
    final code = e.osError?.errorCode;
    if (code == 61 || code == 111 || m.contains('refused')) {
      return tr('ssh_refused').replaceAll('%s', '$host:$port');
    }
    if (m.contains('lookup') || m.contains('nodename') || m.contains('host lookup')) {
      return tr('ssh_nodns').replaceAll('%s', host);
    }
    return tr('ssh_noreach').replaceAll('%s', '$host:$port');
  } catch (_) {
    return tr('ssh_noreach').replaceAll('%s', '$host:$port');
  }
}

/// [prefer] — терминал, выбранный человеком в «Чем открывать». Берём его,
/// если умеем передать ему команду; иначе идём по списку сверху вниз.
Future<bool> openTerminal(String shellCmd, {String? macTerm, String? prefer}) async {
  if (Platform.isLinux) {
    final order = [
      if (prefer != null && termRunners.containsKey(prefer)) prefer,
      ...termRunners.keys.where((k) => k != prefer),
    ];
    for (final name in order) {
      final (bin, pre) = termRunners[name]!;
      final which = await Process.run('which', [bin]);
      if (which.exitCode == 0) {
        await Process.start(bin, [...pre, 'bash', '-lc', shellCmd],
            mode: ProcessStartMode.detached);
        return true;
      }
    }
    // Запасной ход дистрибутивов с альтернативами: сам терминал нам
    // незнаком, но система обещает, что `-e` он понимает.
    if ((await Process.run('which', ['x-terminal-emulator'])).exitCode == 0) {
      await Process.start(
          'x-terminal-emulator', ['-e', 'bash', '-lc', shellCmd],
          mode: ProcessStartMode.detached);
      return true;
    }
    return false;
  }
  final dir = Directory.systemTemp.createTempSync('xfloat-term-');
  final f = File('${dir.path}/ssh.command');
  // Упала команда — окно не закрываем: иначе ошибка мелькает и
  // исчезает, а человек видит «терминал открылся и сбросился».
  f.writeAsStringSync('#!/bin/zsh\nclear\n$shellCmd\nrc=\$?\n'
      'if [ \$rc -ne 0 ]; then echo; echo "${tr('term_failed')} (\$rc)"; read -r _; fi\n');
  await Process.run('chmod', ['755', f.path]);
  final app = macTerm == 'iTerm' ? 'iTerm' : 'Terminal';
  final r = await Process.run('open', ['-a', app, f.path]);
  if (r.exitCode == 0) return true;
  // Названного приложения нет — пусть решает система.
  final r2 = await Process.run('open', [f.path]);
  return r2.exitCode == 0;
}

/// Диалог выбора файла. macOS — osascript; Linux — zenity/kdialog.
/// Возвращает путь или null (отмена/нет диалога).
Future<String?> pickFile(String prompt, {List<String> exts = const []}) async {
  if (Platform.isLinux) {
    final filters = <String>[];
    if (exts.isNotEmpty) {
      filters.addAll(['--file-filter', exts.map((e) => '*.$e').join(' ')]);
    }
    final z = await Process.run('zenity', ['--file-selection', '--title', prompt, ...filters]);
    if (z.exitCode == 0) return (z.stdout as String).trim();
    // откат на kdialog
    final k = await Process.run('kdialog', ['--getopenfilename', '.']);
    if (k.exitCode == 0) return (k.stdout as String).trim();
    return null;
  }
  final r = await Process.run('osascript', ['-e', 'POSIX path of (choose file with prompt "$prompt")']);
  if (r.exitCode != 0) return null;
  final p = (r.stdout as String).trim();
  return p.isEmpty ? null : p;
}

/// Диалог СОХРАНЕНИЯ файла (куда писать). macOS — osascript; Linux —
/// zenity --save. Возвращает путь или null. `suggest` — имя по умолчанию.
Future<String?> saveFile(String prompt, {String suggest = ''}) async {
  if (Platform.isLinux) {
    final z = await Process.run('zenity', [
      '--file-selection', '--save', '--confirm-overwrite',
      '--title', prompt, if (suggest.isNotEmpty) '--filename=$suggest',
    ]);
    if (z.exitCode == 0) return (z.stdout as String).trim();
    final k = await Process.run('kdialog', ['--getsavefilename', suggest.isEmpty ? '.' : suggest]);
    if (k.exitCode == 0) return (k.stdout as String).trim();
    return null;
  }
  final r = await Process.run('osascript', [
    '-e', 'POSIX path of (choose file name with prompt "$prompt" default name "$suggest")',
  ]);
  if (r.exitCode != 0) return null;
  final p = (r.stdout as String).trim();
  return p.isEmpty ? null : p;
}

/// Папка загрузок браузера: macOS и Windows — «Downloads» в домашней
/// папке; Linux — по XDG (у русской системы это «Загрузки»), иначе
/// ~/Downloads.
Future<String> downloadsDir() async {
  final home = Platform.environment['HOME'] ?? Platform.environment['USERPROFILE'] ?? '';
  if (Platform.isLinux) {
    try {
      final r = await Process.run('xdg-user-dir', ['DOWNLOAD']);
      final p = (r.stdout as String).trim();
      if (r.exitCode == 0 && p.isNotEmpty && p != home) return p;
    } catch (_) {}
  }
  return '$home${Platform.pathSeparator}Downloads';
}

/// Диалог выбора каталога.
Future<String?> pickFolder(String prompt) async {
  if (Platform.isLinux) {
    final z = await Process.run('zenity', ['--file-selection', '--directory', '--title', prompt]);
    if (z.exitCode == 0) return (z.stdout as String).trim();
    return null;
  }
  final r = await Process.run('osascript', ['-e', 'POSIX path of (choose folder with prompt "$prompt")']);
  if (r.exitCode != 0) return null;
  final p = (r.stdout as String).trim();
  return p.isEmpty ? null : p;
}

/// Помощник установки из пакета xFloat. Он сам выбирает менеджер
/// пакетов и — главное — сверяет подпись релиза уже от root, на своей
/// копии файла (rust/agent/packaging/xfloat-install-update). Путь
/// жёсткий: pkexec ищет программы по своему урезанному PATH.
const _helper = '/usr/libexec/xfloat/xfloat-install-update';

Future<String?> _whichPath(String bin) async {
  try {
    final r = await Process.run('which', [bin]);
    if (r.exitCode != 0) return null;
    final p = (r.stdout as String).trim();
    return p.isEmpty ? null : p;
  } catch (_) {
    return null;
  }
}

/// Поставить скачанный пакет.
///
/// Linux: ставит СИСТЕМА, а мы только просим: root нужен менеджеру
/// пакетов, и добывать его в обход — ровно та дыра, от которой эта
/// программа и бережёт. `pkexec` покажет привычный системный запрос
/// пароля, и отказаться в нём можно. Менеджер пакетов напрямую больше
/// не зовём: только через помощника, который сверяет подпись релиза.
///
/// Windows: установщик пользовательский, прав администратора не просит.
/// Запускаем его отдельным процессом — он закроет и окно, и службу и
/// поднимет их заново, поэтому ждать его здесь нечего.
///
/// Возвращает пусто, когда поставилось (или установщик запущен), и
/// причину, когда нет.
Future<String?> installPackage(String path, String fmt) async {
  if (!File(path).existsSync()) return tr('up_gone');
  if (Platform.isWindows) {
    if (fmt != 'exe') return tr('up_no_pm');
    await Process.start(path, const ['/SILENT', '/SUPPRESSMSGBOXES', '/NORESTART'],
        mode: ProcessStartMode.detached);
    return null;
  }
  if (!Platform.isLinux) return tr('up_manual');
  if (fmt != 'rpm' && fmt != 'deb') return tr('up_no_pm');
  if (!File(_helper).existsSync()) return tr('up_no_helper');
  final pk = await _whichPath('pkexec');
  if (pk == null) return tr('up_no_pkexec');
  final r = await Process.run(pk, [_helper, path]);
  if (r.exitCode == 0) return null;
  // 126 — человек закрыл окно пароля или его не пустили. Это не
  // поломка, и пугать выводом менеджера пакетов тут незачем.
  if (r.exitCode == 126) return tr('up_denied');
  final why = '${r.stderr}\n${r.stdout}'.trim();
  // 3 — пакет не прошёл сверку подписи: это не сбой, а отказ по делу.
  final head = r.exitCode == 3 ? '${tr('up_sig_bad')}\n' : '';
  return why.isEmpty
      ? '$head${tr('up_no_pm')} (${r.exitCode})'
      : head + why.split('\n').where((l) => l.trim().isNotEmpty).take(6).join('\n');
}

/// Перезапустить службу и окно, чтобы заработало поставленное.
///
/// Без этого обновление половинчатое: на диске новые файлы, а в памяти
/// прежний код — и программа честно показывала бы разные версии у окна
/// и у службы. Служба переживает перезапуск окна и сама собой не
/// сменится, окно — тем более.
Future<void> restartAfterUpdate() async {
  if (Platform.isWindows) {
    // Службу поднимает сторож xfloat-agentw.exe через три секунды после
    // её выхода — достаточно её завершить. Окно — заново собой же.
    await Process.run('taskkill', ['/F', '/IM', 'xfloat-agent.exe']);
    // --restart: новая копия подождёт, пока эта выйдет, — иначе страж
    // «одно окно» (windows/runner/main.cpp) принял бы её за вторую.
    await Process.start(Platform.resolvedExecutable, const ['--restart'],
        mode: ProcessStartMode.detached);
    exit(0);
  }
  // Юнит мог измениться вместе с пакетом — без перечитывания systemd
  // поднимет службу по старому описанию.
  await Process.run('systemctl', ['--user', 'daemon-reload']);
  await Process.run('systemctl', ['--user', 'restart', 'secrets-yubikey.service']);
  // Себя заменяем собой же, но новым. Задержка — чтобы свежий процесс
  // не наткнулся на ещё живого нас; путь уходит отдельным аргументом, а
  // не внутрь строки — в нём бывают пробелы.
  await Process.start(
    'sh',
    ['-c', 'sleep 1; exec "\$0"', Platform.resolvedExecutable],
    mode: ProcessStartMode.detached,
  );
  exit(0);
}

/// Хост и порт из адреса записи для команды `ssh`.
///
/// Отдельной функцией — потому что её надо проверять тестом: адреса в
/// Vault разношёрстные (`https://panel:8443/path`, `host:3322`, голый
/// IP), а ошибка тут тихая — ssh молча уходит на 22 и не подключается.
(String, int?) sshHostPort(String addr) {
  final hp = addr
      .trim()
      .replaceFirst(RegExp(r'^[a-z][a-z0-9+.\-]*://', caseSensitive: false), '')
      .split('/')
      .first;
  // Логин в адресе (`user@host`) отбрасываем: его подставляет вызывающий
  // из записи или доступа, и продублировать его значит получить
  // «user@user@host».
  final bare = hp.contains('@') ? hp.split('@').last : hp;
  final i = bare.lastIndexOf(':');
  if (i < 0) return (bare, null);
  final port = int.tryParse(bare.substring(i + 1));
  if (port == null || port <= 0 || port > 65535) return (bare, null);
  return (bare.substring(0, i), port);
}

/// Как программа зовётся исполняемым файлом. Пусто — имени не знаем.
///
/// Тот же список, по которому считается «установлено» в «Чем открывать»:
/// иначе реестр говорил бы «Nautilus стоит», а запуск искал бы
/// несуществующий бинарь «nautilus» там, где он зовётся иначе.
List<String> appBinaries(String? app) {
  if (app == null || app.isEmpty) return const [];
  return _probes[app] ?? [app.toLowerCase().replaceAll(' ', '-')];
}
