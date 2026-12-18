// Запуск бинаря агента напрямую — путь для ЧИСТОЙ машины.
//
// Курица и яйцо: на новом компьютере демона ещё нет, а поставить его
// некому — просить об этом сам демон невозможно. Поэтому приложение
// умеет звать бинарь подпроцессом: так работают и опрос готовности, и
// установка автозапуска, и мост браузера.
//
// Секреты этим путём НЕ ходят. Здесь только установка и опрос состояния;
// PIN по-прежнему спрашивает сам демон нативным диалогом, а значения
// секретов не пересекают даже сокет.
import 'dart:convert';
import '../errors.dart';
import '../i18n.dart';
import 'dart:io';

import 'package:flutter/foundation.dart' show visibleForTesting;

import '../platform.dart' as plat;
import 'client.dart';

class AgentRun {
  final bool ok;
  final String out;
  final String err;
  const AgentRun(this.ok, this.out, this.err);

  /// Что показать человеку, когда не вышло. Бинарь пишет причину в
  /// stderr, но при пустом stderr сообщение не должно исчезать.
  String get problem {
    final e = err.trim();
    if (e.isNotEmpty) return e;
    final o = out.trim();
    return o.isNotEmpty ? o : tr('e_bin_fail');
  }
}

class AgentBin {
  static String? _cached;

  /// Подмена бинаря — ТОЛЬКО для тестов, пара к [DaemonClient.fake].
  /// В приложении всегда null.
  @visibleForTesting
  static Future<AgentRun> Function(List<String> args)? fake;

  /// Где лежит бинарь. Порядок: рядом с приложением (поставка), в дереве
  /// исходников (разработка), в PATH (пакет deb/rpm).
  ///
  /// В macOS-бандле бинарь кладётся в Contents/MacOS рядом с самим
  /// приложением; Resources проверяем тоже — туда его удобно класть
  /// скриптом сборки.
  static Future<String?> find() async {
    if (_cached != null && File(_cached!).existsSync()) return _cached;

    final exe = File(Platform.resolvedExecutable).parent.path; // …/Contents/MacOS
    // Windows: установщик кладёт службу рядом с окном как
    // xfloat-agent.exe (app/packaging/windows/xfloat.iss).
    final names = Platform.isWindows
        ? ['xfloat-agent.exe', 'agent.exe']
        : ['agent', 'xfloat-agent'];
    final dirs = <String>[
      exe,
      '$exe/../Resources',
      // Дерево исходников: приложение запускают из build/, а бинарь
      // собирается в rust/target/release.
      '$exe/../../../../../../rust/target/release',
      '$exe/../../../../rust/target/release',
      '/usr/bin',
      '/usr/local/bin',
    ];
    // Берём САМЫЙ СВЕЖИЙ из найденных, а не первый по списку.
    //
    // `flutter build macos` не кладёт агента в бандл — это делает только
    // scripts/build-mac.sh. Xcode бережёт прежний файл, и в .app месяцами
    // может лежать копия старее дерева исходников. Приложение запускает
    // именно её, когда ставит демона, заводит ключ SSH или спрашивает
    // готовность, — то есть работает вчерашним кодом молча. Найдено на
    // живой машине: в бандле лежал агент на день старше исходников.
    //
    // В поставке кандидат один, и правило ничего не меняет.
    File? best;
    for (final d in dirs) {
      for (final n in names) {
        final f = File('$d/$n');
        if (!f.existsSync()) continue;
        if (best == null ||
            f.statSync().modified.isAfter(best.statSync().modified)) {
          best = f;
        }
      }
    }
    if (best != null) {
      // Нормализуем: путь с «..» уедет в подсказки и команды.
      _cached = best.absolute.path.contains('/..')
          ? (best.resolveSymbolicLinksSync())
          : best.absolute.path;
      return _cached;
    }
    // PATH — последним: там бинарь окажется после установки пакетом.
    for (final n in names) {
      try {
        final w = await Process.run('which', [n]);
        if (w.exitCode == 0) {
          final p = (w.stdout as String).trim();
          if (p.isNotEmpty && File(p).existsSync()) return _cached = p;
        }
      } catch (_) {/* нет which — идём дальше */}
    }
    return null;
  }

  /// Выполнить команду агента. Долгие операции (генерация ключа на карте)
  /// занимают секунды — потолок берём с запасом, но не бесконечный:
  /// зависший подпроцесс не должен вешать мастер.
  static Future<AgentRun> run(
    List<String> args, {
    Duration patience = const Duration(seconds: 90),
  }) async {
    final f = fake;
    if (f != null) return f(args);
    // Под `flutter test` бинарь не запускаем никогда: он читает настоящее
    // состояние машины (ключ, Vault, конфиг службы), а тестам и снимкам
    // нужны только выдуманные данные.
    if (Platform.environment['FLUTTER_TEST'] == 'true') {
      return const AgentRun(false, '', 'tests never run the agent binary');
    }
    final bin = await find();
    if (bin == null) {
      // Не const: текст берётся из словаря и меняется вместе с языком.
      return AgentRun(false, '', tr('e_bin_none'));
    }
    try {
      final p = await Process.start(bin, args);
      final out = StringBuffer();
      final err = StringBuffer();
      final done = Future.wait([
        p.stdout.transform(utf8.decoder).forEach(out.write),
        p.stderr.transform(utf8.decoder).forEach(err.write),
        p.exitCode,
      ]).timeout(patience, onTimeout: () {
        p.kill();
        return [0, 0, -1];
      });
      final r = await done;
      final code = r.last as int;
      return AgentRun(code == 0, out.toString(), err.toString());
    } catch (e) {
      return AgentRun(false, '', '$e');
    }
  }

  /// Готовность рабочего места.
  ///
  /// Спрашиваем ДЕМОНА, когда он жив: у него есть то, чего не узнать со
  /// стороны, — заводской ли management-ключ (он это выяснил при
  /// разблокировке). Лезть за этим на карту мимо живой сессии значило бы
  /// рисковать её проверкой PIN. Демона нет — считаем бинарём.
  static Future<Map<String, dynamic>?> readiness() async {
    final viaDaemon = await DaemonClient().ask(
      {'action': 'readiness'},
      patience: const Duration(seconds: 10),
    );
    if (viaDaemon['ok'] == true && viaDaemon['steps'] != null) return viaDaemon;

    final r = await run(['readiness', '--json'], patience: const Duration(seconds: 20));
    if (!r.ok) return null;
    // Агент печатает заметку про закрепление памяти перед выводом —
    // берём последнюю строку, похожую на JSON.
    for (final line in const LineSplitter().convert(r.out).reversed) {
      final t = line.trim();
      if (t.startsWith('{')) {
        try {
          return jsonDecode(t) as Map<String, dynamic>;
        } catch (_) {/* не та строка — смотрим выше */}
      }
    }
    return null;
  }

  /// Выполнить кнопку шага готовности. Возвращает null, если действие
  /// не нашего ведения (мастера приложения зовёт вызывающий).
  static Future<AgentRun?> act(String kind, String arg) async {
    switch (kind) {
      case 'url':
        final ok = await plat.openUrl(arg);
        return AgentRun(ok, '', ok ? '' : trs('e_open_fail', arg));
      case 'app_url':
        // «Программа|ссылка» — так шаг несёт и то, и другое.
        final i = arg.indexOf('|');
        if (i < 0) return AgentRun(false, '', tr('e_open_form'));
        final ok = await plat.openInApp(arg.substring(0, i), arg.substring(i + 1));
        return AgentRun(ok, '', ok ? '' : trs('e_open_fail', arg.substring(0, i)));
      case 'copy':
        final ok = await plat.copyText(arg);
        return AgentRun(ok, '', ok ? '' : tr('e_clip_fail'));
      case 'reveal':
        await plat.revealFile(arg);
        return const AgentRun(true, '', '');
      case 'pane':
        return run(['perms', arg], patience: const Duration(seconds: 15));
      case 'fix':
        return _fix(arg);
    }
    return null;
  }

  /// Действия, которые чинит сам агент. Мастера приложения (PIN, фраза,
  /// резервный ключ) сюда НЕ попадают: их ведёт интерфейс, потому что
  /// там нужен человек — набрать PIN, переписать фразу на бумагу.
  static Future<AgentRun?> _fix(String arg) async {
    // «действие|уточнение» — например install_browser|chrome.
    final i = arg.indexOf('|');
    final name = i < 0 ? arg : arg.substring(0, i);
    final extra = i < 0 ? '' : arg.substring(i + 1);
    switch (name) {
      case 'install_daemon':
        return run(['install-daemon']);
      case 'install_browser':
        return run(['install-browser', extra.isEmpty ? 'all' : extra]);
      case 'ssh_init':
        // Спрашиваем СЛУЖБУ, а не запускаем процесс.
        //
        // Прежде здесь стояло run(['ssh-init']). У отдельного процесса
        // своя сессия с картой, и PIN в ней никто не вводил, — человек,
        // только что открывший Vault, получал «PIN на этой сессии не
        // вводился». Правда про тот процесс и неправда про него самого.
        // Сессия открыта у службы, ей и делать.
        //
        // Генерация RSA на карте идёт до минуты — срок ставим с запасом.
        final r = await DaemonClient().ask({'action': 'ssh_init'},
            patience: const Duration(seconds: 90));
        return AgentRun(r['ok'] == true, (r['pub'] as String?) ?? '',
            r['ok'] == true ? '' : errOf(r));
      // Проверка обновлений — тоже у СЛУЖБЫ: токен к серверу релизов
      // есть только у неё (запись Vault или общий из пакета).
      case 'update_check':
        final r = await DaemonClient().ask({'action': 'update_check'},
            patience: const Duration(seconds: 30));
        return AgentRun(r['ok'] == true, '', r['ok'] == true ? '' : tr('e_upd_check'));
      // provision СЮДА НЕ ПОПАДАЕТ намеренно: создание Vault — часть
      // выдачи ключа, и вести её должен мастер, который сперва предупредит
      // про полное стирание. Запустить провижининг «одной кнопкой» значило
      // бы менять ключ, ничего не объяснив.
    }
    return null; // ведёт интерфейс
  }
}
