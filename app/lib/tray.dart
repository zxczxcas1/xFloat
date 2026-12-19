// Трей: агент живёт в меню-баре, закрытие окна прячет его, а не убивает.
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:tray_manager/tray_manager.dart';
import 'package:window_manager/window_manager.dart';

import 'app_model.dart';
import 'daemon/agent_bin.dart';
import 'i18n.dart';
import 'tabs.dart';
import 'models.dart';
import 'errors.dart';
import 'theme.dart';

class TrayService with TrayListener, WindowListener, WidgetsBindingObserver {
  final AppModel model;
  /// Настройки нужны ради языка: меню трея собирается из tr(), и без
  /// подписки смена RU→EN оставляла трей на старом языке навсегда
  /// (ревизия каркаса).
  final AppSettings settings;
  TrayService(this.model, this.settings);

  /// Есть ли системный трей. На Linux без панели/индикатора (или в
  /// headless-сессии) трей-плагин не отвечает — тогда живём без него,
  /// окно закрывается штатно, а не прячется в несуществующий трей.
  bool _tray = false;

  Future<void> init() async {
    windowManager.addListener(this);
    // Значок трея — цветной (не template), сам под тему меню-бара не
    // красится. Следим за сменой светлой/тёмной темы системы и
    // перевыставляем значок с нужным (светлым/тёмным) «x».
    WidgetsBinding.instance.addObserver(this);
    try {
      trayManager.addListener(this);
      // Первый значок — заодно проба доступности трея (падение поймает
      // catch). Дальше _sync() выставит по настоящему состоянию.
      await _setStateIcon();
      _tray = true;
      await windowManager.setPreventClose(true); // прятать в трей — только если он есть
      model.addListener(_sync);
      settings.addListener(_sync);
      await _sync();
    } catch (_) {
      // Трея нет — не падаем. Индикатора в меню-баре не будет, всё
      // остальное работает; закрытие окна закрывает приложение.
      _tray = false;
    }
  }

  String _state() => switch (model.status.gate) {
        Gate.daemonDown => tr('st_daemon'),
        Gate.rejected => tr('gate_rejected'),
        Gate.noKey => tr('st_nokey'),
        Gate.locked => tr('st_locked'),
        Gate.unlocked => '${tr('st_open')} ${model.status.records}',
      };

  /// Значок по состоянию: заперто/открыто/нет ключа/службы нет, точка
  /// цветом состояния (зелёная — открыто, латунь — заперто, серая — нет
  /// ключа, красная — службы нет). Плюс амбер-точка-предупреждение, когда
  /// есть просрочка. Значок ЦВЕТНОЙ — красить его под тему нельзя, поэтому
  /// «x» берём в двух видах: светлый на тёмный меню-бар, тёмный на светлый.
  Future<void> _setStateIcon() async {
    final state = switch (model.status.gate) {
      Gate.unlocked => 'unlocked',
      Gate.locked => 'locked',
      Gate.noKey => 'nokey',
      // «Служба не запущена» и «отказ» — оба «не работает».
      Gate.daemonDown || Gate.rejected => 'down',
    };
    final rot = model.status.gate == Gate.unlocked ? model.rotOverdueCount : 0;
    final tok = model.status.gate == Gate.unlocked ? model.tokenDueCount : 0;
    // Метка в углу: просрочка, истекающие токены, плейбуки — и правки,
    // что не ушли в синхронизацию дольше 10 минут (п. 25).
    final dead = model.status.gate == Gate.unlocked ? model.tokenDeadCount : 0;
    final warn = rot > 0 || tok > 0 || dead > 0 || model.pbDueCount > 0 || model.status.syncStale;
    // Тёмная тема системы → тёмный меню-бар → светлый «x» (-d).
    final dark = _darkPanel();
    if (Platform.isMacOS) {
      await trayManager.setIcon(
        'assets/tray/tray-$state${warn ? '-warn' : ''}-t.png',
        isTemplate: true,
      );
      return;
    }
    await trayManager.setIcon(
      'assets/tray/tray-$state${warn ? '-warn' : ''}${dark ? '-d' : '-l'}.png',
      isTemplate: false,
    );
  }

  /// Тёмная ли ПАНЕЛЬ, на которой стоит значок, — не тема окон.
  ///
  /// На Linux это разные вещи. Верхняя панель GNOME (и Ubuntu, и Pop!_OS
  /// на GNOME) и панель COSMIC тёмные при ЛЮБОЙ теме окон, а светлая
  /// тема давала тёмный «x» на тёмной панели — значок пропадал
  /// (замечание с Pop!_OS). У KDE, XFCE и прочих панель идёт за темой,
  /// там верим теме. Windows: панель задач тёмная по умолчанию и в
  /// светлой теме окон тоже, но её цвет из Flutter не прочитать — там,
  /// как и прежде, по теме.
  bool _darkPanel() {
    if (Platform.isLinux) {
      final de = (Platform.environment['XDG_CURRENT_DESKTOP'] ?? '').toUpperCase();
      if (de.contains('GNOME') || de.contains('COSMIC') || de.contains('UNITY')) {
        return true;
      }
    }
    return WidgetsBinding.instance.platformDispatcher.platformBrightness ==
        Brightness.dark;
  }

  @override
  void didChangePlatformBrightness() {
    // Сменилась светлая/тёмная тема — перевыставить значок с нужным «x».
    _sync();
  }

  /// «Синхронизировано 14:32» / «Не отправлено с 14:20» / «Синхронизация не
  /// входит» — одной строкой меню.
  String _syncLine(DaemonStatus st) {
    String hm(int secs) {
      final d = DateTime.fromMillisecondsSinceEpoch(secs * 1000);
      return '${d.hour.toString().padLeft(2, '0')}:${d.minute.toString().padLeft(2, '0')}';
    }
    if (st.syncUnsentSecs > 0) {
      final since = DateTime.now().millisecondsSinceEpoch ~/ 1000 - st.syncUnsentSecs;
      return trs('tray_sync_unsent', hm(since));
    }
    if (st.syncError != null) return tr('tray_sync_err');
    if (st.syncOkAt > 0) return trs('tray_sync_ok', hm(st.syncOkAt));
    return tr('tray_sync_wait');
  }

  /// Подсказка значка. На Linux (AppIndicator) подсказок нет вовсе:
  /// tray_manager кидает MissingPluginException, и раньше это обрывало
  /// _sync ДО setContextMenu — меню трея на Linux не появлялось. Подсказка —
  /// украшение, меню — функция: ошибка первой не должна ломать второе.
  Future<void> _tip(String text) async {
    if (Platform.isLinux) return;
    try {
      await trayManager.setToolTip(text);
    } catch (_) {}
  }

  Future<void> _sync() async {
    if (!_tray) return;
    await _setStateIcon();
    final rot = model.status.gate == Gate.unlocked ? model.rotOverdueCount : 0;
    // Сроки токенов видны только в открытом Vault — как и просрочка смен.
    final tok = model.status.gate == Gate.unlocked ? model.tokenDueCount : 0;
    // Мёртвые токены (проверка «жив ли») — отдельной строкой: это не срок,
    // а то, что уже сломалось.
    final dead = model.status.gate == Gate.unlocked ? model.tokenDeadCount : 0;
    final pb = model.pbDueCount;
    final warn = [
      if (rot > 0) '${tr('tray_rot')}: $rot',
      if (tok > 0) '${tr('tray_tok')}: $tok',
      if (dead > 0) '${tr('tray_tok_dead')}: $dead',
      if (pb > 0) '${tr('tray_pb')}: $pb',
    ].join(' · ');
    await _tip('xFloat — ${_state()}${warn.isEmpty ? '' : ' · $warn'}');
    final st = model.status;
    final open = st.gate == Gate.unlocked;
    await trayManager.setContextMenu(Menu(items: [
      MenuItem(label: _state(), disabled: true),
      // Синхронизация — строкой состояния, без всплывашек (п. 25).
      if (st.syncOn) MenuItem(label: _syncLine(st), disabled: true),
      // Просроченное — прямо в меню; клик ведёт на нужную вкладку.
      if (rot > 0) MenuItem(key: 'rot', label: '⚠ ${tr('tray_rot')}: $rot'),
      // Истекающие токены — во вкладку API: там у каждого виден срок.
      if (tok > 0) MenuItem(key: 'tok', label: '⚠ ${tr('tray_tok')}: $tok'),
      if (dead > 0) MenuItem(key: 'tok', label: '⚠ ${tr('tray_tok_dead')}: $dead'),
      if (pb > 0) MenuItem(key: 'pb', label: '⚠ ${tr('tray_pb')}: $pb'),
      MenuItem.separator(),
      if (st.syncOn && open) MenuItem(key: 'sync', label: tr('tray_sync_now')),
      if (open)
        MenuItem(key: 'lock', label: tr('tray_lock'))
      else if (st.gate == Gate.locked)
        MenuItem(key: 'show', label: tr('tray_unlock')),
      MenuItem(key: 'show', label: tr('tray_show')),
      MenuItem.separator(),
      MenuItem(key: 'quit', label: tr('tray_quit')),
      // Полная остановка. «Выйти» выше закрывает только окно — служба
      // держит Vault и кормит браузер с ssh-agent дальше. Здесь человек
      // говорит «всё стоп»: гасим службу целиком.
      MenuItem(key: 'stop_quit', label: tr('tray_stop_quit')),
    ]));
  }

  @override
  void onTrayMenuItemClick(MenuItem menuItem) async {
    switch (menuItem.key) {
      case 'show':
        await windowManager.show();
        await windowManager.focus();
      case 'rot':
        model.openTab(Tabs.rot);
        await windowManager.show();
        await windowManager.focus();
      case 'tok':
        model.openTab(Tabs.api);
        await windowManager.show();
        await windowManager.focus();
      case 'pb':
        model.openTab(Tabs.play);
        await windowManager.show();
        await windowManager.focus();
      case 'lock':
        await model.lock();
      case 'sync':
        final r = await model.gitSync();
        if (r['ok'] != true) {
          model.lastError = errOf(r);
          model.refresh();
          await windowManager.show();
          await windowManager.focus();
        }
      case 'quit':
        await trayManager.destroy();
        await windowManager.setPreventClose(false);
        await windowManager.destroy();
        exit(0);
      case 'stop_quit':
        // Сначала запираем — на случай, если снятие службы почему-то не
        // убьёт процесс: Vault не должен остаться открытым «в наследство».
        await model.lock();
        // Снять службу целиком. Просто убить процесс мало: launchd (и
        // systemd на Linux) держат её с KeepAlive и поднимут заново.
        // uninstall-daemon снимает автозапуск и глушит по-настоящему; при
        // следующем запуске окна служба поставится сама обратно.
        final r = await AgentBin.run(['uninstall-daemon'],
            patience: const Duration(seconds: 15));
        if (!r.ok) {
          // Пункт обещает «Остановить службу и выйти» — выходить, когда
          // служба осталась жить, значит соврать (ревизия). Показываем
          // окно с причиной и НЕ выходим.
          model.lastError = r.problem;
          model.refresh();
          await windowManager.show();
          await windowManager.focus();
          return;
        }
        await trayManager.destroy();
        await windowManager.setPreventClose(false);
        await windowManager.destroy();
        exit(0);
    }
  }

  // macOS: значок сам ничего не делает — плагин лишь сообщает о клике,
  // действие за приложением. Левый клик — сразу окно (быстрый доступ,
  // за ним человек к трею и тянется), правый — меню. Без обработчиков
  // значок молчал на любые нажатия. На Linux индикатор ведёт меню сам,
  // и события кликов сюда не приходят вовсе.
  @override
  void onTrayIconMouseDown() async {
    await windowManager.show();
    await windowManager.focus();
  }

  @override
  void onTrayIconRightMouseDown() => trayManager.popUpContextMenu();

  @override
  void onWindowClose() async {
    // Закрыть = спрятать: агент должен жить, пока живёт демон.
    if (!await windowManager.isPreventClose()) return;
    await windowManager.hide();
    if (settings.hideTipShown) return;
    settings.hideTipShown = true;
    settings.save();
    await _tip(tr('tray_hidden_tip'));
    await _notifyHidden();
  }

  /// «Окно свернулось в значок» — системным уведомлением, если система
  /// умеет. Не умеет — молчим: своё окно поверх было бы хуже молчания.
  Future<void> _notifyHidden() async {
    if (!Platform.isLinux) return;
    try {
      await Process.run('notify-send', [
        '-a', 'xFloat', '-i', 'com.codenox.xfloat',
        'xFloat', tr('tray_hidden_tip'),
      ]);
    } catch (_) {/* notify-send есть не везде */}
  }
}
