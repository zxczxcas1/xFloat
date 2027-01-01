// Модель приложения: опрос демона, действия. Секреты в модели не живут:
// показ значения — явная операция с TTL на стороне экрана, копирование
// делает сам демон, PIN существует только как цифры в зануляемом буфере.
import 'bio.dart';
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:window_manager/window_manager.dart';

import 'daemon/agent_bin.dart';
import 'daemon/client.dart';
import 'errors.dart';
import 'i18n.dart';
import 'models.dart';
import 'platform.dart' as plat;
import 'ssh_cmd.dart';
import 'tabs.dart';
import 'widgets/reminder.dart';

class AppModel extends ChangeNotifier {
  final client = DaemonClient();
  DaemonStatus status = const DaemonStatus(Gate.daemonDown);
  List<VaultRecord> records = const [];
  /// Итог последней проверки паролей за этот сеанс: имя записи → флаги
  /// (weak / reused / pwned). Только в памяти: какие пароли слабые — то,
  /// что на диск рядом с Vault класть не надо. Пусто — ещё не проверяли.
  Map<String, Set<String>> pwFlags = {};
  bool pwChecked = false;
  bool busy = false;
  String? lastError;
  /// Код той же ошибки от службы. По нему различаются отказы, у которых
  /// разный смысл при одинаковом месте: «PIN неверен» тратит попытку,
  /// «выберите, каким ключом работать» — нет, и красить её как ошибку
  /// PIN значит врать (см. ворота).
  String? lastErrorCode;
  bool? autolock; // политика демона; null — ещё не спросили
  bool? lockOnRemoval; // замок при вынутом ключе; null — ещё не спросили
  /// Через сколько минут простоя защёлкивается замок. Срок был прибит
  /// числом в службе, а он про образ жизни: дома у монитора десять минут
  /// раздражают, в дороге они же слишком много.
  int idleMinutes = 10;
  /// Серийник ключа, выбранного основным. Пусто — выбора нет: пока ключ
  /// в порту один, он и не нужен.
  String primaryKey = '';
  String primaryDevice = 'yubikey';
  /// Какой токен рабочий, когда их несколько: серийник.
  String primaryToken = '';

  Timer? _poll;
  Timer? _pbPoll;

  /// Просроченные плейбуки (метаданные, замка не требуют) — для трея.
  int pbDueCount = 0;

  /// Толчок перерисовки снаружи (трей записал lastError и хочет, чтобы
  /// окно его показало). ChangeNotifier прячет notifyListeners — наружу
  /// отдаём узкую дверь, а не весь механизм.
  void refresh() => _notify();

  /// Зовётся на переходе «заперто → открыто». Снаружи сюда вешают тихую
  /// проверку серверов (без касаний); модель о серверах ничего не знает.
  void Function()? onUnlocked;

  void Function()? onLocked;

  /// Просьба открыть вкладку (из трея); Shell читает и обнуляет.
  int? requestedTab;
  int _gotoAt = 0;
  /// Растёт, когда помощник просит открыть мастер настройки — окно-оболочка
  /// следит и открывает его.
  int setupAsked = 0;

  void openTab(int i) {
    requestedTab = i;
    _notify();
  }

  /// Смены паролей/токенов старше полугода — для трея.
  int get rotOverdueCount {
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    var n = 0;
    for (final r in records) {
      if (!r.hasPass && !r.hasToken) continue;
      if (r.changed == 0 || (now - r.changed) / 86400 >= 180) n++;
    }
    return n;
  }

  /// Токены, которым истекать в ближайшие две недели или уже истёкшие, —
  /// для трея. Тот же порог и то же поле, что у напоминаний службы
  /// (`pwlife::tokens_due`); сами напоминания шлёт служба.
  int get tokenDueCount => [
        for (final r in records)
          if (!r.service)
            for (final a in r.creds)
              if (a.expSoon) a
      ].length;

  /// Токены, которые сервис перестал принимать (проверка службы) — для трея.
  int get tokenDeadCount => [
        for (final r in records)
          if (!r.service)
            for (final a in r.creds)
              if (a.isToken && a.checkState == 'dead') a
      ].length;

  void start() {
    // Всплывашка с ошибкой умеет открыть нужную вкладку — но о модели
    // не знает; отдаём ей ровно один способ это сделать.
    errOpenTab = openTab;
    _tick();
    _ensureDaemon();
    loadPolicy();
    _announceSelf();
    _poll = Timer.periodic(const Duration(milliseconds: 1500), (_) => _tick());
    _pbDueTick();
    _pbPoll = Timer.periodic(const Duration(minutes: 10), (_) => _pbDueTick());
  }

  /// Идёт ли прямо сейчас установка службы. Ворота показывают строку:
  /// установка занимает секунду-другую, и молчащее окно в это время
  /// выглядит сломанным.
  bool installingDaemon = false;
  bool _installTried = false;

  /// Служба ставится САМА при первом запуске.
  ///
  /// Курица и яйцо: на чистой машине демона нет, а поставить его может
  /// только тот, у кого есть бинарь, — то есть мы: он лежит в бандле
  /// рядом с окном. Прежде здесь стояла кнопка, и это был выбор без
  /// второй стороны: без службы приложение не делает ничего, отказаться
  /// от неё нельзя, а человек упирался в «служба не запущена» и шёл в
  /// терминал. Ставим сами и говорим об этом.
  ///
  /// Один раз за запуск: не вышло — значит причина не в том, что мы мало
  /// пробовали, и долбиться в неё каждые полторы секунды бессмысленно.
  /// Тогда остаётся кнопка в мастере и текст ошибки.
  Future<void> _ensureDaemon() async {
    if (_installTried || !(Platform.isMacOS || Platform.isLinux)) return;
    _installTried = true;
    // Служба могла уже стоять и просто не успеть ответить на первый
    // опрос — тогда ставить нечего.
    await Future.delayed(const Duration(milliseconds: 700));
    await _tick();
    if (status.gate != Gate.daemonDown) return;
    if (await AgentBin.find() == null) {
      // Раньше — молчаливый выход: человек жал «Запустить службу», и не
      // происходило НИЧЕГО. Причину обязаны назвать (ревизия ворот).
      lastError = tr('e_no_agent_bin');
      _notify();
      return;
    }

    installingDaemon = true;
    _notify();
    final r = await AgentBin.run(['install-daemon'],
        patience: const Duration(seconds: 30));
    installingDaemon = false;
    if (!r.ok) lastError = r.problem;
    await _tick();
    _notify();
  }

  /// Повторить установку службы — по просьбе человека.
  ///
  /// Отдельно от `_ensureDaemon`: тот срабатывает один раз за запуск и
  /// сам, а это осознанное «попробуй ещё». Снимаем отметку «уже пробовали»
  /// и заходим тем же путём, чтобы поведение было ровно одно.
  Future<void> retryDaemon() async {
    _installTried = false;
    await _ensureDaemon();
  }

  Future<void> _announceSelf() async {
    if (!Platform.isMacOS && !Platform.isLinux) return;
    final exe = Platform.resolvedExecutable;
    // macOS: …/xFloat.app/Contents/MacOS/xFloat → сам бандл тремя уровнями выше.
    final path = Platform.isMacOS
        ? File(exe).parent.parent.parent.path
        : exe;
    await client.ask({'action': 'app_here', 'path': path});
  }

  Future<void> _pbDueTick() async {
    final r = await playbooks();
    if (r['ok'] != true) return;
    final n = ((r['playbooks'] as List?) ?? const [])
        .where((p) => p['due'] == true)
        .length;
    if (n != pbDueCount) {
      pbDueCount = n;
      _notify();
    }
  }

  bool _policyAsking = false;

  Future<void> loadPolicy() async {
    if (_policyAsking) return;
    _policyAsking = true;
    final r = await client.ask({'action': 'policy'});
    _policyAsking = false;
    if (r['ok'] == true) {
      autolock = r['autolock'] as bool?;
      lockOnRemoval = r['lock_on_removal'] as bool?;
      idleMinutes = (r['idle_minutes'] as num?)?.toInt() ?? 10;
      notify = r['notify'] as bool? ?? true;
      openOnInsert = r['open_on_insert'] as bool? ?? true;
      primaryKey = r['primary'] as String? ?? '';
      primaryDevice = r['device'] as String? ?? 'yubikey';
      primaryToken = r['primary_rt'] as String? ?? '';
      _notify();
    }
  }

  /// Слать ли системные уведомления. Демон шлёт не чаще раза в сутки и
  /// только по важному — но выключить всё разом человек должен уметь.
  /// null — ещё не спросили службу.
  ///
  /// Так же, как у автозамка. Прежде здесь стояло `true` по умолчанию, и
  /// до ответа службы — а если она молчит, то и вовсе — переключатель
  /// показывал «включено» независимо от того, что записано на самом
  /// деле. Человек видел состояние, которого нет, и мог переключить его
  /// «обратно», а на деле впервые.
  bool? notify;

  /// Выводить ли окно вперёд, когда вставили ключ.
  /// null — ещё не спросили службу (см. [notify]).
  bool? openOnInsert;

  Future<void> setOpenOnInsert(bool on) async {
    final r = await client.ask({'action': 'policy', 'open_on_insert': on});
    if (r['ok'] == true) {
      openOnInsert = r['open_on_insert'] as bool? ?? on;
      _notify();
    }
  }

  Future<void> setNotify(bool on) async {
    final r = await client.ask({'action': 'policy', 'notify': on});
    if (r['ok'] == true) {
      notify = r['notify'] as bool? ?? on;
      _notify();
    }
  }

  /// Личность для входа в компьютер по ключу: cert в слоте 9A.
  Future<Map<String, dynamic>> osCert({bool delete = false}) =>
      client.ask({'action': 'os_cert', if (delete) 'delete': true},
          patience: const Duration(seconds: 60));

  /// Что стоит напомнить — уже с учётом отложенного и убранного.
  Future<List<Reminder>> reminders() async {
    final r = await client.ask({'action': 'reminders'});
    if (r['ok'] != true) return const [];
    notify = r['notify'] as bool? ?? notify;
    return [
      for (final x in (r['items'] as List? ?? const []))
        Reminder.from(x as Map<String, dynamic>),
    ];
  }

  /// Отложить на [days] суток либо убрать насовсем (days == null).
  Future<void> snoozeReminder(String id, int? days) => client.ask({
        'action': 'reminder_snooze',
        'id': id,
        'days': ?days,
      });

  /// Что человек отодвинул: отложенное со сроком и убранное насовсем.
  /// Без этого списка «напомнить позже» — это «забыть навсегда».
  Future<List<Map<String, dynamic>>> hiddenReminders() async {
    final r = await client.ask({'action': 'reminders_hidden'});
    if (r['ok'] != true) return const [];
    return (r['items'] as List? ?? const []).cast<Map<String, dynamic>>();
  }

  /// Показывать всё заново — на случай «передумал» (из Настроек).
  Future<void> resetReminders() => client.ask({'action': 'reminders_reset'});

  Future<void> setAutolock(bool on) async {
    // Выключение — ослабление: служба спросит PIN и касание (терпение длинное).
    final r = await client.ask({'action': 'policy', 'autolock': on},
        patience: const Duration(seconds: 120));
    if (r['ok'] == true) {
      autolock = on;
      _notify();
    }
  }

  Future<void> setLockOnRemoval(bool on) async {
    final r = await client.ask({'action': 'policy', 'lock_on_removal': on},
        patience: const Duration(seconds: 120));
    if (r['ok'] == true) {
      lockOnRemoval = on;
      _notify();
    }
  }

  /// Срок простоя до замка. Служба зажимает его в 1…480 минут и отвечает
  /// тем, что записала, — берём её ответ, а не своё намерение.
  Future<void> setIdleMinutes(int m) async {
    final r = await client.ask({'action': 'policy', 'idle_minutes': m},
        patience: const Duration(seconds: 120));
    if (r['ok'] == true) {
      idleMinutes = (r['idle_minutes'] as num?)?.toInt() ?? m;
      _notify();
    }
  }

  /// Каким ключом работать, когда в портах несколько: крейт PC/SC
  /// отказывается гадать сам. Смена ЗАПИРАЕТ Vault — у другого ключа свой
  /// PIN, и держать открытой сессию прежнего было бы враньём.
  /// Возвращает ответ службы: отказ не должен выглядеть как удача —
  /// три экрана рапортовали «сменено», когда служба отказала (ревизия).
  Future<Map<String, dynamic>> setPrimaryKey(String serial) async {
    final r = await client.ask({'action': 'policy', 'primary': serial});
    if (r['ok'] == true) {
      primaryKey = r['primary'] as String? ?? '';
      await _tick();
      _notify();
    }
    return r;
  }

  /// Какой железкой работать. Смена ЗАПИРАЕТ Vault: у ключа и токена
  /// свои PIN и свои Vault, и держать открытой сессию прежней
  /// железки было бы враньём о том, что открыто.
  Future<Map<String, dynamic>> setPrimaryDevice(String device) async {
    final r = await client.ask({'action': 'policy', 'device': device});
    if (r['ok'] == true) {
      primaryDevice = r['device'] as String? ?? 'yubikey';
      await _tick();
      _notify();
    }
    return r;
  }

  /// Каким токеном работать, когда их несколько.
  Future<Map<String, dynamic>> setPrimaryToken(String serial) async {
    final r = await client.ask({'action': 'policy', 'primary_rt': serial});
    if (r['ok'] == true) {
      primaryToken = r['primary_rt'] as String? ?? '';
      await _tick();
      _notify();
    }
    return r;
  }

  Future<void> _tick() async {
    // Пока идёт разблокировка, карта ЗАНЯТА: она ждёт касания человека,
    // до пятнадцати секунд. Опрос состояния лезет к той же карте, ждёт
    // её и не дожидается — а раньше этот таймаут показывался человеку
    // как отказ белого списка, посреди ввода PIN. Не лезем.
    if (busy) return;
    if (autolock == null || openOnInsert == null) loadPolicy();
    final next = await client.status();
    // Ответа не было — значит нового знания нет. Оставляем то, что
    // показывали: молчание службы не новость для человека. Молчит она
    // чаще всего потому, что карта ЗАНЯТА касанием — сцену в этот миг
    // держит serverTouching, снятый прошлым опросом, и гасить её тут
    // нельзя.
    if (next == null) return;
    // Висящий запрос PIN и «идёт касание» — из статуса, мимо DaemonStatus
    // (они не про состояние Vault). PromptLayer покажет по ним пин-пад и
    // сцену касания.
    // Vault поменялся не этим окном, а число записей то же (переименование
    // через MCP, синк): перечитываем список по отпечатку содержимого.
    final rev = client.lastRev;
    if (rev != null && next.gate == Gate.unlocked && status.gate == Gate.unlocked &&
        _rev != null && rev != _rev && !editing) {
      _rev = rev;
      records = await client.list();
      _notify();
    } else if (rev != null) {
      _rev = rev;
    }
    // PIN из Touch ID карта отвергла — копия устарела: выбросить СРАЗУ,
    // иначе следующие подстановки сожгут оставшиеся попытки.
    if (Bio.lastUse > 0 && client.lastPinFailAt >= Bio.lastUse &&
        client.lastPinFailAt - Bio.lastUse < 180) {
      Bio.lastUse = 0;
      await Bio.clear();
      bioStale = true;
      _notify();
    }
    final ai = client.lastAi;
    if (jsonEncode(ai) != jsonEncode(aiGrant)) {
      aiGrant = ai;
      _notify();
    }
    final pa = client.lastAiPwAsk;
    if (jsonEncode(pa) != jsonEncode(aiPwAsk)) {
      aiPwAsk = pa;
      _notify();
    }
    final ac = client.lastAiConfirms;
    if (jsonEncode(ac) != jsonEncode(aiConfirms)) {
      aiConfirms = ac;
      _notify();
    }
    // Помощник настройки попросил открыть экран — открываем и выходим
    // вперёд: человек смотрит в чат агента, а нажимать — здесь.
    final go = client.lastUiGoto;
    final goAt = (go?['at'] as num?)?.toInt() ?? 0;
    if (go != null && goAt > _gotoAt) {
      _gotoAt = goAt;
      const tabs = {
        'secrets': Tabs.res, 'keys': Tabs.keys, 'devices': Tabs.srv, 'exchange': Tabs.work,
        'settings': Tabs.set, 'ready': Tabs.set, 'help': Tabs.help, 'ai': Tabs.access,
        'comm': Tabs.comm, 'people': Tabs.people,
      };
      final tab = tabs['${go['tab']}'];
      if (tab != null) openTab(tab);
      if (go['tab'] == 'ready') setupAsked++;
      try {
        await windowManager.show();
        await windowManager.focus();
      } catch (_) {}
    }
    final aq = client.lastAiRequest;
    if (jsonEncode(aq) != jsonEncode(aiRequest)) {
      aiRequest = aq;
      _notify();
    }
    final pl = client.lastPlacement;
    if (pl?['id'] != placementPending?['id']) {
      placementPending = pl;
      _notify();
    }
    final pp = client.lastPrompt;
    final tch = client.lastTouching;
    if (pp?['id'] != promptPending?['id'] || tch != serverTouching) {
      promptPending = pp;
      final started = tch && !serverTouching;
      serverTouching = tch;
      if (started) touchHidden = false;
      if (started && !awaitingTouch) {
        touchUntil = DateTime.now().add(const Duration(seconds: 20));
        touchSeconds = 20;
        touchWhy = tr('why_key');
        touchWhat = '';
      } else if (!tch && !awaitingTouch) {
        touchUntil = null;
        touchWhy = '';
      }
      _notify();
    }
    if (next != status) {
      final unlockedNow = next.gate == Gate.unlocked && status.gate != Gate.unlocked;
      final countChanged = next.gate == Gate.unlocked &&
          status.gate == Gate.unlocked &&
          next.records != records.length;
      status = next;
      if (unlockedNow || countChanged) records = await client.list();
      if (unlockedNow) onUnlocked?.call();
      if (next.gate != Gate.unlocked) {
        records = const [];
        // Кому что уходило — сведения о Vault: под замком их не держим.
        peopleSeen = const {};
        _peopleAt = null;
        // Замок защёлкнулся посреди правки — черновик мёртв. Копить его
        // дальше нельзя: Vault за это время могли открыть другой железкой
        // или другой машиной, и наши правки легли бы поверх чужих вслепую.
        // Сохранить на диск тоже нельзя — в правках бывают имена записей.
        // Значит честно выбросить и СКАЗАТЬ, а не молча.
        if (_pending != null) {
          draftLost = _pending!.isNotEmpty;
          _pending = null;
        }
        // Закрыть всё, что открыто поверх списка: там чужие имена и
        // логины, а Vault уже заперт.
        onLocked?.call();
      }
      _notify();
    }
  }

  /// Запрос с PIN, собранный байтами: {"action":…,"name":…,"pin":"…"}.
  /// Строки с PIN в Dart не существует; буфер зануляется здесь же.
  /// [pinField] — как называется поле PIN в запросе: обычно `pin`, но
  /// слияние ключей просит PIN ВТОРОГО ключа и зовёт его `pin_target`.
  Future<Map<String, dynamic>> _askWithDigits(
      String action, String? name, List<int> digits,
      {String field = 'name',
      String pinField = 'pin',
      Duration patience = const Duration(seconds: 20),
      Map<String, dynamic> extra = const {}}) async {
    // Дополнительные поля собираем ЗДЕСЬ же, в тот же байтовый буфер:
    // сам PIN так и не становится строкой Dart, а строки в куче живут до
    // перезаписи чужими данными.
    final more = extra.entries
        .map((e) => '${jsonEncode(e.key)}:${jsonEncode(e.value)},')
        .join();
    final head = name == null
        ? '{"action":"$action",$more"$pinField":"'
        : '{"action":"$action","$field":${jsonEncode(name)},$more"$pinField":"';
    const tail = '"}\n';
    // ВАЖНО: в байты через utf8, а не через codeUnits. codeUnits — это
    // UTF-16, и запись их в Uint8List усекает всё за пределами латиницы:
    // кириллическая буква (0x043F) превращалась в «?» (0x3F). Имя записи
    // портилось молча, демон отвечал «запись не найдена» — а для ЭЦП с
    // русским именем контейнер становился невыдаваемым навсегда.
    // Экранирование тоже отдано jsonEncode: прежняя ручная замена не
    // трогала управляющие символы, и перевод строки в имени рвал
    // построчный протокол сокета.
    final headBytes = utf8.encode(head);
    final tailBytes = utf8.encode(tail);
    final buf = Uint8List(headBytes.length + digits.length + tailBytes.length);
    var at = 0;
    for (final b in headBytes) { buf[at++] = b; }
    for (final d in digits) { buf[at++] = 0x30 + d; }
    for (final b in tailBytes) { buf[at++] = b; }
    for (var i = 0; i < digits.length; i++) { digits[i] = 0; }
    // Критичная выдача ждёт касания или второго фактора — шапка обязана
    // об этом говорить (см. _touchHinted).
    final r = await _touchHinted(whyOf(action), name ?? '', patience,
        (p) => client.askBytes(buf, patience: p));
    buf.fillRange(0, buf.length, 0);
    return r;
  }

  /// Смена PIN: два зануляемых буфера цифр, ни один не становится
  /// строкой Dart. Запрос собирается байтами — тем же способом, что в
  /// `_askWithDigits`, только PIN здесь два.
  Future<Map<String, dynamic>> changePin(List<int> oldPin, List<int> newPin,
      {String? serial, String? device}) async {
    final head = utf8.encode('{"action":"change_pin","pin":"');
    final mid = utf8.encode('","new_pin":"');
    // Порода железки нужна вместе с серийником: у токена он строковый, и
    // без неё служба искала бы ключ с таким номером и не нашла.
    final dev = device == null ? '' : ',"device":${jsonEncode(device)}';
    final tail = utf8.encode(serial == null
        ? '"$dev}\n'
        : '","serial":${jsonEncode(serial)}$dev}\n');
    final buf = Uint8List(
        head.length + oldPin.length + mid.length + newPin.length + tail.length);
    var at = 0;
    for (final b in head) { buf[at++] = b; }
    for (final d in oldPin) { buf[at++] = 0x30 + d; }
    for (final b in mid) { buf[at++] = b; }
    for (final d in newPin) { buf[at++] = 0x30 + d; }
    for (final b in tail) { buf[at++] = b; }
    for (var i = 0; i < oldPin.length; i++) { oldPin[i] = 0; }
    for (var i = 0; i < newPin.length; i++) { newPin[i] = 0; }
    final r = await client.askBytes(buf, patience: const Duration(seconds: 30));
    for (var i = 0; i < buf.length; i++) { buf[i] = 0; }
    return r;
  }

  /// Запрос с произвольными полями плюс PIN цифрами: PIN дописывается
  /// байтами последним полем, строкой Dart не становится.
  Future<Map<String, dynamic>> _askJsonWithDigits(
      Map<String, dynamic> base, String pinField, List<int> digits,
      {Duration patience = const Duration(seconds: 30)}) async {
    final head = jsonEncode(base);
    // «{…}» → «{…,"поле":"» + цифры + «"}»
    final headBytes = utf8.encode('${head.substring(0, head.length - 1)},'
        '${jsonEncode(pinField)}:"');
    final tailBytes = utf8.encode('"}\n');
    final buf = Uint8List(headBytes.length + digits.length + tailBytes.length);
    var at = 0;
    for (final b in headBytes) { buf[at++] = b; }
    for (final d in digits) { buf[at++] = 0x30 + d; }
    for (final b in tailBytes) { buf[at++] = b; }
    for (var i = 0; i < digits.length; i++) { digits[i] = 0; }
    final r = await client.askBytes(buf, patience: patience);
    for (var i = 0; i < buf.length; i++) { buf[i] = 0; }
    return r;
  }

  /// На ключе осталась одна попытка PIN: пин-пады спрашивают согласие
  /// ([confirmLastTry]) и не зовут Touch ID сами.
  bool get pinLastTry => client.lastPinLastTry;

  /// [lastTry] — человек согласился потратить последнюю попытку PIN; без
  /// этого служба PIN к ключу не понесёт (card::guard).
  Future<bool> unlockWithDigits(List<int> digits, {bool lastTry = false}) async {
    busy = true;
    lastError = null;
    lastErrorCode = null;
    _notify();
    final r = await _askWithDigits('unlock', null, digits,
        extra: lastTry ? const {'last_try': true} : const {});
    busy = false;
    if (r['ok'] != true) {
      lastError = errOf(r);
      lastErrorCode = r['code'] as String?;
    }
    await _tick();
    _notify();
    return r['ok'] == true;
  }

  /// Первичная настройка: демон меняет PIN/PUK/mgmt и возвращает PUK
  /// (показать один раз, на бумагу). [serial] адресует КОНКРЕТНЫЙ ключ: при выдаче
  /// нового ключа основным числится другой, и без адреса креды ушли бы
  /// не туда.
  Future<Map<String, dynamic>> firstRun(List<int> oldPin, List<int> newPin,
      {String? serial}) async {
    final o = oldPin.map((d) => d.toString()).join();
    final n = newPin.map((d) => d.toString()).join();
    for (var i = 0; i < oldPin.length; i++) { oldPin[i] = 0; }
    for (var i = 0; i < newPin.length; i++) { newPin[i] = 0; }
    final res = await client.ask(
        {'action': 'first_run', 'pin': o, 'new_pin': n, 'serial': ?serial},
        patience: const Duration(seconds: 30));
    await _tick();
    return res;
  }

  Future<Map<String, dynamic>> hardenPreview(
      String host, String user, int port, String password) =>
      client.ask({'action': 'harden_preview', 'host': host, 'user': user,
        'port': port, 'password': password}, patience: const Duration(seconds: 40));

  Future<Map<String, dynamic>> hardenSsh(
      String host, String user, int port, String password) =>
      client.ask({'action': 'harden_ssh', 'host': host, 'user': user,
        'port': port, 'password': password}, patience: const Duration(seconds: 90));

  /// Развернуть наш ключ на сервере, НЕ трогая пароль: «перейти на SSH»
  /// без запирания. Пароль остаётся запасным входом — безопасно и
  /// обратимо. Полное закрытие пароля — отдельным шагом (hardenSsh).
  Future<Map<String, dynamic>> deployKey(
      String host, String user, int port, String password) =>
      client.ask({'action': 'deploy_key', 'host': host, 'user': user,
        'port': port, 'password': password}, patience: const Duration(seconds: 60));

  Future<Map<String, dynamic>> newPhrase() =>
      client.ask({'action': 'new_phrase'});

  Future<Map<String, dynamic>> addRecovery(String phrase) async {
    final r = await client.ask({'action': 'add_recovery', 'phrase': phrase},
        patience: const Duration(seconds: 30));
    await _tick();
    return r;
  }

  /// Проверить бумажную фразу, НИЧЕГО не меняя: демон разворачивает DEK
  /// фразой и открывает ею копию Vault вне ключа. Argon2id на 256 МБ —
  /// счёт занимает секунды, отсюда терпение.
  Future<Map<String, dynamic>> verifyRecovery(String phrase) =>
      client.ask({'action': 'verify_recovery', 'phrase': phrase},
          patience: const Duration(seconds: 60));

  // ── фаза 4: смена токена (транзакционно) и ключи серверов ──

  Future<Map<String, dynamic>> rotateToken(String name, String secret) async {
    final r = await client.ask(
        {'action': 'rotate_token', 'name': name, 'secret': secret},
        patience: const Duration(seconds: 30));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  Future<Map<String, dynamic>> rotateCommit(String name) async {
    final r = await client.ask({'action': 'rotate_commit', 'name': name},
        patience: const Duration(seconds: 30));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  Future<Map<String, dynamic>> rotateRevert(String name) async {
    final r = await client.ask({'action': 'rotate_revert', 'name': name},
        patience: const Duration(seconds: 30));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  /// Пересадить прежние отдельные пасскей-записи в карточки сайтов
  /// (пасскей — свойство сайта). Возвращает переезды и пропуски с
  /// причинами; список перечитывается — карточки уже другие.
  Future<Map<String, dynamic>> pkAttach() async {
    final r = await client.ask({'action': 'pk_attach'},
        patience: const Duration(seconds: 90));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  /// Опросить серверы пачкой: достижим ли, открыт ли парольный вход,
  /// пускает ли наш ключ. [quiet] — без проверки ключа: такая проба не
  /// просит ни подписи, ни касания (фон после разблокировки). Полная —
  /// одно касание на всю пачку, недостижимые отваливаются по таймауту.
  /// Проверить токен у сервиса («жив ли»). Пустой [id] — все обычные.
  /// Критичный — с касанием, отсюда и терпение. Список перечитываем:
  /// метка едет с ним.
  Future<Map<String, dynamic>> tokenCheck([String id = '']) async {
    final r = await client.ask({'action': 'token_check', if (id.isNotEmpty) 'id': id},
        patience: const Duration(seconds: 90));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  /// «Проверить доступ»: пускает ли сервер записанным ключом и паролем.
  Future<Map<String, dynamic>> accessCheck(List<Map<String, dynamic>> servers) =>
      client.ask({'action': 'access_check', 'servers': servers},
          patience: const Duration(seconds: 180));

  Future<Map<String, dynamic>> serverProbe(
          List<Map<String, dynamic>> servers, {bool quiet = false}) =>
      client.ask({'action': 'server_probe', 'servers': servers,
        if (quiet) 'quiet': true},
          patience: const Duration(seconds: 150));

  /// [login] — чей authorized_keys смотрим: пусто — того, кем входим
  /// (обычно root); имя — конкретный аккаунт (для отзыва выданного).
  /// [password] — пароль сервера для sudo: чужой authorized_keys читается
  /// root-ом, а обычному аккаунту root даётся только sudo с паролем.
  Future<Map<String, dynamic>> serverKeys(String host, String user, int port,
          {String login = '', String password = '', SshAs? as_}) =>
      _askAs({'action': 'server_keys', 'host': host, 'user': user, 'port': port,
        if (login.isNotEmpty) 'login': login,
        if (password.isNotEmpty) 'password': password},
          as_, const Duration(seconds: 40));

  /// Запрос «Доступов» сервера. [as_] — входить закрытым ключом входа
  /// записи и через его «ходить через» (служба, daemon_keys.rs); без него —
  /// ключом YubiKey. PIN критичного ключа уходит копией.
  Future<Map<String, dynamic>> _askAs(Map<String, dynamic> base, SshAs? as_, Duration patience) {
    if (as_ == null) return client.ask(base, patience: patience);
    final b = {...base, 'name': as_.name, 'access': as_.access};
    final d = as_.digits;
    if (d == null || d.isEmpty) return client.ask(b, patience: patience);
    return _askJsonWithDigits(b, 'pin', List.of(d), patience: patience);
  }

  /// [login] — кому: ключ ляжет в authorized_keys аккаунта с этим
  /// именем, а нет аккаунта — служба его заведёт (без прав). Пусто —
  /// в свой.
  /// [admin] — завести аккаунт администратором: сервер добавит его в
  /// sudo или wheel, а если нет ни той ни другой — честно откажет.
  /// [expiry] — временная выдача: строка «YYYYMMDDHHMMSSZ» (UTC). sshd
  /// сам перестанет принимать ключ после срока. Пусто — бессрочно.
  Future<Map<String, dynamic>> serverKeyGrant(
          String host, String user, int port, String pubkey,
          {String login = '', bool admin = false, String expiry = '',
          String password = '', SshAs? as_}) =>
      _askAs({'action': 'server_key_grant', 'host': host, 'user': user,
        'port': port, 'pubkey': pubkey,
        if (login.isNotEmpty) 'login': login,
        if (login.isNotEmpty && admin) 'admin': true,
        if (expiry.isNotEmpty) 'expiry': expiry,
        if (password.isNotEmpty) 'password': password,
      }, as_, const Duration(seconds: 60));

  /// [login] — из чьего authorized_keys убрать (ручной отзыв выданного
  /// коллеге), пусто — свой.
  Future<Map<String, dynamic>> serverKeyRevoke(
          String host, String user, int port, String fingerprint,
          {bool force = false, String login = '', String password = '', SshAs? as_}) =>
      _askAs({'action': 'server_key_revoke', 'host': host, 'user': user,
        'port': port, 'fingerprint': fingerprint, 'force': force,
        if (login.isNotEmpty) 'login': login,
        if (password.isNotEmpty) 'password': password},
          as_, const Duration(seconds: 60));

  /// Код TOTP: демон достаёт секрет (критичный — PIN+касание), кладёт
  /// код в буфер и возвращает его с остатком жизни окна.
  Future<Map<String, dynamic>> totp(VaultRecord r,
      {List<int>? digits, String? access}) {
    final extra = access == null ? const <String, dynamic>{} : {'access': access};
    if (digits != null) return _askWithDigits('totp', r.name, digits, extra: extra);
    return _touchHinted(whyOf('totp'), r.name, const Duration(seconds: 20),
        (p) => client.ask(
            {'action': 'totp', 'name': r.name, ...extra}, patience: p));
  }

  /// Выдача файла-секрета (.p12): PIN цифрами, демон кладёт файл на
  /// диск (0600) с TTL; путь возвращается для открытия в Finder.
  Future<Map<String, dynamic>> p12Issue(String name, List<int> digits) =>
      _askWithDigits('p12_issue', name, digits,
          patience: const Duration(seconds: 40));

  Future<Map<String, dynamic>> p12Retract(String name) =>
      client.ask({'action': 'p12_retract', 'name': name});

  /// Импорт .p12 в Vault новой критичной записью: файл читает и шифрует
  /// демон, содержимое контейнера в приложение не заходит. Пароль — тот,
  /// которым контейнер выдали (не наш PIN); пустой допустим.
  Future<Map<String, dynamic>> p12Import(String name, String path,
      {String password = ''}) async {
    final r = await client.ask({
      'action': 'p12_import', 'name': name, 'path': path, 'password': password,
    }, patience: const Duration(seconds: 60));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  /// Профиль «только-карта» (macOS): демон пишет .mobileconfig и отдаёт
  /// путь; приложение открывает его в Настройках.
  Future<Map<String, dynamic>> osProfile(String which) =>
      client.ask({'action': 'os_profile', 'which': which});

  // ── перенос рабочего места ──

  /// Собрать файл переноса: Vault + плейбуки + журнал + настройки под
  /// обычным DEK. Требует разблокировки — демон читает Vault с карты.
  /// Поделиться записями: демон собирает шифрованный файл и возвращает
  /// фразу 12 слов — ОДИН раз, для показа человеку. PIN нужен, когда
  /// среди выбранных есть критичные: их распечатка равна «Показать».
  Future<Map<String, dynamic>> shareExport(List<String> names, String path,
      {List<int>? digits, Map<String, String> only = const {}}) {
    // [only] — «только этот вход»: имя записи → id входа.
    final base = {'action': 'share_export', 'names': names, 'path': path,
      if (only.isNotEmpty) 'accesses': only};
    const patience = Duration(seconds: 90);
    if (digits == null || digits.isEmpty) {
      return client.ask(base, patience: patience);
    }
    return _askJsonWithDigits(base, 'pin', digits, patience: patience);
  }

  Future<Map<String, dynamic>> shareImport(String path, String phrase) async {
    List<int> bytes;
    try {
      bytes = await File(path).readAsBytes();
    } catch (_) {
      return client.ask({'action': 'share_import', 'path': path, 'phrase': phrase},
          patience: const Duration(seconds: 90));
    }
    return client.ask({'action': 'share_import', 'data': base64Encode(bytes), 'phrase': phrase},
        patience: const Duration(seconds: 90));
  }

  Future<Map<String, dynamic>> exportBundle(String path) =>
      client.ask({'action': 'export_bundle', 'path': path},
          patience: const Duration(seconds: 60));

  /// Полный бэкап волта под 24-словной фразой: ВСЕ секреты в файл. Фразу
  /// (24 слова) ГЕНЕРИТ демон и возвращает в ответе (`phrase`) — окно
  /// показывает её и даёт скопировать, руками вводить не нужно. Требует
  /// касание (развернуть критичные) — терпение как у показа.
  Future<Map<String, dynamic>> vaultExportFull(String path) =>
      client.ask({'action': 'vault_export_full', 'path': path},
          patience: const Duration(seconds: 90));

  /// Читаемый экспорт логинов ОТКРЫТЫМ текстом: [format] = 'csv' | 'bwjson'.
  /// Фразы не требует; касание — для критичных. Терпение как у показа
  /// секрета (разворачивает критичные одним касанием).
  Future<Map<String, dynamic>> vaultExportOpen(String path, String format) =>
      client.ask({'action': 'vault_export_open', 'path': path, 'format': format},
          patience: const Duration(seconds: 90));

  /// Здоровье паролей: слабые/повторы всегда офлайн; [hibp] добавляет
  /// сетевую проверку утечек (k-анонимность, по умолчанию выключена).
  /// Касание нужно, только если среди паролей есть критичные — терпение
  /// как у показа секрета плюс запас на сеть при hibp.
  Future<Map<String, dynamic>> vaultHealth({bool hibp = false}) =>
      client.ask({'action': 'vault_health', 'hibp': hibp},
          patience: Duration(seconds: hibp ? 120 : 60));

  /// Принять полный бэкап под фразой: записи в текущий волт (занятые
  /// имена пропускаются). Список перечитываем — записей стало больше.
  Future<Map<String, dynamic>> vaultImportFull(String path, String phrase) async {
    final r = await client.ask(
        {'action': 'vault_import_full', 'path': path, 'phrase': phrase},
        patience: const Duration(seconds: 90));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  /// Применить файл переноса. На замке демон отвечает need=pin —
  /// повторяем с цифрами (bootstrap новой машины); строка с PIN
  /// в Dart не создаётся.
  Future<Map<String, dynamic>> importBundle(String path,
      {List<int>? digits}) async {
    final r = digits == null
        ? await client.ask({'action': 'import_bundle', 'path': path},
            patience: const Duration(seconds: 60))
        : await _askWithDigits('import_bundle', path, digits,
            field: 'path', patience: const Duration(seconds: 60));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  /// Настройка git-синка: с url — сохранить, без — прочитать.
  /// Токен сюда не заходит — только имя записи Vault, где он лежит.
  Future<Map<String, dynamic>> gitSyncConfig(
          {String? url, String? tokenRecord, bool auto = false,
          bool settings = true}) =>
      url == null
          ? client.ask({'action': 'git_sync_config'})
          // Новый адрес синка или токен — служба спросит PIN и касание.
          : client.ask({'action': 'git_sync_config', 'url': url,
              'token_record': tokenRecord ?? '', 'auto': auto,
              'settings': settings}, patience: const Duration(seconds: 120));

  /// Выйти из синхронизации: настройка этой машины уходит с диска.
  /// Репозиторий не трогаем — он в чужой власти, и стирать его молча,
  /// когда человек отвязывает одну машину, недопустимо.
  Future<Map<String, dynamic>> gitSyncOff() =>
      client.ask({'action': 'git_sync_config', 'off': true});

  // ── второй канал (Telegram) и аудит ──

  Future<Map<String, dynamic>> telegramConfig(
          {String? chatId, String? tokenRecord, String? notify,
          List<String>? families, bool confirm = false}) =>
      chatId == null
          ? client.ask({'action': 'telegram_config'})
          // Смена чата/бота или выключение подтверждения — PIN и касание.
          : client.ask({'action': 'telegram_config', 'chat_id': chatId,
              'token_record': tokenRecord ?? '', 'notify': notify ?? 'crit',
              'families': families ?? const <String>[],
              'confirm_crit': confirm}, patience: const Duration(seconds: 120));

  /// Завести код присутствия — шаг первый: служба придумывает секрет и
  /// отдаёт его ОДИН раз, для показа. На борт он в этот момент не
  /// ложится: закрытое на середине окно оставило бы второй фактор,
  /// которого ни в одном телефоне нет.
  ///
  /// Перевыпуск поверх существующего служба спросит доказательством
  /// присутствия — потому терпение здесь длинное, как у касания.
  Future<Map<String, dynamic>> presenceTotpNew() =>
      client.ask({'action': 'presence_totp_new'},
          patience: const Duration(seconds: 40));

  /// Шаг второй: секрет ложится на борт, только если код с телефона
  /// сошёлся. Секрет возвращаем службе тот же, что она выдала.
  Future<Map<String, dynamic>> presenceTotpSave(String secret, String code) =>
      client.ask({'action': 'presence_totp_save', 'secret': secret, 'code': code},
          patience: const Duration(seconds: 40));

  /// ── Мастер бота ──
  ///
  /// Токен через приложение НЕ ходит ни на одном шаге: служба спрашивает
  /// его своим окном, проверяет через getMe и держит у себя до последнего
  /// шага, где он уезжает в Vault обычной записью. Сюда возвращается
  /// только имя бота.
  ///
  /// Терпение длинное: за окном ввода стоит человек, который в этот
  /// момент идёт за токеном в другое приложение.
  /// Токен синхронизации — тем же путём, что и токен бота: спрашивает
  /// СЛУЖБА своим окном, проверяет по живому адресу (`ls-remote` ничего
  /// не скачивает и не меняет) и сама кладёт в Vault обычной
  /// записью. Сюда возвращается только имя записи.
  /// Токен чтения релизов — тем же путём, что токен бота и синка:
  /// спрашивает служба своим окном, проверяет по живому серверу и сама
  /// кладёт в Vault. Сюда возвращается имя записи и найденный тег.
  Future<Map<String, dynamic>> updateToken(String repo, String record) =>
      client.ask({'action': 'update_token', 'repo': repo, 'record': record},
          patience: const Duration(seconds: 90));

  /// Проверить и положить токен синка. С [token] — из поля формы (тем
  /// же путём, что новый секрет при ротации); без — окно службы.
  Future<Map<String, dynamic>> gitToken(String url, String record,
          {String? token}) =>
      client.ask({
        'action': 'git_token', 'url': url, 'record': record,
        if (token != null && token.trim().isNotEmpty) 'token': token,
      }, patience: const Duration(seconds: 90));

  Future<Map<String, dynamic>> telegramBotToken() =>
      client.ask({'action': 'telegram_bot_token'},
          patience: const Duration(seconds: 90));

  /// Код связки: человек пришлёт его боту, и служба узнает chat_id сама.
  /// Свой айди человек не знает, а идти за ним к стороннему боту —
  /// значит вставить третье лицо в настройку второго канала.
  Future<Map<String, dynamic>> telegramPairStart() =>
      client.ask({'action': 'telegram_pair_start'},
          patience: const Duration(seconds: 30));

  /// Ждать код короткими окнами, а не одним длинным: между окнами
  /// приложение живо и показывает, сколько ещё ждём.
  /// `chat_id` пустой — пока не пришло, это не ошибка.
  Future<Map<String, dynamic>> telegramPairWait({int seconds = 15}) =>
      client.ask({'action': 'telegram_pair_wait', 'seconds': seconds},
          patience: Duration(seconds: seconds + 20));

  Future<Map<String, dynamic>> telegramBotSave(
          {required String record, required String chatId,
           String notify = 'crit', bool confirm = false}) =>
      client.ask({'action': 'telegram_bot_save', 'record': record,
        'chat_id': chatId, 'notify': notify, 'confirm_crit': confirm},
          patience: const Duration(seconds: 60));

  Future<Map<String, dynamic>> telegramTest() =>
      client.ask({'action': 'telegram_test'},
          patience: const Duration(seconds: 30));

  /// Последние события аудита (без значений секретов).
  Future<Map<String, dynamic>> auditTail([int n = 50]) =>
      client.ask({'action': 'audit', 'n': n});

  /// Нерешённые конфликты синка: имя записи и откуда другая версия
  /// («git:<машина>», «key:<серийник>», «rt:<серийник>», «file:<машина>»).
  Future<List<SyncConflict>> syncConflicts() async {
    final r = await client.ask({'action': 'sync_conflicts'});
    if (r['ok'] != true) return const [];
    final from = (r['from'] as Map?) ?? const {};
    final det = (r['details'] as Map?) ?? const {};
    return [
      for (final n in (r['conflicts'] as List? ?? const []))
        SyncConflict(n.toString(), (from[n] ?? '').toString(),
            hereAt: ((det[n] as Map?)?['here_at'] as num?)?.toInt() ?? 0,
            thereAt: ((det[n] as Map?)?['there_at'] as num?)?.toInt() ?? 0,
            diff: [
              for (final d in ((det[n] as Map?)?['diff'] as List? ?? const []))
                if (d is List && d.length == 3)
                  (d[0].toString(), d[1].toString(), d[2].toString()),
            ]),
    ];
  }

  /// Решить конфликт: take = 'ours' (оставить местный) | 'theirs' (взять
  /// чужой). После решения список обновляется.
  Future<Map<String, dynamic>> syncResolve(String name, String take) async {
    final r = await client.ask(
        {'action': 'sync_resolve', 'name': name, 'take': take},
        patience: const Duration(seconds: 30));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  /// Сводка FIDO2-части ключа (без PIN).
  /// Открытая часть ключа SSH — её кладут на сервер. Не секрет:
  /// копируется обычным путём, демон для этого не нужен.
  Future<Map<String, dynamic>> sshPub() =>
      client.ask({'action': 'ssh_pub'}, patience: const Duration(seconds: 20));

  Future<Map<String, dynamic>> passkeysInfo() =>
      client.ask({'action': 'passkeys_info'},
          patience: const Duration(seconds: 10));

  /// Белый список клиентов сокета:
  /// op = list|allow|trust_seen|enforce|off|forget|team.
  /// `allow` впускает ОДНОГО виденного по хешу; `trust_seen` впускает всех
  /// разом и потому из интерфейса больше не вызывается.
  Future<Map<String, dynamic>> trust(String op,
          {String? cdhash, String? team, String? label,
           String? oldHash, String? newHash}) =>
      client.ask({
        'action': 'trust', 'op': op,
        'cdhash': ?cdhash, 'team': ?team, 'label': ?label,
        // Обновление отпечатка: тот же файл, новая сборка.
        'old': ?oldHash, 'new': ?newHash,
      });

  /// Обновления: состояние, ручная проверка, настройка.
  ///
  /// Проверка ходит в сеть и читает токен из Vault — потому и терпение
  /// больше обычного, и на замке она честно откажется.
  Future<Map<String, dynamic>> updateState() =>
      client.ask({'action': 'update'});

  Future<Map<String, dynamic>> updateCheck() => client.ask(
        {'action': 'update_check'},
        patience: const Duration(seconds: 30),
      );

  /// Скачать пакет новой версии. Качает СЛУЖБА — токен к приватному
  /// репозиторию есть только у неё, — и отдаёт нам путь к проверенному
  /// файлу. Ставим его уже мы: для этого нужен root, а просить его
  /// должен тот, кто на виду у человека.
  ///
  /// 15 МБ по небыстрой сети — минуты, отсюда и терпение.
  Future<Map<String, dynamic>> updateDownload() => client.ask(
        {'action': 'update_download'},
        patience: const Duration(minutes: 10),
      );

  Future<Map<String, dynamic>> updateConfig({
    String? repo,
    String? tokenRecord,
    bool? auto,
    bool skip = false,
  }) =>
      client.ask({
        'action': 'update_config',
        'repo': ?repo,
        'token_record': ?tokenRecord,
        'auto': ?auto,
        if (skip) 'skip': true,
        // Новый источник или токен — служба спросит PIN и касание.
      }, patience: const Duration(seconds: 120));

  /// Синхронизация через git: клон, слияние, пуш при изменениях.
  /// Клон и пуш ходят в сеть — терпение больше обычного.
  /// [reset] перезаписывает репозиторий состоянием ЭТОЙ машины. Нужен
  /// после перевыпуска ключей: в репозитории лежит файл под прежними
  /// ключами, расшифровать его нечем. Молча так делать нельзя — там может
  /// быть состояние другой машины, которое сюда ещё не привозили.
  Future<Map<String, dynamic>> gitSync({bool reset = false}) async {
    // Синк — тоже ECDH на карте: «Коснитесь ключа…» вместо молчания.
    final r = await _touchHinted(whyOf('git_sync'), '', const Duration(seconds: 120),
        (p) => client.ask(
            {'action': 'git_sync', if (reset) 'reset': true}, patience: p));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  // ── плейбуки ──
  // Состояние вкладки живёт здесь, а не в виджете: прогон идёт минуты,
  // и уход на другую вкладку не должен терять ни раскрытую карточку,
  // ни ход выполнения.
  String? pbOpenId;
  final Map<String, bool> pbBusy = {};
  final Map<String, String> pbTail = {};
  final Map<String, bool> pbTailOk = {};
  void pbNotify() => _notify();

  // Библиотека и журнал — метаданные; прогон разрешает переменные из
  // Vault на стороне демона и ходит по серверам нашим ssh-agent.

  Future<Map<String, dynamic>> playbooks() => client.ask({'action': 'playbooks'});

  Future<Map<String, dynamic>> playbookGet(String id) =>
      client.ask({'action': 'playbook_get', 'id': id});

  Future<Map<String, dynamic>> playbookSave(String id,
          {String? yaml, Map<String, dynamic>? meta}) =>
      client.ask({
        'action': 'playbook_save', 'id': id,
        if (yaml != null) 'yaml': yaml, // ignore: use_null_aware_elements
        if (meta != null) 'meta': meta, // ignore: use_null_aware_elements
      });

  Future<Map<String, dynamic>> playbookDelete(String id) =>
      client.ask({'action': 'playbook_delete', 'id': id});

  /// Встроенная (наша) версия плейбука — чтобы показать отличия.
  Future<Map<String, dynamic>> playbookBuiltin(String id) =>
      client.ask({'action': 'playbook_builtin', 'id': id});

  /// Взять нашу версию поверх правленого файла: прежний ляжет рядом .bak.
  Future<Map<String, dynamic>> playbookTakeBuiltin(String id) =>
      client.ask({'action': 'playbook_take_builtin', 'id': id});

  /// Прогон с ответами мастера. `extra` — plain-значения (выбор прокси,
  /// имя, путь), `extraRecords` — переменные-записи Vault. PIN для
  /// критичных переменных — цифрами, встраивается в байтовый буфер.
  Future<Map<String, dynamic>> playbookRun(String id,
      {required bool check,
      Map<String, String> extra = const {},
      Map<String, String> extraRecords = const {},
      List<int>? digits}) async {
    final base = <String, dynamic>{
      'action': 'playbook_run', 'id': id, 'check': check,
      if (extra.isNotEmpty) 'extra': extra,
      if (extraRecords.isNotEmpty) 'extra_records': extraRecords,
    };
    const patience = Duration(minutes: 10);
    if (digits == null) return client.ask(base, patience: patience);
    // ВАЖНО: в байты через utf8, а не codeUnits. Ровно этот баг уже
    // ловили в _askWithDigits (см. предупреждение там же), а здесь он
    // остался: codeUnits — это UTF-16, и запись в Uint8List усекает
    // кириллицу до «?». Имена записей и значения переменных уезжали к
    // демону испорченными, а ответ приходил «запись не найдена». Длина
    // буфера тоже считалась по UTF-16 и не сходилась с байтами.
    final head = '${jsonEncode(base).substring(0, jsonEncode(base).length - 1)},"pin":"';
    const tail = '"}\n';
    final headBytes = utf8.encode(head);
    final tailBytes = utf8.encode(tail);
    final buf = Uint8List(headBytes.length + digits.length + tailBytes.length);
    var at = 0;
    for (final c in headBytes) { buf[at++] = c; }
    for (final d in digits) { buf[at++] = 0x30 + d; }
    for (final c in tailBytes) { buf[at++] = c; }
    for (var i = 0; i < digits.length; i++) { digits[i] = 0; }
    final r = await client.askBytes(buf, patience: patience);
    buf.fillRange(0, buf.length, 0);
    return r;
  }

  /// Запись со СГЕНЕРИРОВАННЫМ демоном секретом: значение в Dart не
  /// заходит вовсе, клиенту достаточно имени записи.
  /// [length] и [charset] (full | alnum | digits | words) — как у
  /// генератора службы; не заданы — её умолчания (20 знаков, full).
  Future<Map<String, dynamic>> generateRecord(VaultRecord r,
      {int? length, String? charset}) async {
    final res = await client.ask(
        {'action': 'add_record', 'record': _recJson(r), 'generate': true,
         'length': ?length, 'charset': ?charset},
        patience: const Duration(seconds: 30));
    if (res['ok'] == true) await refreshList();
    return res;
  }

  String? _rev;

  /// PIN из Touch ID не подошёл, копию выбросили — сказать человеку.
  bool bioStale = false;

  /// Честная проверка PIN на карте (VERIFY) — перед тем как запечатать его
  /// под Touch ID.
  Future<Map<String, dynamic>> pinCheck(List<int> digits) =>
      client.ask({'action': 'pin_check', 'pin': digits.join()},
          patience: const Duration(seconds: 20));

  /// Доступ для ИИ через MCP (`agent mcp`): что выдано сейчас.
  Map<String, dynamic>? aiGrant;
  /// Запрос доступа от агента, который представился (см. AiRequestLayer).
  Map<String, dynamic>? aiRequest;
  Map<String, dynamic>? aiPwAsk;

  /// Просьбы агентов подтвердить критичное действие: {id, agent, text,
  /// at}, старшая первой (см. AiConfirmLayer).
  List<Map<String, dynamic>> aiConfirms = const [];

  Future<Map<String, dynamic>> aiConfirmAnswer(int id, bool ok) async {
    final r = await client.ask({'action': 'ai_confirm_answer', 'id': id, 'ok': ok});
    aiConfirms = [for (final x in aiConfirms) if ((x['id'] as num?)?.toInt() != id) x];
    _notify();
    return r;
  }

  /// Реестр «кто к чему допущен»: действующие доступы агентов, история
  /// выдач и отзывов, ключи, поставленные на серверы.
  Future<Map<String, dynamic>> accessRegistry({int n = 300}) =>
      client.ask({'action': 'access_registry', 'n': n});

  /// Перенести вход [access] карточки [from] в карточку [into].
  Future<Map<String, dynamic>> credMove(String from, String access, String into) async {
    final r = await client.ask({'action': 'cred_move', 'from': from, 'access': access, 'into': into},
        patience: const Duration(seconds: 30));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  /// Снять один вход с карточки (единственный служба не снимет).
  Future<Map<String, dynamic>> credDelete(String name, String access) async {
    final r = await client.ask({'action': 'cred_delete', 'name': name, 'access': access},
        patience: const Duration(seconds: 30));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  /// Переименовать папку меток целиком: каждая запись, чей тег равен
  /// [from] или лежит под ним, получает новый путь — одной транзакцией
  /// (одно касание). [tagOf] даёт новый тег записи (id словаря или путь);
  /// null — запись не трогаем.
  ///
  /// Запись шлём БЕЗ creds: служба тогда переносит входы карточки как
  /// есть. С creds из модели правка стёрла бы назначения входов — модель
  /// знает не всё, что лежит во входе.
  Future<Map<String, dynamic>> retagBatch(Map<String, String> tagOf) async {
    final ops = <Map<String, dynamic>>[
      for (final r in records)
        if (tagOf.containsKey(r.name))
          {
            'op': 'edit',
            'name': r.name,
            'record': {
              'name': r.name, 'category': r.category, 'tag': tagOf[r.name],
              'tier': r.tier, 'auth': r.auth, 'username': r.username,
              'addr': r.addr, 'desc': r.desc, 'note': r.note,
            },
          }
    ];
    if (ops.isEmpty) return {'ok': true, 'applied': 0};
    final res = await client.ask({'action': 'edit_batch', 'ops': ops},
        patience: const Duration(seconds: 60));
    if (res['ok'] == true) await refreshList();
    return res;
  }

  Future<void> aiPwAskDone() async {
    await client.ask({'action': 'ai_pw_ask_done'});
    aiPwAsk = null;
    _notify();
  }

  Future<void> aiRequestDismiss() async {
    await client.ask({'action': 'ai_request_dismiss'});
    aiRequest = null;
    _notify();
  }

  /// Выдать доступ. PIN спросит служба пин-падом, дальше — касание.
  /// [minutes] 0 — до запирания Vault. [kind]: all | tags | cats | names.
  Future<Map<String, dynamic>> aiGrantAccess(
      {required int minutes, required String kind,
      List<String> values = const [], required bool reveal, bool edit = false,
      bool once = false, String who = '', int? req,
      List<String> tg = const [], List<String> mail = const [],
      List<String> google = const [], bool auto = false}) async {
    final r = await client.ask({
      'action': 'ai_grant', 'minutes': minutes,
      'scope': {'kind': kind, 'values': values}, 'reveal': reveal, 'edit': edit,
      'crit': once, 'who': who,
      'req': ?req,
      // Чаты Telegram, папки почты и службы Google: пусто — ресурс
      // агенту закрыт.
      'tg': tg, 'mail': mail, 'google': google,
      // Почта, Google и Telegram — без вопроса на каждое действие.
      'auto': auto,
    }, patience: const Duration(seconds: 120));
    if (r['ok'] == true) {
      aiGrant = r['ai'] as Map<String, dynamic>?;
      _notify();
    }
    return r;
  }

  /// Отозвать доступ агента [who]; без него — у всех.
  Future<void> aiRevoke({String? who}) async {
    await client.ask({'action': 'ai_revoke', 'who': ?who});
    if (who == null) aiGrant = null;
    _notify();
  }

  Future<Map<String, dynamic>> saveClaudeToken(String token) async {
    final res = await client.ask(
        {'action': 'save_claude_token', 'token': token},
        patience: const Duration(seconds: 30));
    if (res['ok'] == true) await refreshList();
    return res;
  }

  Future<Map<String, dynamic>> playbookRuns(String id) =>
      client.ask({'action': 'playbook_runs', 'id': id});

  // ── резервный ключ ──
  // DEK разворачивает живая сессия демона; приложение видит только
  // серийники и статусы. PIN второго ключа — цифрами в зануляемом буфере.

  Future<Map<String, dynamic>>? _targets;
  DateTime _targetsAt = DateTime.fromMillisecondsSinceEpoch(0);
  Future<Map<String, dynamic>> backupTargets({bool fresh = false}) {
    final age = DateTime.now().difference(_targetsAt);
    if (fresh || _targets == null || age > const Duration(seconds: 3)) {
      _targetsAt = DateTime.now();
      _targets = client.ask({'action': 'backup_targets'});
    }
    return _targets!;
  }

  /// Резервы, про которые демон знает, — независимо от того, воткнуты они
  /// сейчас или лежат в сейфе. Именно так и нужно: предупреждение «резерв
  /// отстал» полезно ровно тогда, когда ключа под рукой нет.
  Future<List<BackupFreshness>> backupFreshness() async {
    final r = await backupTargets();
    if (r['ok'] != true) return const [];
    return (r['known'] as List? ?? const [])
        .cast<Map<String, dynamic>>()
        .map((k) => BackupFreshness(
              serial: k['serial'] as String? ?? '',
              synced: (k['synced'] as num?)?.toInt() ?? 0,
              stale: k['stale'] == true,
            ))
        .toList();
  }

  /// Что сейчас в портах: серийник и есть ли на ключе Vault.
  ///
  /// Воротам это нужно, чтобы не требовать PIN у пустого ключа: открывать
  /// там нечего, а неверный PIN жёг бы попытки. PIN для этого не нужен —
  /// заголовок Vault лежит в открытом объекте карты.
  /// Железки в портах — И ключи, И токены, одним списком. Разделять их
  /// в интерфейсе незачем: для человека это «мои устройства», а чем они
  /// отличаются, каждая карточка говорит сама.
  Future<List<CardInPort>> cardsInPorts() async {
    final r = await backupTargets();
    if (r['ok'] != true) return const [];
    final out = (r['cards'] as List? ?? const [])
        .cast<Map<String, dynamic>>()
        .map(CardInPort.from)
        .toList();
    out.addAll((r['tokens'] as List? ?? const [])
        .cast<Map<String, dynamic>>()
        .map(CardInPort.from));
    return out;
  }

  /// Только железки нужной породы — там, где выбор уже сделан.
  Future<List<CardInPort>> devicesInPorts(String device) async =>
      (await cardsInPorts()).where((c) => c.device == device).toList();

  /// Считыватели, за которыми железка, с которой мы работать не умеем.
  /// Прятать их нельзя: человек видит устройство в порту, а программа
  /// молчала бы. Рутокены сюда не попадают — они полноценные.
  Future<List<String>> otherReaders() async {
    final r = await backupTargets();
    if (r['ok'] != true) return const [];
    return (r['others'] as List? ?? const []).map((e) => '$e').toList();
  }

  /// Завести резервный ключ. `pinTarget` — PIN ВТОРОГО ключа: он нужен,
  /// когда у того mgmt не заводской (свой ключ, уже настроенный). Без
  /// него человек упирался в ошибку без места ввода.
  Future<Map<String, dynamic>> addBackupKey(String serial,
      {bool mirror = true,
      bool touch = false,
      bool force = false,
      String device = 'yubikey',
      List<int>? pinTarget}) {
    final base = {
      'action': 'add_backup_key', 'serial': serial, 'device': device,
      'mirror': mirror, 'touch': touch, 'force': force,
    };
    // генерация P-256 небыстрая
    const patience = Duration(seconds: 90);
    if (pinTarget == null) return client.ask(base, patience: patience);
    return _askJsonWithDigits(base, 'pin_target', pinTarget, patience: patience);
  }

  /// Полный сброс PIV на ключе. Необратим и требует явного согласия —
  /// демон без `confirm` откажет.
  Future<Map<String, dynamic>> wipeKey(String serial) =>
      client.ask({'action': 'wipe_key', 'serial': serial, 'confirm': true},
          patience: const Duration(seconds: 120));

  Future<Map<String, dynamic>> verifyBackup(String serial, List<int> digits,
          {String device = 'yubikey'}) =>
      _askWithDigits('verify_backup', serial, digits,
          field: 'serial', patience: const Duration(seconds: 40),
          extra: {'device': device});

  /// Завести ключ SSH в 9A резервного YubiKey его собственным PIN.
  /// RSA на карте генерируется небыстро — терпения больше обычного.
  Future<Map<String, dynamic>> sshInitBackup(String serial, List<int> digits) =>
      _askWithDigits('ssh_init_backup', serial, digits,
          field: 'serial', patience: const Duration(seconds: 90));

  /// Открытые ключи SSH резервов: серийник → строка authorized_keys.
  Future<Map<String, String>> sshPubs() async {
    final r = await client.ask({'action': 'ssh_pubs'});
    return ((r['pubs'] as Map?) ?? const {}).map((k, v) => MapEntry('$k', '$v'));
  }

  /// Раздать ключи резервов на серверы (вход — ключом основного).
  Future<Map<String, dynamic>> sshSpread(List<Map<String, dynamic>> servers) =>
      client.ask({'action': 'ssh_spread', 'servers': servers},
          patience: const Duration(seconds: 180));

  /// Усилить обёртку ключа Vault до потолка железки. Ключи Vault не
  /// меняются: резервы, копия вне ключа и резервный код продолжают
  /// работать.
  Future<Map<String, dynamic>> upgradeWrap(List<int> digits) =>
      _askWithDigits('upgrade_wrap', null, digits,
          patience: const Duration(seconds: 60));

  /// Снять с токена НАШЕ Vault. Не сброс токена: чужое на нём
  /// (например, ЭЦП удостоверяющего центра) не трогаем.
  Future<Map<String, dynamic>> wipeToken(String serial, List<int> digits) =>
      _askWithDigits('wipe_token', serial, digits,
          field: 'serial', patience: const Duration(seconds: 40),
          extra: {'confirm': true});

  /// Перевыпуск ключей шифрования после потери ключа. Утраченный ключ
  /// несёт обёртки СТАРЫХ ключей — к новому шифротексту, к будущим
  /// переносам и к тому, что уедет в git-синк, они уже не подойдут.
  ///
  /// Снимок, который на нём лежит, этим НЕ отзывается: он читается его
  /// PIN'ом всегда. Поэтому демон ставит черту инцидента, а приложение
  /// показывает, сколько секретов после неё ещё не сменено.
  ///
  /// Вернёт need == 'phrase', если у Vault есть бумажная фраза: без неё
  /// получателя-фразу не перевыпустить, и молча терять её нельзя.
  Future<Map<String, dynamic>> rekey({String? lost, String? phrase}) async {
    final req = <String, dynamic>{'action': 'rekey', 'lost': lost ?? ''};
    if (phrase != null) req['phrase'] = phrase;
    final r = await client.ask(req, patience: const Duration(seconds: 180));
    if (r['ok'] == true) {
      await refreshList();
      await _tick();
    }
    return r;
  }

  /// Слияние Vault двух воткнутых ключей: по записям, старшая ревизия
  /// побеждает, недостающее доливается в обе стороны, а настоящие
  /// расхождения не затираются — уходят в резолвер конфликтов.
  /// PIN ВТОРОГО ключа — цифрами в зануляемом буфере, полем pin_target.
  Future<Map<String, dynamic>> syncKey(String serial, List<int> digits,
      {String device = 'yubikey'}) async {
    final r = await _askWithDigits('sync_key', serial, digits,
        field: 'serial', pinField: 'pin_target',
        extra: {'device': device},
        patience: const Duration(seconds: 120));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  Future<void> refreshList() async {
    records = await client.list();
    _notify();
  }

  // ── Режим правки ────────────────────────────────────────────────────
  //
  // Копим правки у себя и отправляем ОДНИМ пакетом. Причина не в
  // удобстве: служба ходит к железке на каждую правку, а на YubiKey
  // каждая запись в Vault идёт через ECDH, то есть под касание. Разложить
  // сотню записей по категориям стоило ста касаний — столько человек не
  // нажмёт, он бросит наводить порядок.
  //
  // Черновик живёт ЗДЕСЬ, а не в службе: черновик на её стороне пришлось
  // бы где-то хранить, а вынутый посреди сессии ключ превратил бы его в
  // мусор, который некому убрать.
  List<Map<String, dynamic>>? _pending;

  /// Черновик потерян замком — показать один раз и погасить. Врать
  /// молчанием тут нельзя: человек правил сотню записей и обязан узнать,
  /// что они не сохранились.
  bool draftLost = false;

  bool get editing => _pending != null;
  int get pendingCount => _pending?.length ?? 0;

  /// Имена записей, тронутых черновиком, — чтобы их было ВИДНО в списке.
  ///
  /// В шапке стояло «Сохранить · 5», а какие именно пять — человек знать
  /// не мог: правленая строка выглядела как соседняя. На длинном списке
  /// это значило «сохраняй вслепую или вспоминай». Правка `edit` меняет
  /// имя, поэтому берём и старое, и новое: строка уже показана под новым.
  Set<String> get editedNames {
    final out = <String>{};
    for (final op in _pending ?? const <Map<String, dynamic>>[]) {
      final name = op['name'];
      if (name is String) out.add(name);
      final rec = op['record'];
      if (rec is Map && rec['name'] is String) out.add(rec['name'] as String);
    }
    return out;
  }

  void beginEdit() {
    _pending = [];
    draftLost = false;
    _notify();
  }

  /// Выйти без сохранения. Список перечитываем с железки: показанное
  /// было нашей выдумкой, и оставлять её на экране нельзя.
  Future<void> cancelEdit() async {
    _pending = null;
    await refreshList();
  }

  /// Зачем железка ждёт человека — по имени команды. Одно место на всех,
  /// чтобы повод и действие не разъехались.
  static String whyOf(String action) => switch (action) {
        'get' => tr('why_show'),
        'copy' => tr('why_copy'),
        'totp' => tr('why_totp'),
        'rotate' => tr('why_rotate'),
        'autotype' => tr('why_type'),
        'add_record' || 'edit_record' || 'edit_batch' => tr('why_save'),
        'delete_record' => tr('why_del'),
        'git_sync' => tr('gs_run'),
        'blob' => tr('why_file'),
        _ => tr('why_key'),
      };

  bool awaitingTouch = false;

  Map<String, dynamic>? promptPending;
  bool serverTouching = false;

  /// Висящий выбор карточки при регистрации пасскея (из статуса).
  /// PlacementLayer покажет по нему окно «куда сохранить пасскей».
  Map<String, dynamic>? placementPending;

  /// Ответить службе на её запрос PIN. Пусто — человек отменил.
  /// [lastTry] — человек согласился потратить последнюю попытку PIN.
  Future<void> answerPrompt(int id, List<int>? digits, {bool lastTry = false}) async {
    final pin = digits == null ? '' : digits.map((d) => d.toString()).join();
    await client.ask({'action': 'prompt_answer', 'id': id, 'pin': pin,
      if (lastTry) 'last_try': true});
  }

  /// Ответить службе на выбор карточки для пасскея. `choice` — имя
  /// существующей карточки; иначе новая (`newName` + `tier`). `cancel` —
  /// человек закрыл окно, регистрацию не пишем.
  Future<void> answerPlacement(int id,
      {String? choice, String? newName, String? tier, bool cancel = false}) async {
    await client.ask({
      'action': 'placement_answer', 'id': id,
      if (cancel) 'cancel': true,
      'choice': ?choice,
      'new_name': ?newName,
      'tier': ?tier,
    });
  }

  /// ЗАЧЕМ ждём — глаголом («Сохранить запись») и над чем («mail3.lab.example»).
  ///
  /// Прежде не говорилось нигде: окно замирало, чип в шапке пульсировал —
  /// и всё. Человек подтверждал пальцем неизвестно что, а касание для
  /// того и заводили, чтобы он подтверждал ИМЕННО ЭТО.
  String touchWhy = '';
  String touchWhat = '';

  /// Докуда ждём. Показываем НАШЕ терпение — сколько ждёт окно; сколько
  /// ждёт сама карта, служба не сообщает, и врать про это нельзя.
  DateTime? touchUntil;
  int touchSeconds = 0;

  /// Сцену свернули руками. Отменить сам запрос нечем — он уже ушёл к
  /// службе и оборвётся по своему сроку; прятать сцену и обещать отмену
  /// это разные вещи, и обещаем мы только то, что делаем.
  bool touchHidden = false;
  void hideTouch() {
    touchHidden = true;
    _notify();
  }

  /// Обернуть поход к железке сценой «коснитесь ключа»: ответа нет дольше
  /// секунды — значит железка ждёт человека, и молчать об этом нельзя.
  ///
  /// Терпение принимает и передаёт САМА обёртка: иначе одно и то же число
  /// стояло бы и в запросе, и в отсчёте — два места правды об одном сроке,
  /// и однажды они разъехались бы.
  Future<Map<String, dynamic>> _touchHinted(
      String why, String what, Duration patience,
      Future<Map<String, dynamic>> Function(Duration) make) async {
    const lag = Duration(milliseconds: 1100);
    var finished = false;
    final t = Timer(lag, () async {
      // Прежде чем звать палец — спросить службу, чего она ждёт на самом
      // деле: часто это PIN (переспрос после сброса сессии, критичная
      // запись). Иначе сцена касания вставала до пин-пада и закрывала его.
      await _tick();
      if (finished) return;
      // Ждать могут и касания, и подтверждения вторым фактором — что
      // именно, сцена берёт из status.presence; здесь только факт и повод.
      awaitingTouch = true;
      touchHidden = false;
      touchWhy = why;
      touchWhat = what;
      touchSeconds = (patience - lag).inSeconds;
      touchUntil = DateTime.now().add(patience - lag);
      _notify();
    });
    try {
      return await make(patience);
    } finally {
      finished = true;
      t.cancel();
      if (awaitingTouch) {
        awaitingTouch = false;
        touchHidden = false;
        touchWhy = '';
        touchWhat = '';
        touchUntil = null;
        _notify();
      }
    }
  }

  /// Отправить накопленное одной транзакцией. Ошибка роняет ВЕСЬ пакет —
  /// правки остаются в черновике, и человек решает, что с ними делать.
  Future<Map<String, dynamic>> commitEdit() async {
    final ops = _pending;
    if (ops == null || ops.isEmpty) {
      _pending = null;
      await refreshList();
      return {'ok': true, 'applied': 0};
    }
    // Пишем НАПРЯМУЮ, без проактивной сцены касания: демон для обычных
    // записей пишет молча, а для критичных сам поднимает запрос PIN
    // (promptPending) и флаг касания (touching) — их реактивно рисуют
    // PromptLayer и TouchLayer. Раньше _touchHinted клал непрозрачную
    // сцену касания в корневое наложение ДО ответа демона: она ложилась
    // поверх нашего пин-пада, отчего на обычной записи мигала лишняя
    // «Коснитесь ключа», а на критичной — каша из сцены и пада.
    final res = await client.ask({'action': 'edit_batch', 'ops': ops},
        patience: const Duration(seconds: 60));
    if (res['ok'] == true) {
      _pending = null;
      await refreshList();
    }
    return res;
  }

  /// Положить правку в черновик и показать её сразу.
  ///
  /// Секрет в черновик НЕ кладём никогда: правка со значением уходит на
  /// железку тут же, своим касанием. Держать секреты в памяти приложения
  /// всю сессию правки ради экономии одного нажатия — плохая сделка, а
  /// массово правят всё равно меты, а не значения.
  Map<String, dynamic> _queue(Map<String, dynamic> op, List<VaultRecord> view) {
    _pending!.add(op);
    records = view;
    _notify();
    return {'ok': true, 'queued': true};
  }

  /// Vault, каким он станет после правки — для показа, пока не сохранили.
  List<VaultRecord> _withEdit(String oldName, VaultRecord r) =>
      [for (final x in records) if (x.name == oldName) r else x];

  /// Импорт из Bitwarden ОДНОЙ транзакцией (одно касание): готовый план
  /// (правки логинов + пасскеи) уходит службе, она применяет всё разом.
  /// Умную сверку (что заводить, что дописывать, что пропустить) делает
  /// приложение до этого вызова.
  Future<Map<String, dynamic>> importBitwarden(
      List<Map<String, dynamic>> ops, List<Map<String, dynamic>> passkeys) async {
    // Тоже правка Vault (vault_mutate у демона): PIN и касание, если
    // нужны, поднимет сам демон, а нарисуют реактивно PromptLayer и
    // TouchLayer. Проактивную сцену не поднимаем (см. commitEdit).
    final res = await client.ask(
        {'action': 'import_bw', 'ops': ops, 'passkeys': passkeys},
        patience: const Duration(seconds: 120));
    if (res['ok'] == true) await refreshList();
    return res;
  }

  Map<String, dynamic> _recJson(VaultRecord r) => {
        'name': r.name, 'category': r.category, 'tag': r.tag,
        'tier': r.tier, 'auth': r.auth, 'username': r.username,
        'addr': r.addr, 'desc': r.desc, 'note': r.note,
        // v2: доступы карточки (метаданные; секреты идут отдельным полем
        // `secrets`, семена — в самих creds при сборке формой). Пусто —
        // плоская запись, шлём как раньше.
        if (r.creds.isNotEmpty) 'primary': r.primary,
        if (r.creds.isNotEmpty)
          'creds': [
            for (final a in r.creds)
              {
                'id': a.id, 'kind': a.kind, 'auth': a.auth,
                'username': a.username, 'tier': a.tier,
                // Назначение входа: без него служба стирала бы его при
                // любой правке через эту сборку.
                if (a.label.isNotEmpty) 'label': a.label,
              }
          ],
      };

  Future<Map<String, dynamic>> addRecord(VaultRecord r, String secret,
      {String? totp, List<String>? secrets}) async {
    // Без проактивной сцены: демон сам попросит PIN/касание для крита
    // (реактивно через PromptLayer/TouchLayer), обычную пишет молча.
    final res = await client.ask(
        {'action': 'add_record',
         // ignore: use_null_aware_elements
         'record': {..._recJson(r), if (totp != null) 'totp': totp},
         'secret': secret,
         // v2: секреты доступов по индексу creds. Пусто — плоская запись.
         // ignore: use_null_aware_elements
         if (secrets != null) 'secrets': secrets},
        patience: const Duration(seconds: 30));
    if (res['ok'] == true) await refreshList();
    return res;
  }

  /// `totp` — семя 2FA. `null` значит «правка его не касалась»: служба
  /// перенесёт прежнее. Пустая строка — человек его СТЁР. Различать
  /// обязательно, иначе правка имени уносила бы код 2FA с собой.
  Future<Map<String, dynamic>> editRecord(String oldName, VaultRecord r,
      {String? secret, String? totp, List<String>? secrets}) async {
    if (editing && (secret == null || secret.isEmpty) && secrets == null) {
      return _queue({'op': 'edit', 'name': oldName, 'record': _recJson(r)},
          _withEdit(oldName, r));
    }
    // Без проактивной сцены касания: демон сам поднимет PIN/касание для
    // крита (PromptLayer/TouchLayer реактивно), обычную пишет молча.
    final res = await client.ask({
          'action': 'edit_record',
          'name': oldName,
          // ignore: use_null_aware_elements
         'record': {..._recJson(r), if (totp != null) 'totp': totp},
          if (secret != null) 'secret': secret, // ignore: use_null_aware_elements
          // ignore: use_null_aware_elements
          if (secrets != null) 'secrets': secrets,
        }, patience: const Duration(seconds: 30));
    if (res['ok'] == true) await refreshList();
    return res;
  }

  /// Сохранить МУЛЬТИДОСТУПНУЮ карточку целиком. Запрос собран формой:
  /// `record['creds']` несёт метод/логин/уровень каждого доступа и, у
  /// первого, семя 2FA — модель семени не хранит, поэтому _recJson тут не
  /// годится, и форма строит map руками.
  ///
  /// `secrets` выровнены с creds ПО ИНДЕКСУ: строка — запечатать под
  /// уровнем доступа, пусто — не менять/перенести прежний. Служба сама
  /// присваивает id каждому доступу. `oldName` пуст — заводим новую.
  /// [sshkeys] — закрытые ключи входов по индексу creds: «» — не трогать,
  /// «-» — убрать, текст — новый. Отдельным полем, как пароли: в журнал
  /// запись идёт без них.
  Future<Map<String, dynamic>> saveCard(Map<String, dynamic> record,
      {String? oldName, required List<String> secrets, List<String>? sshkeys,
      bool generate = false, int? length, String? charset}) async {
    final action = oldName == null ? 'add_record' : 'edit_record';
    // Без проактивной сцены: критичный доступ карточки попросит PIN/касание
    // сам демон (реактивно через PromptLayer/TouchLayer).
    final res = await client.ask({
          'action': action,
          'name': ?oldName,
          'record': record,
          'secret': '',
          'secrets': secrets,
          if (sshkeys != null && sshkeys.any((k) => k.isNotEmpty)) 'sshkeys': sshkeys,
          // Новая карточка с «Придумать»: служба кладёт пароль в первый
          // вход, если ему не вписали свой.
          if (generate) ...{'generate': true, 'length': ?length, 'charset': ?charset},
        }, patience: const Duration(seconds: 30));
    if (res['ok'] == true) await refreshList();
    return res;
  }

  Future<Map<String, dynamic>> deleteRecord(String name) async {
    if (editing) {
      return _queue({'op': 'delete', 'name': name},
          [for (final x in records) if (x.name != name) x]);
    }
    // Без проактивной сцены: удаление критичной записи тоже правит Vault,
    // и PIN/касание для неё поднимет сам демон (PromptLayer/TouchLayer).
    final res = await client.ask({'action': 'delete_record', 'name': name},
        patience: const Duration(seconds: 30));
    if (res['ok'] == true) await refreshList();
    return res;
  }

  /// Смена пароля в два шага: начать (новый придумывает служба и кладёт
  /// в буфер), закончить — «новый работает» или «вернуть прежний».
  Future<Map<String, dynamic>> pwBegin(VaultRecord r, String? access) async {
    final res = await client.ask({'action': 'rotate_token', 'name': r.name,
      'access': ?access, 'generate': true}, patience: const Duration(seconds: 40));
    if (res['ok'] == true) await refreshList();
    return res;
  }

  Future<Map<String, dynamic>> pwEnd(VaultRecord r, String? access, {required bool ok}) async {
    final res = await client.ask({'action': ok ? 'rotate_commit' : 'rotate_revert',
      'name': r.name, 'access': ?access}, patience: const Duration(seconds: 40));
    if (res['ok'] == true) await refreshList();
    return res;
  }

  Future<Map<String, dynamic>> pwCopyPrev(VaultRecord r, String? access) =>
      client.ask({'action': 'rotate_copy_prev', 'name': r.name, 'access': ?access});

  /// Сменить пароль на сервисе: служба входит, меняет, проверяет.
  /// [backend] — вид смены (linux, postgres, forgejo, proxmox, windows);
  /// без него служба берёт сохранённый у входа или узнаёт по приметам.
  Future<Map<String, dynamic>> pwOnServer(VaultRecord r, String? access, {String? backend}) async {
    final res = await client.ask({'action': 'pw_change_server', 'name': r.name,
      'access': ?access, 'backend': ?backend}, patience: const Duration(seconds: 150));
    await refreshList();
    return res;
  }

  /// Где и чем служба сменит пароль каждого входа записи: выбранный и
  /// узнанный вид, путь каждого вида словами. Без секретов и без сети.
  Future<Map<String, dynamic>> pwBackendInfo(VaultRecord r) =>
      client.ask({'action': 'pw_backend_info', 'name': r.name});

  /// «Всё в записи верно» — отметка с датой ([on] false — снять).
  /// Правка Vault: касание ключа поднимет сама служба.
  Future<Map<String, dynamic>> markVerified(String name, {bool on = true}) async {
    final res = await client.ask({'action': 'mark_verified', 'name': name, 'on': on},
        patience: const Duration(seconds: 30));
    if (res['ok'] == true) await refreshList();
    return res;
  }

  Future<void> lock() async {
    await client.lock();
    await _tick();
  }

  /// Копирование: значение кладёт в буфер обмена ДЕМОН, через сокет и
  /// через Dart оно не проходит. Критичной записи нужны цифры PIN.
  /// Ротация пароля: демон генерирует новый, пишет в Vault и кладёт
  /// в буфер (сам сотрётся). Для критичной нужны цифры PIN.
  Future<Map<String, dynamic>> rotate(VaultRecord r, {List<int>? digits}) async {
    final res = digits != null
        ? await _askWithDigits('rotate', r.name, digits)
        : await _touchHinted(whyOf('rotate'), r.name, const Duration(seconds: 30),
            (p) => client.ask({'action': 'rotate', 'name': r.name}, patience: p));
    if (res['ok'] == true) await refreshList();
    return res;
  }

  Future<Map<String, dynamic>> copy(VaultRecord r,
      {List<int>? digits, String? access}) {
    final extra = access == null ? const <String, dynamic>{} : {'access': access};
    if (digits != null) return _askWithDigits('copy', r.name, digits, extra: extra);
    return _touchHinted(whyOf('copy'), r.name, const Duration(seconds: 20),
        (p) => client.ask(
            {'action': 'copy', 'name': r.name, ...extra}, patience: p));
  }

  /// Автоввод: служба печатает секрет туда, где курсор. Ждём дольше
  /// прочих действий — внутри отсчёт, за который человек ставит курсор
  /// в поле, и он входит в время ответа.
  Future<Map<String, dynamic>> autotype(VaultRecord r,
      {required String what, required bool enter, int delay = 4,
      List<int>? digits}) {
    final extra = {'what': what, 'enter': enter, 'delay': delay};
    if (digits != null) {
      return _askWithDigits('autotype', r.name, digits,
          extra: extra, patience: Duration(seconds: 30 + delay));
    }
    return client.ask({'action': 'autotype', 'name': r.name, ...extra},
        patience: Duration(seconds: 30 + delay));
  }

  /// Показ значения — явная операция; экран прячет его через 15 секунд.
  Future<Map<String, dynamic>> reveal(VaultRecord r,
      {List<int>? digits, String? access}) {
    final extra = access == null ? const <String, dynamic>{} : {'access': access};
    if (digits != null) return _askWithDigits('get', r.name, digits, extra: extra);
    return _touchHinted(whyOf('get'), r.name, const Duration(seconds: 20),
        (p) => client.ask(
            {'action': 'get', 'name': r.name, ...extra}, patience: p));
  }

  /// Лаунчер: открыть ресурс штатным приложением. Пароль не печатается
  /// в чужие окна никогда: где клиент не умеет иначе (RDP, Winbox) —
  /// демон кладёт пароль в буфер обмена, и тот сам стирается через 25 с.
  /// Возвращает false, если открыть нечем — вызывающий честно скажет.
  /// Запуск клиента. `acc` — доступ, с которого нажали: у него свои адрес
  /// и логин, и именно они идут в ссылку. Без него — поля карточки, как
  /// было раньше.
  ///
  /// Зачем адрес на доступе: на одном хосте входы живут на РАЗНЫХ портах
  /// и под разными логинами — Plesk на :8443 под root, веб-морда на :443
  /// под своим, SSH на :22. С одним адресом на карточку такой хост
  /// приходилось держать тремя карточками.
  /// Почему последний [launch] не открыл: человеческая причина. null —
  /// причина обычная («нечем открыть»).
  String? launchProblem;

  Future<bool> launch(VaultRecord r, String kind, {Access? acc, List<int>? digits}) async {
    launchProblem = null;
    final user = (acc != null && acc.username.isNotEmpty) ? acc.username : r.username;
    final at = user.isEmpty ? '' : '$user@';
    final row = regRowFor(kind);
    var app = row == null ? null : regEffective(row);
    if (kind == 'winbox' && app == 'SSH') {
      kind = 'ssh';
      app = regEffective('term');
    }
    if (kind == 'winbox') {
      // Конкретное приложение: macOS — open -a; Linux — бинарь из PATH.
      final candidates = app != null ? [app] : const ['Winbox', 'WinBox', 'Winbox4'];
      for (final a in candidates) {
        if (Platform.isLinux) {
          try {
            await Process.start(a.toLowerCase(), const [],
                mode: ProcessStartMode.detached);
            return true;
          } catch (_) {/* нет такого бинаря — следующий кандидат */}
        } else {
          final res = await Process.run('open', ['-a', a]);
          if (res.exitCode == 0) return true;
        }
      }
      return false;
    }
    // Куда ведём — АДРЕС записи (если задан), иначе имя. Раньше здесь
    // стояло имя, и запись с человеческим названием («🖥️ Proxmox — Main»)
    // открывалась в «https://🖥️ Proxmox — Main». Веб-адрес, введённый со
    // схемой, берём как есть (https://panel:8443/path), иначе достраиваем.
    final a = (acc != null && acc.addr.trim().isNotEmpty) ? acc.addr.trim() : r.target;
    final hasScheme = RegExp(r'^[a-z][a-z0-9+.\-]*://', caseSensitive: false).hasMatch(a);
    if (kind == 'code') {
      // Редактор с Remote-SSH: открываем окно, ПОДКЛЮЧЁННОЕ к серверу, —
      // папку человек выбирает уже внутри. URI vscode-remote требует
      // путь, которого мы не знаем, поэтому идём через CLI бандла: он
      // есть у всех трёх редакторов и открывает пустое удалённое окно.
      // Адрес чистим до хоста: у записи-сервера там бывает и https://….
      final host = a
          .replaceFirst(RegExp(r'^[a-z][a-z0-9+.\-]*://', caseSensitive: false), '')
          .split('/')
          .first;
      final cli = switch (app) {
        'VSCodium' => const [
            '/Applications/VSCodium.app/Contents/Resources/app/bin/codium',
            'codium'
          ],
        'Cursor' => const [
            '/Applications/Cursor.app/Contents/Resources/app/bin/cursor',
            'cursor'
          ],
        _ => const [
            '/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code',
            'code'
          ],
      };
      for (final bin in cli) {
        try {
          // SSH_AUTH_SOCK — на НАШ агент (слот 9A): Remote-SSH редактора
          // поднимает свой ssh, и без этого он не увидел бы наш ключ и
          // спросил бы пароль. Наследуем окружение и переопределяем сокет.
          // `-n` — новое окно: с уже открытым редактором запуск без него
          // молча не показывал ничего.
          await Process.start(bin, ['-n', '--remote', 'ssh-remote+$at$host'],
              mode: ProcessStartMode.detached,
              environment: {'SSH_AUTH_SOCK': plat.sshAgentSocket()});
          return true;
        } catch (_) {/* нет такого бинаря — следующий кандидат */}
      }
      return false;
    }
    if (kind == 'ssh') {
      final (host, port) = plat.sshHostPort(a);
      // Адреса нет — ssh получил бы имя записи («admin@🖥 UniFi · SSH
      // дома») и упал бы мгновенно. Говорим прямо, терминал не трогаем.
      if (host.isEmpty || !RegExp(r'^[A-Za-z0-9._:\[\]-]+$').hasMatch(host)) {
        launchProblem = tr('ssh_no_addr');
        return false;
      }
      final why = await plat.sshReach(host, port ?? 22);
      if (why != null) {
        launchProblem = why;
        return false;
      }
      // Закрытый ключ входа и «ходить через» — разовыми агентами службы.
      final cmd = await sshCommandFor(r, acc, host, port, at, digits: digits);
      if (cmd == null) return false;
      return plat.openTerminal(cmd, macTerm: regEffective('term'), prefer: regEffective('term'));
    }
    // Файлы и сетевая папка — тем же порядком и по той же причине.
    //
    // Схемы `sftp://` и `smb://` в системе обработчика ЧАСТО НЕ ИМЕЮТ
    // вовсе (проверено на этой машине: `xdg-mime query default` пусто у
    // обеих), и `xdg-open` тогда молча не делает ничего — кнопка
    // «работает», окно не открывается. А файловый менеджер эти схемы
    // понимает сам: gvfs монтирует их на лету. Значит зовём выбранный
    // менеджер напрямую, и только если его нет — отдаём системе.
    if ((kind == 'sftp' || kind == 'smb') && Platform.isLinux) {
      final url = '$kind://$at$a';
      final fm = regEffective('folder');
      for (final bin in plat.appBinaries(fm)) {
        try {
          await Process.start(bin, [url], mode: ProcessStartMode.detached);
          return true;
        } catch (_) {/* нет такого бинаря — следующий кандидат */}
      }
      return plat.openUrl(url);
    }
    final target = switch (kind) {
      'web' => hasScheme ? a : '${localAddr(a) ? 'http' : 'https'}://$a',
      'ssh' => 'ssh://$at$a',
      'sftp' => 'sftp://$at$a',
      // Схема Microsoft Remote Desktop / Windows App. Логин клиент
      // принимает параметром URI — раньше мы отдавали только адрес, и
      // человек вбивал логин руками. Пароль так передать НЕЛЬЗЯ, и это
      // не наша недоделка: в .rdp он лежит зашифрованным Windows DPAPI,
      // которого на маке нет вовсе, а класть его в аргументы команды
      // нельзя ни при каких условиях — аргументы видно в списке
      // процессов любому процессу машины. Пароль идёт буфером.
      'rdp' => 'rdp://full%20address=s:$a'
          '${user.isEmpty ? '' : '&username=s:${Uri.encodeComponent(user)}'}',
      'smb' => 'smb://$at$a',
      'vnc' => 'vnc://$at$a',
      _ => null,
    };
    if (target == null) return false;
    // На macOS можно направить URL в выбранное приложение (open -a app url);
    // на Linux открываем штатным обработчиком схемы (xdg-open).
    final builtin = app == null || app == 'Finder' || app == 'SSH' || app == 'RDP';
    if (!builtin && !Platform.isLinux) {
      final res = await Process.run('open', ['-a', app, target]);
      if (res.exitCode == 0) return true;
    }
    return plat.openUrl(target);
  }


  /// Запись Vault с ключами MTProto (my.telegram.org).
  static const tgApiRecord = 'Telegram · API MTProto';

  /// state: off | need_phone | need_code | need_password | ready | error;
  /// при ready — me: {name, username, phone_masked}.
  Future<Map<String, dynamic>> tgStatus({String? account}) =>
      client.ask({'action': 'tg_status', 'account': ?account});

  /// Все аккаунты и боты для «Связи»: {accounts: [...], bots: [...], keys}.
  Future<Map<String, dynamic>> tgAccounts() =>
      client.ask({'action': 'tg_accounts'});

  /// Завести аккаунт; есть сохранённые ключи — служба сразу ждёт номер.
  Future<Map<String, dynamic>> tgAdd(String title) =>
      client.ask({'action': 'tg_add', 'title': title},
          patience: const Duration(seconds: 30));

  Future<Map<String, dynamic>> tgRemove(String account) =>
      client.ask({'action': 'tg_remove', 'account': account},
          patience: const Duration(seconds: 45));

  Future<Map<String, dynamic>> tgStart(int apiId, String apiHash, {String? account}) =>
      client.ask({'action': 'tg_start', 'api_id': apiId, 'api_hash': apiHash, 'account': ?account},
          patience: const Duration(seconds: 30));

  /// Подключить с ключами, которые служба уже помнит (у этого аккаунта
  /// или у соседнего): без Vault и без касания.
  Future<Map<String, dynamic>> tgStartSaved({String? account}) =>
      client.ask({'action': 'tg_start', 'account': ?account},
          patience: const Duration(seconds: 30));

  /// Подключить с ключами из Vault: берём значение записи (выдача
  /// попадает в журнал, как любая другая) и передаём службе.
  Future<Map<String, dynamic>> tgStartFromVault({String? account}) async {
    VaultRecord? rec;
    for (final r in records) {
      if (r.name == tgApiRecord) rec = r;
    }
    if (rec == null) return {'ok': false, 'error': tr('tgu_no_rec')};
    final res = await reveal(rec);
    if (res['ok'] != true) return res;
    final api = parseTgApi(
        rec.username, '${rec.desc}\n${rec.note}', (res['value'] as String?) ?? '');
    if (api == null) return {'ok': false, 'error': tr('tgu_bad_rec')};
    return tgStart(api.$1, api.$2, account: account);
  }

  /// Ключи, введённые в листе подключения: отдать службе и, если записи
  /// ещё нет, сохранить её в Vault — чтобы ключи были и на другом
  /// компьютере. Сбой записи не мешает подключению: служба ключи уже
  /// запомнила для себя.
  Future<Map<String, dynamic>> tgStartManual(int apiId, String apiHash, {String? account}) async {
    final res = await tgStart(apiId, apiHash, account: account);
    if (res['ok'] == true && !records.any((r) => r.name == tgApiRecord)) {
      await addRecord(
          VaultRecord(tgApiRecord, 'web', 'norm', '$apiId', 'personal',
              const ['token'], '', 'my.telegram.org'),
          apiHash);
    }
    return res;
  }

  Future<Map<String, dynamic>> tgPhone(String phone, {String? account}) =>
      client.ask({'action': 'tg_phone', 'phone': phone, 'account': ?account},
          patience: const Duration(seconds: 45));

  Future<Map<String, dynamic>> tgCode(String code, {String? account}) =>
      client.ask({'action': 'tg_code', 'code': code, 'account': ?account},
          patience: const Duration(seconds: 45));

  Future<Map<String, dynamic>> tgPassword(String password, {String? account}) =>
      client.ask({'action': 'tg_password', 'password': password, 'account': ?account},
          patience: const Duration(seconds: 45));

  Future<Map<String, dynamic>> tgLogout({String? account}) =>
      client.ask({'action': 'tg_logout', 'account': ?account},
          patience: const Duration(seconds: 40));

  /// Чаты аккаунта или бота: {id, title, kind, unread}. Пусто — не
  /// подключён (или служба отказала: список чатов не повод для всплывашки).
  Future<List<Map<String, dynamic>>> tgChats({int limit = 100, String? account}) async {
    final r = await client.ask({'action': 'tg_chats', 'limit': limit, 'account': ?account},
        patience: const Duration(seconds: 30));
    if (r['ok'] != true) return const [];
    return [
      for (final c in (r['chats'] as List? ?? const []))
        if (c is Map<String, dynamic>) c
    ];
  }


  /// Запись Vault с токеном бота.
  static String tgBotRecord(String username) => 'Telegram · @$username';

  Future<Map<String, dynamic>> tgBotAdd(String token) async {
    final p = await client.ask({'action': 'tg_bot_probe', 'token': token},
        patience: const Duration(seconds: 30));
    if (p['ok'] != true) return p;
    final user = (p['username'] as String?) ?? '';
    final name = tgBotRecord(user);
    if (!records.any((r) => r.name == name)) {
      final add = await addRecord(
          VaultRecord(name, 'web', 'norm', '@$user', 'personal', const ['token'],
              'api.telegram.org', (p['title'] as String?) ?? ''),
          token.trim());
      if (add['ok'] != true) return add;
    }
    return client.ask({'action': 'tg_bot_add', 'record': name},
        patience: const Duration(seconds: 30));
  }

  Future<Map<String, dynamic>> tgBotRemove(String account) =>
      client.ask({'action': 'tg_bot_remove', 'account': account});


  /// Ящики из настройки службы. Пусто — и при отказе службы: список
  /// ящиков не повод для всплывашки при каждом открытии.
  Future<List<Map<String, dynamic>>> mailAccounts() async {
    final r = await client.ask({'action': 'mail_accounts'});
    if (r['ok'] != true) return const [];
    return [
      for (final a in (r['accounts'] as List? ?? const []))
        (a as Map).cast<String, dynamic>()
    ];
  }

  Future<Map<String, dynamic>> mailSave(Map<String, dynamic> account) =>
      client.ask({'action': 'mail_account_save', 'account': account},
          patience: const Duration(seconds: 5));

  Future<Map<String, dynamic>> mailDelete(String id) =>
      client.ask({'action': 'mail_account_delete', 'id': id},
          patience: const Duration(seconds: 5));

  /// Вход по IMAP и SMTP (у Exchange по EWS — один запрос) без отправки.
  /// Долго: два сервера, а у критичной записи ещё PIN и касание ключа.
  Future<Map<String, dynamic>> mailTest(String id) =>
      client.ask({'action': 'mail_test', 'id': id},
          patience: const Duration(seconds: 120));

  // ── Google: Gmail, Диск, Документы, Таблицы, Календарь ──
  //
  // Файл клиента OAuth окно читает и отдаёт службе один раз — она кладёт
  // его записью в Vault. Вход проводит служба: она слушает петлевой адрес,
  // меняет код на токены и сама кладёт refresh token в Vault. Окно видит
  // только адрес аккаунта.

  /// {clients: [...], accounts: [{email, services, filters, crit}]}.
  /// Отказ — пустые списки: список аккаунтов не повод для всплывашки.
  Future<Map<String, dynamic>> googleStatus() async {
    final r = await client.ask({'action': 'google_status'});
    if (r['ok'] != true) return {'ok': false, 'error': r['error'], 'clients': const [], 'accounts': const []};
    return r;
  }

  /// Содержимое скачанного client_secret_….json → запись Vault.
  Future<Map<String, dynamic>> googleClientAdd(String json) async {
    final r = await client.ask({'action': 'google_client_add', 'json': json},
        patience: const Duration(seconds: 60));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  /// Начать вход: {id, url} — url открыть в браузере.
  Future<Map<String, dynamic>> googleLoginStart(List<String> services, {bool crit = false, String? hint}) =>
      client.ask({'action': 'google_login_start', 'services': services, 'crit': crit, 'hint': ?hint},
          patience: const Duration(seconds: 60));

  /// Долгий опрос: {state: wait} или {state: done, email}. Критичная
  /// запись — с PIN и касанием, отсюда запас по времени.
  Future<Map<String, dynamic>> googleLoginWait(int id) async {
    final r = await client.ask({'action': 'google_login_wait', 'id': id},
        patience: const Duration(seconds: 150));
    if (r['state'] == 'done') await refreshList();
    return r;
  }

  Future<void> googleLoginCancel(int id) async {
    await client.ask({'action': 'google_login_cancel', 'id': id});
  }

  Future<Map<String, dynamic>> googleRemove(String email) async {
    final r = await client.ask({'action': 'google_remove', 'email': email},
        patience: const Duration(seconds: 60));
    if (r['ok'] == true) await refreshList();
    return r;
  }

  Future<Map<String, dynamic>> googleTest(String email) =>
      client.ask({'action': 'google_test', 'email': email}, patience: const Duration(seconds: 90));

  // ── Уборка почты: правила ящика ──
  //
  // Правила живут у ящика в настройке службы; выполняет их служба сама,
  // раз в полчаса, пока Vault открыт. Окно правит список, просит пробу
  // («сколько писем подходит сейчас») и прогон «сейчас».

  /// {rules: [...с итогом last], every_min}. Сеть не нужна.
  Future<Map<String, dynamic>> mailRules(String id) =>
      client.ask({'action': 'mail_rules', 'id': id});

  Future<Map<String, dynamic>> mailRuleSave(String id, Map<String, dynamic> rule) =>
      client.ask({'action': 'mail_rule_save', 'id': id, 'rule': rule},
          patience: const Duration(seconds: 5));

  Future<Map<String, dynamic>> mailRuleDelete(String id, String rule) =>
      client.ask({'action': 'mail_rule_delete', 'id': id, 'rule': rule},
          patience: const Duration(seconds: 5));

  /// Прогон правил: все включённые, одно ([rule]) или черновик формы
  /// ([draft] — только проба). Долго: сервер, а у критичной записи —
  /// PIN и касание ключа.
  Future<Map<String, dynamic>> mailRulesRun(String id,
          {String? rule, Map<String, dynamic>? draft, bool dryRun = false}) =>
      client.ask({
        'action': 'mail_rules_run', 'id': id,
        'rule': ?rule, 'draft': ?draft,
        'dry_run': dryRun || draft != null,
      }, patience: const Duration(seconds: 180));

  // ── Люди и «Поделиться» (волна 4) ──
  //
  // Справочник людей живёт в службе (people.json): передачу делает она,
  // и история «кому что уходило» нужна ей самой — агент тоже отправляет.

  /// {people: [...], shares: [...] новые первыми}. Отказ — пустые списки:
  /// справочник не повод для всплывашки при каждом открытии вкладки.
  Future<Map<String, dynamic>> peopleList() async {
    final r = await client.ask({'action': 'people_list'});
    if (r['ok'] != true) return {'ok': false, 'error': r['error'], 'people': const [], 'shares': const []};
    peopleSeen = r;
    _peopleAt = DateTime.now();
    return r;
  }

  /// Последний ответ `people_list` — для блока «У кого есть доступ» в
  /// карточке записи: карточке не ждать службу при каждом раскрытии.
  Map<String, dynamic> peopleSeen = const {};
  DateTime? _peopleAt;

  /// Освежить [peopleSeen], если он старше полуминуты (передачу мог
  /// сделать и агент). Только в живом окне — у тестов службы нет.
  Future<void> peopleTouch() async {
    if (_poll == null) return;
    final at = _peopleAt;
    if (at != null && DateTime.now().difference(at) < const Duration(seconds: 30)) return;
    await peopleList();
  }

  /// Завести или поправить человека. Ответ — {ok, person}.
  Future<Map<String, dynamic>> personSave(Map<String, dynamic> person) =>
      client.ask({'action': 'people_save', 'person': person});

  Future<Map<String, dynamic>> personDelete(String id) =>
      client.ask({'action': 'people_delete', 'id': id});

  // ── Волна 5B: ключи людей на серверах ──
  //
  // Выдача — открытыми ключами человека из «Людей»; вход на сервер — тем
  // же путём, что «Доступы» сервера (ключ xFloat, sudo — паролем).

  /// Где у людей есть вход: {grants: [{person, name, host, port, login}]}.
  /// Отказ — пустой список: подпись на карточке не повод для всплывашки.
  Future<Map<String, dynamic>> peopleAccess() async {
    final r = await client.ask({'action': 'people_access'});
    return r['ok'] == true ? r : {'ok': false, 'grants': const []};
  }

  /// Личный доступ человека: свой ключ на сервер [record]/[access] в
  /// аккаунт [login] (пусто — по имени) и вход в его карточку доступа.
  Future<Map<String, dynamic>> personAccessGrant(String person, String record, String access, String login) =>
      client.ask({'action': 'person_access_grant', 'person': person, 'record': record, 'access': access,
        if (login.isNotEmpty) 'login': login}, patience: const Duration(seconds: 90));

  /// Отозвать личный доступ: с сервера [record] или (пусто) со всех.
  Future<Map<String, dynamic>> personAccessRevoke(String person, {String record = ''}) =>
      client.ask({'action': 'person_access_revoke', 'person': person, if (record.isNotEmpty) 'record': record},
          patience: const Duration(seconds: 180));

  /// Выдать человеку [person] вход аккаунтом [login] (пусто — тем, кем входим).
  Future<Map<String, dynamic>> personKeyGrant(String host, String user, int port, String person,
          {String login = '', String password = '', SshAs? as_}) =>
      _askAs({'action': 'person_key_grant', 'host': host, 'user': user, 'port': port,
        'person': person, if (login.isNotEmpty) 'login': login,
        if (password.isNotEmpty) 'password': password}, as_, const Duration(seconds: 60));

  /// Отозвать у человека вход: его строки из аккаунта [login] (пусто —
  /// из всех читаемых); прочие строки остаются.
  Future<Map<String, dynamic>> personKeyRevoke(String host, String user, int port, String person,
          {String login = '', String password = '', SshAs? as_}) =>
      _askAs({'action': 'person_key_revoke', 'host': host, 'user': user, 'port': port,
        'person': person, if (login.isNotEmpty) 'login': login,
        if (password.isNotEmpty) 'password': password}, as_, const Duration(seconds: 60));

  /// Закрытый SSH-ключ входа для «Войти»: служба поднимает разовый
  /// ssh-agent с этим ключом и отдаёт сокет и открытую половину. Сам ключ
  /// в окно не приходит. Критичный вход — с PIN.
  Future<Map<String, dynamic>> sshKeyAgent(VaultRecord r, Access a, {List<int>? digits}) {
    if (digits != null && digits.isNotEmpty) {
      return _askWithDigits('ssh_key_agent', r.name, digits, extra: {'access': a.id});
    }
    return client.ask({'action': 'ssh_key_agent', 'name': r.name, 'access': a.id},
        patience: const Duration(seconds: 20));
  }

  /// Команда терминала для SSH-входа [acc] карточки [r] на [host]:[port]
  /// ([at] — «логин@» или пусто). Закрытый ключ входа — разовым агентом
  /// службы (иначе ключ YubiKey); «ходить через» — промежуточный своим
  /// ключом или ключом YubiKey. [pinFor] спрашивает PIN критичного ключа:
  /// null от него — человек отменил (тогда и [launchProblem] пуст). Не
  /// вышло — null, причина в [launchProblem].
  Future<String?> sshCommandFor(VaultRecord r, Access? acc, String host, int? port, String at,
      {List<int>? digits, Future<List<int>?> Function(VaultRecord, Access)? pinFor}) async {
    launchProblem = null;
    Future<SshKeyAgent?> agentOf(VaultRecord rr, Access a, List<int>? d) async {
      var dd = d;
      if (a.crit && (dd == null || dd.isEmpty) && pinFor != null) {
        dd = await pinFor(rr, a);
        if (dd == null) return null;
      }
      final k = await sshKeyAgent(rr, a, digits: dd);
      if (k['ok'] != true) {
        launchProblem = errOf(k);
        return null;
      }
      return SshKeyAgent('${k['sock']}', '${k['pubfile']}');
    }

    SshKeyAgent? key;
    SshHop? hop;
    if (acc != null && acc.hasKey) {
      key = await agentOf(r, acc, digits);
      if (key == null) return null;
    }
    final via = acc?.jump.trim() ?? '';
    if (via.isNotEmpty) {
      final end = sshJumpEnd(records, via);
      if (end == null) {
        launchProblem = trs('ssh_jump_none', via);
        return null;
      }
      SshKeyAgent? jk;
      final ja = end.acc;
      if (ja != null && ja.hasKey) {
        jk = await agentOf(end.rec, ja, null);
        if (jk == null) return null;
      }
      hop = SshHop(end.host, end.port, end.user, key: jk);
    }
    return sshTerminalCommand(
        agentSock: plat.sshAgentSocket(), host: host, port: port, at: at, key: key, hop: hop);
  }

  /// Отправить записи человеку: файл — каналом [fileVia], фраза —
  /// [phraseVia] ({kind: tg|mail, account, chat|to}). Фразу служба окну
  /// не отдаёт — кроме случая «файл ушёл, пароль нет» (status=file_only).
  /// PIN — когда среди записей есть критичные, как у «Показать».
  Future<Map<String, dynamic>> shareSend(List<String> names, String person,
      Map<String, dynamic> fileVia, Map<String, dynamic> phraseVia,
      {bool sameChannel = false, bool together = false, String? mode, List<int>? digits,
      Map<String, String> only = const {}, String message = ''}) {
    final base = {
      'action': 'share_send', 'names': names, 'person': person,
      // Сообщение к файлу — в письмо/сообщение С ФАЙЛОМ (служба режет до 500).
      if (message.isNotEmpty) 'message': message,
      'file_via': fileVia, 'phrase_via': phraseVia, 'same_channel': sameChannel,
      // Как отправить (tg_mail … mail_one) и «одним письмом/сообщением».
      'mode': ?mode, if (together) 'together': true,
      // «Только этот вход»: имя записи → id входа; нет — карточка целиком.
      if (only.isNotEmpty) 'accesses': only,
    };
    // Касание на каждую критичную, сеть на два канала — терпение длинное.
    const patience = Duration(seconds: 180);
    if (digits == null || digits.isEmpty) return client.ask(base, patience: patience);
    return _askJsonWithDigits(base, 'pin', digits, patience: patience);
  }

  /// Окно закрывают, пока запросы в полёте.
  ///
  /// В модели под сотню мест с `await` — опрос службы, выдача секретов,
  /// правки волта. Каждое после ожидания зовёт `notifyListeners`, и если
  /// к этому времени модель уничтожена, приходит исключение «used after
  /// being disposed». Опросы мы гасим таймерами, но запрос, уже ушедший в
  /// службу, не отменить — поэтому просто перестаём уведомлять.
  bool _dead = false;

  void _notify() {
    if (!_dead) notifyListeners();
  }

  @override
  void dispose() {
    _dead = true;
    _poll?.cancel();
    _pbPoll?.cancel();
    super.dispose();
  }
}

/// api_id и api_hash из записи «Telegram · API MTProto».
///
/// Как запись разложена, заранее не знаем: api_id бывает логином, а
/// бывает строкой в самом значении («api_id: 123…»). Хеш — 32 знака hex,
/// ищем его в значении, затем в описании; id — логин-число, иначе первое
/// число от 4 до 12 цифр вне хеша.
(int, String)? parseTgApi(String username, String extra, String secret) {
  final hex = RegExp(r'\b[0-9a-f]{32}\b');
  final low = secret.toLowerCase();
  final ext = extra.toLowerCase();
  final hash = hex.firstMatch(low)?.group(0) ?? hex.firstMatch(ext)?.group(0);
  if (hash == null) return null;
  var id = int.tryParse(username.trim());
  if (id == null) {
    final num = RegExp(r'\b[0-9]{4,12}\b');
    for (final text in [low.replaceAll(hash, ' '), ext.replaceAll(hash, ' ')]) {
      final m = num.firstMatch(text);
      if (m != null) {
        id = int.parse(m.group(0)!);
        break;
      }
    }
  }
  if (id == null || id <= 0) return null;
  return (id, hash);
}

/// Конфликт синка: запись и источник другой версии.
class SyncConflict {
  final String name;
  final String from;
  /// Когда правили версию здесь и там (unix-секунды; 0 — неизвестно).
  final int hereAt, thereAt;
  /// Чем отличаются: (что, здесь, там). Секретов нет — «есть / пусто».
  final List<(String, String, String)> diff;
  const SyncConflict(this.name, this.from,
      {this.hereAt = 0, this.thereAt = 0, this.diff = const []});

  /// Короткое имя «там» для заголовка столбца: «git», «ключ 2594…».
  String get thereShort => switch (_kind) {
        'key' => trs('cf_col_key', _who),
        'rt' => trs('cf_col_rt', _who),
        'file' => tr('cf_col_file'),
        _ => 'git',
      };

  String get _kind => from.contains(':') ? from.substring(0, from.indexOf(':')) : from;
  String get _who => from.contains(':') ? from.substring(from.indexOf(':') + 1) : '';

  /// Строка под именем: откуда другая версия.
  String get source => switch (_kind) {
        'key' => trs('cf_from_key', _who),
        'rt' => trs('cf_from_rt', _who),
        'file' => _who.isEmpty ? tr('cf_from_file') : trs('cf_from_file_h', _who),
        _ => _who.isEmpty ? tr('cf_from_git') : trs('cf_from_git_h', _who),
      };

  /// Кнопка «взять другую»: называет место, а не «чужой».
  String get takeLabel => switch (_kind) {
        'key' => trs('cf_take_key', _who),
        'rt' => trs('cf_take_rt', _who),
        'file' => tr('cf_take_file'),
        _ => tr('cf_take_git'),
      };
}
