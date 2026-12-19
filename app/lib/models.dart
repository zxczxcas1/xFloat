// Состояние демона и метаданные записей. Секретов здесь нет: значения
// живут в демоне; показ — явная операция с TTL, копирует сам демон.


import 'dart:io';
import 'platform.dart' as plat;
import 'i18n.dart';

/// `rejected` — демон жив, но белый список клиентов нас не пускает:
/// чинится не установкой службы, а снятием строгого режима.
enum Gate { daemonDown, rejected, noKey, locked, unlocked }

class DaemonStatus {
  final Gate gate;
  final int records;
  final String? serial;
  final String? fw;
  final bool factory; // заводские PIN/mgmt — нужен мастер
  final bool recovery; // есть получатель-фраза
  /// Когда перевыпускали ключи после потери ключа. 0 — потерь не было.
  final int incidentAt;
  /// Сколько записей с секретом НЕ менялось после инцидента: ровно они
  /// лежали в снимке на утраченном ключе и подлежат смене на сервисах.
  final int unrotated;
  /// Сколько считывателей видно. Меняется, когда ключ вставили или
  /// вынули, — по нему ворота понимают, что пора пересчитать, какой ключ
  /// теперь в деле. Серийники спрашивать на каждый опрос дорого.
  final int readers;
  /// Жива ли проверка PIN в соединении с картой. Vault может быть открыт
  /// (он в памяти), а соединение при этом уже забрал чужой процесс — и
  /// тогда всё, что идёт к карте, откажет: подпись SSH, показ критичной
  /// записи, запись в Vault. Демон отвечает на это НАСТОЯЩЕЙ пробой, а не
  /// памятью, — иначе признак «открыто» переживал бы соединение.
  final bool cardReady;
  /// Чем работаем: 'yubikey' или 'rutoken'. От этого зависят слова на
  /// экране («ключ» или «токен»), какие мастера предлагать и что считать
  /// «железка в порту»: в портах может стоять и то и другое.
  final String device;
  /// Сколько железок каждого вида воткнуто. Нужно, чтобы предложить
  /// переключиться, когда рабочей нет, а другая на месте.
  final int yubikeys, rutokens;
  /// Чем доказывается присутствие человека на критичной записи:
  /// касание железки или второй канал. Ни того ни другого — критичный
  /// уровень держится на одном PIN, и это надо говорить вслух.
  ///
  /// `touch` — есть ли кнопка у ПОРОДЫ железки, `touchOn` — включена ли
  /// она политикой слота (null — неизвестно). Выключенная кнопка даёт ту
  /// же дыру, что её отсутствие, поэтому вывод не считаем сами: `proof`
  /// приходит от службы, у которой ответ один на все проверки.
  final bool touch, secondChannel;
  /// Заведён ли код присутствия (тот, что показывает аутентификатор).
  /// На замке всегда false: секрет лежит в Vault, а Vault закрыт.
  final bool totp;
  final bool? touchOn;
  /// 'touch' | 'channel' | 'totp' | 'none' — чем доказано присутствие.
  /// Пусто — служба не знает (Vault заперт), и это НЕ то же, что 'none'.
  final String proof;
  bool get presenceDegraded => proof == 'none';
  /// Чем закрыт ключ Vault на рабочей железке и её ли это потолок.
  /// Пусто — Vault нет или железка недоступна.
  final String? wrapCurve, wrapCeiling;
  final int wrapBits;
  final bool wrapAtCeiling;
  /// Синхронизация через git: настроена ли и что в ней сломано.
  /// `syncError` != null — синк не входит (токен-запись пропала, сеть,
  /// репозиторий), и об этом надо говорить пунктом с действием, а не
  /// крутить молча: тихий отказ по кругу снаружи неотличим от вечной
  /// загрузки.
  final bool syncOn;
  final String? syncError;
  /// Когда синк прошёл последний раз (секунды эпохи, 0 — не было) и
  /// сколько секунд висят неотправленные правки (0 — всё ушло). Для
  /// строки в меню трея и отметки на замке (п. 25).
  final int syncOkAt;
  final int syncUnsentSecs;
  /// Отказали НАМ, и путь наш прежний — сменился только отпечаток.
  /// Значит это не вторжение, а наше же обновление, и сказать об этом
  /// важнее выхода: без этого отказ читается как взлом.
  final bool updatedBuild;
  const DaemonStatus(this.gate,
      {this.records = 0, this.serial, this.fw, this.factory = false,
       this.recovery = false, this.incidentAt = 0, this.unrotated = 0,
       this.readers = 0, this.cardReady = true, this.device = 'yubikey',
       this.yubikeys = 0, this.rutokens = 0,
       this.touch = true, this.secondChannel = false, this.totp = false,
       this.touchOn, this.proof = '',
       this.wrapCurve, this.wrapCeiling, this.wrapBits = 0,
       this.wrapAtCeiling = true, this.syncOn = false, this.syncError,
       this.syncOkAt = 0, this.syncUnsentSecs = 0,
       this.updatedBuild = false});

  bool get isToken => device == 'rutoken';
  /// Рабочей железки нет, но в порту стоит другая порода — ворота
  /// обязаны предложить работать ею: настройки за замком, и без кнопки
  /// человек, сменивший «Чем работаем», заперт снаружи.
  bool get otherDeviceInPort => isToken ? yubikeys > 0 : rutokens > 0;
  String get noun => isToken ? tr('noun_token') : tr('noun_key');
  /// То же с прописной — для начала фразы.
  String get nounCap => isToken ? tr('noun_token_cap') : tr('noun_key_cap');

  static DaemonStatus from(Map<String, dynamic> r) {
    if (r['daemon'] == 'rejected') {
      // Служба присылает пару только про того, кому отказала, — значит
      // сам факт её наличия и есть ответ «это ваше обновление».
      final pairs = r['renewed'] as List?;
      return DaemonStatus(Gate.rejected,
          updatedBuild: pairs != null && pairs.isNotEmpty);
    }
    if (r['daemon'] == 'down') return const DaemonStatus(Gate.daemonDown);
    final present = r['present'] != false;
    if (r['state'] == 'unlocked') {
      return DaemonStatus(Gate.unlocked,
          records: (r['records'] as num?)?.toInt() ?? 0,
          serial: r['serial'] as String?,
          fw: r['fw'] as String?,
          factory: r['factory'] == true,
          recovery: r['recovery'] == true,
          incidentAt: (r['incident_at'] as num?)?.toInt() ?? 0,
          unrotated: (r['unrotated'] as num?)?.toInt() ?? 0,
          readers: (r['readers'] as num?)?.toInt() ?? 0,
          cardReady: r['ssh'] != false,
          device: r['device'] as String? ?? 'yubikey',
          yubikeys: _port(r, 'yubikeys'),
          rutokens: _port(r, 'rutokens'),
          touch: _presence(r, 'touch', true),
          touchOn: _touchOn(r),
          proof: _proof(r),
          secondChannel: _presence(r, 'second_channel', false),
          totp: _presence(r, 'totp', false),
          wrapCurve: _wrapStr(r, 'curve'),
          wrapCeiling: _wrapStr(r, 'ceiling'),
          wrapBits: _wrapInt(r, 'bits'),
          wrapAtCeiling: _wrapBool(r, 'at_ceiling'),
          syncOn: _syncOn(r),
          syncError: _syncErr(r),
          syncOkAt: _syncInt(r, 'ok_at'),
          syncUnsentSecs: _syncInt(r, 'unsent_secs'));
    }
    return DaemonStatus(present ? Gate.locked : Gate.noKey,
        readers: (r['readers'] as num?)?.toInt() ?? 0,
        device: r['device'] as String? ?? 'yubikey',
        yubikeys: _port(r, 'yubikeys'),
        rutokens: _port(r, 'rutokens'),
        touch: _presence(r, 'touch', true),
        touchOn: _touchOn(r),
        proof: _proof(r),
        secondChannel: _presence(r, 'second_channel', false),
        totp: _presence(r, 'totp', false),
        wrapCurve: _wrapStr(r, 'curve'),
        wrapCeiling: _wrapStr(r, 'ceiling'),
        wrapBits: _wrapInt(r, 'bits'),
        wrapAtCeiling: _wrapBool(r, 'at_ceiling'),
        syncOn: _syncOn(r),
        syncError: _syncErr(r),
        syncOkAt: _syncInt(r, 'ok_at'),
        syncUnsentSecs: _syncInt(r, 'unsent_secs'));
  }

  static bool _syncOn(Map<String, dynamic> r) {
    final sc = r['sync'];
    return sc is Map && sc['on'] == true;
  }

  static int _syncInt(Map<String, dynamic> r, String k) {
    final sc = r['sync'];
    return sc is Map ? (sc[k] as num?)?.toInt() ?? 0 : 0;
  }

  /// Неотправленное висит дольше 10 минут — повод для отметки на замке.
  bool get syncStale => syncOn && syncUnsentSecs > 600;

  static String? _syncErr(Map<String, dynamic> r) {
    final sc = r['sync'];
    return sc is Map ? sc['error'] as String? : null;
  }

  static bool _presence(Map<String, dynamic> r, String key, bool fallback) {
    final p = r['presence'];
    if (p is Map) return p[key] as bool? ?? fallback;
    return fallback;
  }

  /// null значит «спросить не удалось» и это НЕ то же самое, что «нет»:
  /// на замке политику слота читать нечем, и рисовать там тревогу —
  /// пугать на ровном месте.
  static bool? _touchOn(Map<String, dynamic> r) {
    final p = r['presence'];
    return p is Map ? p['touch_on'] as bool? : null;
  }

  /// Пусто — служба НЕ ЗНАЕТ, а не «нечем». На запертом Vault политику
  /// слота читать нечем, и поля в ответе нет вовсе. Прежде мы подставляли
  /// сюда 'touch' — то есть выдумывали ответ за службу.
  static String _proof(Map<String, dynamic> r) {
    final p = r['presence'];
    final v = p is Map ? p['proof'] as String? : null;
    return v ?? '';
  }

  static String? _wrapStr(Map<String, dynamic> r, String k) {
    final w = r['wrap'];
    return w is Map ? w[k] as String? : null;
  }

  static int _wrapInt(Map<String, dynamic> r, String k) {
    final w = r['wrap'];
    return w is Map ? (w[k] as num?)?.toInt() ?? 0 : 0;
  }

  static bool _wrapBool(Map<String, dynamic> r, String k) {
    final w = r['wrap'];
    // По умолчанию «на потолке»: пока не знаем — не пугаем.
    return w is Map ? w[k] as bool? ?? true : true;
  }

  static int _port(Map<String, dynamic> r, String key) {
    final p = r['ports'];
    if (p is Map) return (p[key] as num?)?.toInt() ?? 0;
    return 0;
  }

  @override
  bool operator ==(Object other) =>
      other is DaemonStatus &&
      other.gate == gate &&
      other.records == records &&
      other.serial == serial &&
      other.factory == factory &&
      // recovery и incidentAt участвуют в сравнении намеренно: без них
      // заведение фразы или перевыпуск ключей не двигали статус, и
      // интерфейс не узнавал о них до следующей посторонней правки —
      // кнопка «Проверить фразу» просто не появлялась.
      other.cardReady == cardReady &&
      other.recovery == recovery &&
      other.incidentAt == incidentAt &&
      other.unrotated == unrotated &&
      // readers сравниваем намеренно: вставили второй ключ или вынули
      // первый — статус обязан измениться, иначе ворота не пересчитают,
      // какой ключ теперь в деле, и покажут серийник вынутого.
      other.readers == readers &&
      // Железку и портовый расклад сравниваем намеренно: переключение
      // рабочего устройства меняет весь экран, а «воткнули токен рядом»
      // — повод предложить переключиться.
      other.device == device &&
      other.yubikeys == yubikeys &&
      other.rutokens == rutokens &&
      other.touch == touch &&
      other.touchOn == touchOn &&
      other.proof == proof &&
      other.secondChannel == secondChannel &&
      // Код присутствия сравниваем намеренно: без этого строка настроек
      // осталась бы «не заведён» до следующей посторонней правки, и
      // кнопка звала бы завести уже заведённое.
      other.totp == totp &&
      // Усиление обёртки меняет экран — без сравнения кнопка не исчезла
      // бы после нажатия.
      other.wrapCurve == wrapCurve &&
      other.wrapAtCeiling == wrapAtCeiling &&
      // Синк: время и «не ушло» меняют меню трея и отметку на замке.
      other.syncOn == syncOn &&
      other.syncOkAt == syncOkAt &&
      (other.syncUnsentSecs > 0) == (syncUnsentSecs > 0) &&
      other.syncStale == syncStale;
  @override
  int get hashCode =>
      Object.hash(gate, records, serial, factory, recovery, incidentAt,
          unrotated, readers, cardReady, device, yubikeys, rutokens,
          touch, touchOn, proof, secondChannel, totp, wrapCurve, wrapAtCeiling,
          Object.hash(syncOn, syncOkAt, syncStale));
}

/// Один ДОСТУП карточки (v2): свой метод, логин и УРОВЕНЬ. Секрет/семя/
/// ключ сюда не приезжают — только метаданные и признаки, как у полей
/// записи. Карточка (`VaultRecord`) в v2 держит список таких доступов.
class Access {
  final String id, kind, username, tier;
  /// Адрес ИМЕННО этого доступа. Пусто — берём адрес карточки: так ведут
  /// себя все доступы, заведённые до появления поля.
  ///
  /// Нужен там, где на одном хосте живут разные входы: Plesk на :8443,
  /// веб-морда на :443, SSH на :22. Адрес у них разный, а карточка одна.
  final String addr;
  final List<String> auth;
  final int changed;
  final bool hasTotp, hasPasskey, hasFile;
  /// Идёт смена пароля: новый на месте, прежний ещё хранится рядом.
  final bool pending;
  /// Назначение входа словами («сервер сборки»).
  final String label;
  /// Пароль сохранён (по данным службы; значения нет).
  final bool isSet;
  /// «Ходить через»: имя карточки промежуточного хоста. Пусто — напрямую.
  final String jump;
  // Волна 5A: сроки и «где используется».
  /// «Сменить до», unix-секунды; 0 — срока нет.
  final int changeBy;
  /// Политика «менять каждые N дней»; 0 — нет.
  final int rotateDays;
  /// Ближайший срок по расчёту службы (разовый или по политике); 0 — нет.
  /// Правило одно — в службе (pwlife.rs), окно его не повторяет.
  final int dueAt;
  /// Где ещё лежит этот пароль: конфиги, службы. Нужно при смене.
  final List<String> usedIn;
  /// Отпечаток закрытого SSH-ключа входа (SHA256:…); пусто — ключа нет.
  /// Сам ключ в окно не приходит никогда.
  final String keyFp;
  /// Проверка токена «жив ли» (служба, tokcheck.rs): известен ли сервис
  /// и последний вердикт — 'ok' / 'dead' / 'unknown'; пусто — не проверяли.
  final bool checkable;
  final String checkState, checkNote;
  final int checkAt;
  const Access(this.id, this.kind, this.username, this.tier, this.auth,
      {this.addr = '',
      this.checkable = false,
      this.checkState = '',
      this.checkNote = '',
      this.checkAt = 0,
      this.jump = '',
      this.keyFp = '',
      this.changeBy = 0,
      this.rotateDays = 0,
      this.dueAt = 0,
      this.usedIn = const [],
      this.changed = 0,
      this.hasTotp = false,
      this.hasPasskey = false,
      this.hasFile = false,
      this.pending = false,
      this.label = '',
      this.isSet = false});

  static Access from(Map<String, dynamic> a) => Access(
        a['id'] as String? ?? '',
        a['kind'] as String? ?? 'web',
        a['username'] as String? ?? '',
        a['tier'] as String? ?? 'norm',
        [for (final x in (a['auth'] as List? ?? const [])) x.toString()],
        addr: a['addr'] as String? ?? '',
        changed: (a['changed'] as num?)?.toInt() ?? 0,
        hasTotp: a['totp'] == true,
        hasPasskey: a['passkey'] == true,
        hasFile: a['file'] == true,
        pending: a['pending'] == true,
        label: a['label'] as String? ?? '',
        isSet: a['set'] == true,
        jump: a['jump'] as String? ?? '',
        changeBy: (a['change_by'] as num?)?.toInt() ?? 0,
        rotateDays: (a['rotate_days'] as num?)?.toInt() ?? 0,
        dueAt: (a['due_at'] as num?)?.toInt() ?? 0,
        usedIn: [for (final x in (a['used_in'] as List? ?? const [])) x.toString()],
        keyFp: a['sshkey'] as String? ?? '',
        checkable: a['checkable'] == true,
        checkState: (a['check'] as Map?)?['state'] as String? ?? '',
        checkNote: (a['check'] as Map?)?['note'] as String? ?? '',
        checkAt: ((a['check'] as Map?)?['at'] as num?)?.toInt() ?? 0,
      );

  /// Срок смены прошёл или близко (`kDueSoonDays`).
  bool get dueSoon => dueAt > 0 && dueAt <= nowSecs() + kDueSoonDays * 86400;
  bool get overdue => dueAt > 0 && dueAt <= nowSecs();

  /// Вход вида «Токен». Его «сменить до» — срок действия, который
  /// назначил сервис: то же поле `change_by`, другие слова («истекает»).
  bool get isToken => kind == 'token';

  /// Срок токена словами: «истекает через 10 дней», «истёк»; пусто —
  /// срока нет. Дни — календарные: срок хранится полднем UTC (см. `dueIn`).
  String get expWords => tokExpWords(changeBy);

  /// Токен истекает в пределах `kDueSoonDays` или уже истёк — для трея и
  /// цвета строки во вкладке API. Только разовый срок, как у службы
  /// (`pwlife::tokens_due`).
  bool get expSoon => isToken && tokExpSoon(changeBy);

  bool get crit => tier == 'crit';
  bool get hasKey => keyFp.isNotEmpty;
  bool get hasPass => auth.contains('pass');
  bool get hasCode => hasTotp || auth.contains('totp');
}

class VaultRecord {
  final String name, category, tier, username, desc;
  /// Адрес для кнопок «Открыть»: хост или URL. Отделён от имени, чтобы
  /// имя было свободным названием. Пусто — открываем по имени, как раньше.
  final String addr;
  final String note;
  final String? tag;
  final List<String> auth;
  final int changed; // unix-секунды последней смены секрета; 0 — неизвестно
  /// Смена токена в процессе: новый вставлен, старый ещё не закопан.
  final bool pending;
  /// У записи есть файл-секрет (.p12 ЭЦП) — выдаётся по PIN и касанию.
  final bool hasFile;
  /// Когда записью пользовались в последний раз, unix-секунды; 0 — не
  /// пользовались. Считается демоном по журналу выдач — отдельного
  /// счётчика нет, чтобы не заводить второе место правды.
  final int used;
  /// Служебная запись: на неё ссылается конфиг (токен синка, бота,
  /// обновлений, авторизация Claude). В списке уходит в свою группу.
  final bool service;
  /// Заведено ли у записи семя 2FA. Само семя сюда НЕ приезжает никогда —
  /// служба отдаёт только признак: интерфейсу довольно знать, показывать
  /// ли «Код 2FA», а семя ему не нужно ни для чего.
  final bool hasTotp;
  /// Пасскей-слот карточки: как totp — только признак, ключ не приезжает.
  final bool hasPasskey;
  /// v2: доступы карточки (веб/ssh/rdp/…), у каждого свой логин/уровень.
  /// Пусто — запись ещё плоская (v1).
  final List<Access> creds;
  /// id основного доступа: что заполнять/показывать по умолчанию.
  final String primary;
  const VaultRecord(this.name, this.category, this.tier, this.username,
      this.tag, this.auth,
      [this.addr = '',
      this.desc = '',
      this.note = '',
      this.changed = 0,
      this.pending = false,
      this.hasFile = false,
      this.used = 0,
      this.service = false,
      this.hasTotp = false,
      this.hasPasskey = false,
      this.creds = const [],
      this.primary = '',
      this.verified = 0,
      this.isSet = false]);

  /// Пароль плоской записи сохранён (по данным службы).
  final bool isSet;

  final int verified;

  /// Проверка свежая — не старше 90 дней.
  bool get verifiedFresh =>
      verified > 0 &&
      DateTime.now().millisecondsSinceEpoch ~/ 1000 - verified < 90 * 86400;

  static VaultRecord from(Map<String, dynamic> r) => VaultRecord(
        r['name'] as String? ?? '',
        r['category'] as String? ?? '',
        r['tier'] as String? ?? 'norm',
        r['username'] as String? ?? '',
        r['tag'] as String?,
        [for (final a in (r['auth'] as List? ?? const [])) a.toString()],
        r['addr'] as String? ?? '',
        r['desc'] as String? ?? '',
        r['note'] as String? ?? '',
        (r['changed'] as num?)?.toInt() ?? 0,
        r['pending'] == true,
        r['file'] == true,
        (r['used'] as num?)?.toInt() ?? 0,
        r['service'] == true,
        r['totp'] == true,
        r['passkey'] == true,
        [
          for (final c in (r['creds'] as List? ?? const []))
            Access.from(c as Map<String, dynamic>)
        ],
        r['primary'] as String? ?? '',
        (r['verified'] as num?)?.toInt() ?? 0,
        r['set'] == true,
      );

  /// Куда ведёт «Открыть»: адрес, если задан; иначе имя (старые записи).
  String get target => addr.trim().isEmpty ? name : addr.trim();
  bool get crit => tier == 'crit';
  bool get hasPass => auth.contains('pass');
  /// Показывать ли «Код 2FA». Два случая: у записи заведено семя своим
  /// полем — или это старая запись, где семенем служит сам секрет и
  /// способ входа отмечен вручную.
  bool get hasCode => hasTotp || auth.contains('totp');
  bool get hasToken => auth.contains('token');
  /// Прежний вид пасскея: отдельная запись, SoftKey в секрете. Читается
  /// по-прежнему; баннер миграции считает такие записи.
  bool get legacyPasskey => auth.contains('passkey_soft');

  /// v2-карточка: есть доступы. Пусто — старая плоская запись (v1).
  bool get multi => creds.isNotEmpty;

  /// Хоть одному входу пора сменить пароль (срок прошёл или близко).
  bool get dueSoon => creds.any((a) => a.dueSoon);

  /// Ближайший срок смены среди входов; 0 — сроков нет.
  int get dueAt => creds.map((a) => a.dueAt).where((d) => d > 0).fold(0, (m, d) => m == 0 || d < m ? d : m);

  /// Основной доступ карточки: по `primary`, иначе первый. `null` — плоская
  /// запись (доступов нет).
  Access? get primaryAccess {
    if (creds.isEmpty) return null;
    for (final a in creds) {
      if (a.id == primary) return a;
    }
    return creds.first;
  }
}

const authKinds = ['pass', 'ssh', 'totp', 'passkey', 'fido', 'token', 'cert'];

/// «Пора сменить»: срок прошёл или наступит в эти дни. Тот же порог у
/// службы (`pwlife::DUE_SOON_DAYS`) — агент и окно говорят об одном.
const kDueSoonDays = 14;

int nowSecs() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

String dmy(int secs) {
  final d = DateTime.fromMillisecondsSinceEpoch(secs * 1000);
  String p(int v) => v.toString().padLeft(2, '0');
  return '${p(d.day)}.${p(d.month)}.${d.year}';
}

/// Срок токена словами: «истекает через 10 дней», «истекает сегодня»,
/// «истёк»; пусто — срока нет. Дни календарные: срок хранится полднем UTC.
/// [short] — без «истекает»: «через 10 дней» рядом с подписью «Истекает».
String tokExpWords(int at, {bool short = false}) {
  if (at <= 0) return '';
  if (at <= nowSecs()) return tr('tok_expired');
  final d = DateTime.fromMillisecondsSinceEpoch(at * 1000, isUtc: true);
  final now = DateTime.now();
  final n = DateTime.utc(d.year, d.month, d.day)
      .difference(DateTime.utc(now.year, now.month, now.day))
      .inDays;
  if (n <= 0) return tr('tok_exp_today');
  return trs(short ? 'f_due_in' : 'tok_exp_in', '$n ${pluralKey(n, 'day2')}');
}

/// Срок в пределах `kDueSoonDays` или уже прошёл.
bool tokExpSoon(int at) => at > 0 && at <= nowSecs() + kDueSoonDays * 86400;

/// Срок «через N дней» — полднем UTC, как хранит служба (`parse_date`):
/// тот же день в любом поясе.
int dueIn(int days) {
  final d = DateTime.now().add(Duration(days: days));
  return DateTime.utc(d.year, d.month, d.day, 12).millisecondsSinceEpoch ~/ 1000;
}

/// Выбранная в календаре дата → секунды полднем UTC.
int dueOn(DateTime d) => DateTime.utc(d.year, d.month, d.day, 12).millisecondsSinceEpoch ~/ 1000;

// ── справочники интерфейса: категории, теги, способы входа ──────────────
// Оттенки и имена — из прототипа. Категории и теги станут редактируемыми,
// когда у демона появятся действия записи; пока читаем как есть.

class CatMeta {
  double h;
  String name;
  CatMeta(this.h, this.name);
  Map<String, dynamic> toJson() => {'h': h, 'n': name};
  static CatMeta fromJson(Map<String, dynamic> j) =>
      CatMeta((j['h'] as num).toDouble(), j['n'] as String);
}

/// Редактируемые справочники оформления. Записи демона ссылаются на них
/// по id; сами имена и цвета — вещь интерфейса и живут в настройках.
Map<String, CatMeta> catStore = defaultCats();
Map<String, CatMeta> tagStore = defaultTags();

Map<String, CatMeta> defaultCats() => {
      'web': CatMeta(205, tr('cat_web')),
      'srv': CatMeta(152, tr('cat_srv')),
      'net': CatMeta(268, tr('cat_net')),
      'mail': CatMeta(22, tr('cat_mail')),
      'db': CatMeta(330, tr('cat_db')),
      'biz': CatMeta(48, tr('cat_biz')),
    };
Map<String, CatMeta> defaultTags() => {
      'work': CatMeta(205, tr('tag_work')),
      'personal': CatMeta(282, tr('tag_personal')),
      'prod': CatMeta(2, tr('tag_prod')),
      'infra': CatMeta(44, tr('tag_infra')),
      'office': CatMeta(156, tr('tag_office')),
      'code': CatMeta(192, tr('tag_code')),
      'money': CatMeta(330, tr('tag_money')),
    };

CatMeta catMeta(String id) => catStore[id] ?? CatMeta(0, id);

bool localAddr(String addr) {
  final h = addr
      .replaceFirst(RegExp(r'^[a-z][a-z0-9+.\-]*://', caseSensitive: false), '')
      .split('/')
      .first
      .split('@')
      .last
      .split(':')
      .first
      .toLowerCase();
  if (h == 'localhost' || h == '::1' || h.endsWith('.local') || !h.contains('.')) {
    return true;
  }
  return RegExp(r'^127\.').hasMatch(h) ||
      RegExp(r'^10\.').hasMatch(h) ||
      RegExp(r'^192\.168\.').hasMatch(h) ||
      RegExp(r'^172\.(1[6-9]|2\d|3[01])\.').hasMatch(h);
}

String presenceHint(DaemonStatus st) => switch (st.proof) {
      'touch' => tr('pin_touch'),
      'channel' => tr('pin_channel'),
      'totp' => tr('pin_totp'),
      _ => st.touch ? tr('pin_touch') : tr('pin_only'),
    };

(List<VaultRecord>, List<VaultRecord>) splitService(List<VaultRecord> list) => (
      [for (final r in list) if (!r.service) r],
      [for (final r in list) if (r.service) r],
    );

List<String> groupIdsFor(Iterable<VaultRecord> list) {
  final known = catStore.keys.toSet();
  final alien = <String>{for (final r in list) if (!known.contains(r.category)) r.category};
  return [...catStore.keys, ...alien];
}


/// Цепочки кандидатов на тип канала: (иконка, ключ имени, приложения).
/// Порядок в цепочке — приоритет по умолчанию, пока выбор не сделан.
///
/// Списки были СПЛОШЬ маковые: iTerm, Finder, Royal TSX, ForkLift. На
/// Linux человек открывал «Чем открывать» и видел перечёркнутым почти
/// всё — раздел встречал его пустым, хотя нужные программы у него
/// стоят, просто зовутся иначе. Добавить своё можно было и раньше, но
/// начинать знакомство с пустого списка — не то же самое, что выбрать
/// из готового.
const regRows = [
  ('term', 'reg_term', ['iTerm', 'Terminal', 'Warp']),
  ('monitor', 'reg_rdp', ['Microsoft Remote Desktop', 'Windows App', 'Royal TSX']),
  ('folder', 'reg_files', ['Finder', 'Cyberduck', 'ForkLift']),
  ('router', 'reg_mikrotik', ['Winbox', 'SSH']),
  ('db', 'reg_1c', ['1C Thin Client', 'RDP']),
  ('pencil', 'reg_code', ['Visual Studio Code', 'VSCodium', 'Cursor']),
  ('doc', 'reg_sign', ['NCALayer']),
];

/// То же для Linux: имена, под которыми программы там и стоят.
///
/// Приписываются К концу маковой цепочки, а не заменяют её: список
/// «установленных» считается по диску, и лишние имена просто окажутся
/// перечёркнутыми — зато человек, поставивший что-то из макового списка
/// через Wine или Flatpak, своего выбора не потеряет.
const regRowsLinux = {
  'term': [
    'Ptyxis', 'GNOME Terminal', 'Konsole', 'Alacritty', 'Kitty', 'Tilix',
    'Ghostty', 'WezTerm', 'Foot', 'XTerm',
  ],
  'monitor': ['Remmina', 'FreeRDP'],
  'folder': ['Nautilus', 'Dolphin', 'Nemo', 'Thunar'],
  'router': ['SSH'],
  'db': ['RDP'],
  // Редактор и NCALayer НЕ дублируем: человеческие названия уже стоят в
  // общей цепочке выше («Visual Studio Code», «NCALayer»), а находить их
  // на диске умеет `_probes` в platform.dart. Прежде здесь лежало «Code»
  // — имя бинаря, — и одно приложение показывалось двумя строками: живой
  // «Code» и перечёркнутый «Visual Studio Code» рядом.
};

Map<String, String> regChoice = {};

/// Выключенные строки: их кнопки в лаунчере не показываются.
Set<String> regOff = {};

Map<String, List<String>> regExtra = {};

/// Полная цепочка строки: встроенные + добавленные вручную.
List<String> regChain(String row) {
  final builtin = regRows
      .firstWhere((r) => r.$1 == row, orElse: () => ('', '', <String>[]))
      .$3;
  // На Linux свои кандидаты идут ПЕРВЫМИ: цепочка задаёт и приоритет по
  // умолчанию, и там верхним должно стоять то, что на этой машине
  // действительно бывает.
  final own = Platform.isLinux ? (regRowsLinux[row] ?? const <String>[]) : const <String>[];
  // Найденное на машине — впереди всех перечней. Программа объявляет себя
  // категорией freedesktop сама, и спросить систему честнее, чем держать
  // в коде список того, «что бывает»: он устаревает молча (Ptyxis год
  // был штатным терминалом Fedora, а строка стояла перечёркнутой).
  final scanned = plat.scanRole(row);
  final seen = <String>{};
  return [
    for (final a in [...scanned, ...own, ...builtin, ...?regExtra[row]])
      if (seen.add(a)) a
  ];
}

/// «Установлено» — настоящая проверка по диску, не флаг в настройках.
/// Finder и SSH — не приложения, а встроенные способы, они есть всегда.
bool regInstalled(String app) {
  // SSH и RDP — не программы, а СПОСОБЫ: они есть всегда и везде.
  if (app == 'SSH' || app == 'RDP') return true;
  // Finder тоже встроенный, но только на маке. На Linux он показывался
  // живым наравне с Nautilus — предлагали открыть папку в программе,
  // которой на машине нет и быть не может.
  if (app == 'Finder') return Platform.isMacOS;
  return plat.appInstalled(app);
}

/// Чем открывать канал: явный выбор, если он жив, иначе первое
/// установленное из цепочки. null — нечем (или строка выключена).
String? regEffective(String row) {
  if (regOff.contains(row)) return null;
  final chosen = regChoice[row];
  if (chosen != null && regInstalled(chosen)) return chosen;
  for (final a in regChain(row)) {
    if (regInstalled(a)) return a;
  }
  return null;
}

/// Какая строка реестра отвечает за вид запуска лаунчера.
String? regRowFor(String kind) => switch (kind) {
      'ssh' => 'term',
      'sftp' || 'smb' => 'folder',
      'rdp' || 'vnc' => 'monitor',
      'winbox' => 'router',
      'code' => 'pencil',
      _ => null,
    };

/// Показывать ли кнопку запуска этого вида: строка не выключена.
bool regShown(String kind) {
  final row = regRowFor(kind);
  return row == null || !regOff.contains(row);
}



/// Свежесть резервного ключа: когда его последний раз сводили с Vault
/// и не отстал ли он от текущего состояния. Резерв, о котором демон
/// ничего не помнит, показывается как «неизвестно» (synced == 0), а не
/// как свежий: неизвестное состояние — не то же самое, что хорошее.
/// Ключ, воткнутый прямо сейчас.
/// Токен в порту — всё, что демон знает о железке одним ответом.
///
/// Спрашивать это пятью запросами нельзя: каждый лез бы к карте, а
/// лишние походы к ней стоят проверенного PIN (см. backup.rs).
class CardInPort {
  final String serial;
  final String fw;
  final bool hasVault;
  /// Этим ключом открыт Vault прямо сейчас.
  final bool current;
  /// Сколько попыток PIN осталось. null — не спрашивали: у ключа с
  /// открытой сессией такой запрос сбросил бы проверку PIN.
  final int? pinRetries;
  /// Коды ещё заводские? null — не знаем.
  final bool? factory;
  /// Что в слотах. null — не спрашивали.
  final bool? slotVault;
  final bool? slotSsh;
  /// Когда резерв сводили с Vault, и не отстал ли он.
  final int synced;
  final bool stale;
  /// Порода железки: 'yubikey' или 'rutoken'. Vault у них устроено
  /// одинаково, а вот слоты PIV, PUK и счётчик попыток есть только у
  /// ключа — и показывать их у токена было бы выдумкой.
  final String device;
  /// Модель — только у токена («Rutoken ECP»). У ключа роль модели
  /// играет прошивка.
  final String model;
  /// Память токена, байты. У ключа объектов PIV фиксированное число, и
  /// свободного места он не сообщает вовсе.
  final int memFree, memTotal;
  /// Чем закрыт ключ Vault на ЭТОЙ железке и её ли это потолок.
  final String? curve;
  final int bits;
  final bool atCeiling;
  const CardInPort({
    required this.serial,
    this.fw = '',
    required this.hasVault,
    this.current = false,
    this.pinRetries,
    this.factory,
    this.slotVault,
    this.slotSsh,
    this.synced = 0,
    this.stale = false,
    this.device = 'yubikey',
    this.model = '',
    this.memFree = 0,
    this.memTotal = 0,
    this.curve,
    this.bits = 0,
    this.atCeiling = true,
  });

  bool get isToken => device == 'rutoken';
  String get noun => isToken ? tr('noun_token') : tr('noun_key');

  static CardInPort from(Map<String, dynamic> c) => CardInPort(
        serial: '${c['serial']}',
        fw: c['fw'] as String? ?? '',
        hasVault: c['has_vault'] == true,
        current: c['current'] == true,
        pinRetries: (c['pin_retries'] as num?)?.toInt(),
        factory: c['factory'] as bool?,
        slotVault: c['slot_vault'] as bool?,
        slotSsh: c['slot_ssh'] as bool?,
        synced: (c['synced'] as num?)?.toInt() ?? 0,
        stale: c['stale'] == true,
        device: c['device'] as String? ?? 'yubikey',
        model: c['model'] as String? ?? '',
        memFree: (c['mem_free'] as num?)?.toInt() ?? 0,
        memTotal: (c['mem_total'] as num?)?.toInt() ?? 0,
        curve: c['curve'] as String?,
        bits: (c['bits'] as num?)?.toInt() ?? 0,
        atCeiling: c['at_ceiling'] as bool? ?? true,
      );
}

class BackupFreshness {
  final String serial;
  final int synced; // unix-секунды; 0 — отметки нет
  final bool stale;
  const BackupFreshness({
    required this.serial,
    required this.synced,
    required this.stale,
  });
}
