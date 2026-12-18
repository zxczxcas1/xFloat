// Клиент демона: тот же протокол, что у расширения, — строка JSON в
// unix-сокет, строка ответа обратно. Соединение на запрос: запросов
// от человека единицы, а чинить постоянное соединение — код без выгоды.
//
// Секреты через этот клиент НЕ ходят: приложение просит статусы,
// метаданные и действия; PIN спрашивает сам демон нативным диалогом.
import 'dart:async';
import '../i18n.dart';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show visibleForTesting;

import '../models.dart';
import '../platform.dart' as plat;

class DaemonClient {
  static String socketPath() => plat.agentSocket();

  /// Подмена службы — ТОЛЬКО для тестов (снимки интерфейса на выдуманных
  /// данных). Задана — ни один запрос не уходит в сокет: ответ даёт она.
  /// Ловит и `DaemonClient()`, созданные прямо в экранах, а не только
  /// клиента модели. В приложении всегда null.
  @visibleForTesting
  static Future<Map<String, dynamic>> Function(Map<String, dynamic> req)? fake;

  /// Соединиться со службой.
  ///
  /// macOS и Linux — unix-сокет, как всегда. Windows: Dart там unix-
  /// сокетов не умеет, и служба слушает 127.0.0.1 (rust/agent/src/
  /// plat.rs). В «файле сокета» три строки: метка формата, адрес и
  /// токен этого запуска службы; токен уходит первой строкой — без него
  /// служба молча закрывает соединение.
  static Future<Socket> open() async {
    // Под `flutter test` — никакой живой службы: тесты на машине
    // разработчика иначе стучались в его настоящую службу (статусы,
    // список записей) и зависели от его Vault. Нужна служба — подмените
    // клиента (см. _FakeClient в тестах).
    if (Platform.environment['FLUTTER_TEST'] == 'true') {
      throw const SocketException('tests never talk to the live xFloat service');
    }
    if (!Platform.isWindows) {
      return Socket.connect(
        InternetAddress(socketPath(), type: InternetAddressType.unix),
        0,
        timeout: const Duration(seconds: 2),
      );
    }
    final lines = (await File(socketPath()).readAsLines())
        .map((l) => l.trim())
        .toList();
    if (lines.length < 3 || lines[0] != 'xfloat-tcp 1') {
      throw const SocketException('not an xFloat service file');
    }
    final hp = lines[1].split(':');
    if (hp.length != 2 || hp[0] != '127.0.0.1') {
      throw const SocketException('the service address is not local');
    }
    final s = await Socket.connect(
      InternetAddress.loopbackIPv4,
      int.parse(hp[1]),
      timeout: const Duration(seconds: 2),
    );
    s.setOption(SocketOption.tcpNoDelay, true);
    s.add(utf8.encode('${lines[2]}\n'));
    return s;
  }

  /// Один запрос — один ответ. [patience] — сколько ждать: статусу хватает
  /// секунд, а разблокировка ждёт человека у диалога PIN (у демона там 60 с).
  Future<Map<String, dynamic>> ask(
    Map<String, dynamic> req, {
    Duration patience = const Duration(seconds: 3),
  }) async {
    final f = fake;
    if (f != null) return f(req);
    Socket? socket;
    var connected = false;
    try {
      socket = await open();
      connected = true;
      socket.add(utf8.encode('${jsonEncode(req)}\n'));
      await socket.flush();
      final line = await socket
          .cast<List<int>>()
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .first
          .timeout(patience);
      final r = jsonDecode(line) as Map<String, dynamic>;
      // Служба отвечает на отказ СТРОКОЙ, а не обрывом связи. Метку
      // ставим здесь, чтобы весь остальной код по-прежнему смотрел на
      // одно поле: экран отказа существовал и раньше, менять его вход
      // из-за того, что служба стала вежливее, незачем.
      if (r['code'] == 'e_trust_denied') r['daemon'] = 'rejected';
      return r;
    } on TimeoutException {
      // Ответа НЕ ДОЖДАЛИСЬ — это не отказ белого списка.
      //
      // Раньше сюда попадал и таймаут, и обвинение звучало так: «строгий
      // режим отклоняет эту сборку, удалите файл списка». Файла при этом
      // могло не быть вовсе — и не было: список включается только своим
      // trust.json, а ждать служба может по совсем другой причине. Чаще
      // всего по единственной: карта занята и ждёт касания человека,
      // а опрос состояния лезет к ней же.
      //
      // Ложное обвинение хуже молчания: оно посылает удалять файл,
      // которого нет, и прячет настоящую причину.
      return {'ok': false, 'daemon': 'busy', 'error': tr('e_no_answer')};
    } catch (_) {
      // Сокет открылся и закрылся БЕЗ ответа — вот это отказ белого
      // списка: так вела себя старая служба, которая просто рвала связь.
      // Нынешняя отвечает строкой (см. e_trust_denied выше), но окно
      // может оказаться новее службы.
      if (connected) {
        return {'ok': false, 'daemon': 'rejected',
          'error': tr('e_not_trusted')};
      }
      return {'ok': false, 'daemon': 'down', 'error': tr('st_daemon')};
    } finally {
      socket?.destroy();
    }
  }

  /// Запрос, собранный БАЙТАМИ вызывающей стороной: для PIN. Строка
  /// с PIN в Dart не создаётся вовсе; буфер зануляет вызывающий.
  Future<Map<String, dynamic>> askBytes(
    List<int> payload, {
    Duration patience = const Duration(seconds: 10),
  }) async {
    final f = fake;
    if (f != null) {
      return f(jsonDecode(utf8.decode(payload)) as Map<String, dynamic>);
    }
    Socket? socket;
    try {
      socket = await open();
      socket.add(payload);
      await socket.flush();
      final line = await socket
          .cast<List<int>>()
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .first
          .timeout(patience);
      return jsonDecode(line) as Map<String, dynamic>;
    } on TimeoutException {
      // Тот же случай, что в ask: не дождались — не значит «службы нет».
      // На этом пути ждут разблокировку, а она ждёт касания.
      return {'ok': false, 'daemon': 'busy', 'error': tr('e_no_answer')};
    } catch (_) {
      return {'ok': false, 'daemon': 'down', 'error': tr('st_daemon')};
    } finally {
      socket?.destroy();
    }
  }

  /// Запрос с PIN, собранный здесь же байтами: сам PIN строкой Dart не
  /// становится. Остальные поля обычные — их в куче держать не страшно.
  Future<Map<String, dynamic>> askDigits({
    required String action,
    required List<int> digits,
    Map<String, dynamic> extra = const {},
    String pinField = 'pin',
    Duration patience = const Duration(seconds: 20),
  }) async {
    final more = extra.entries
        .where((e) => e.value != null)
        .map((e) => '${jsonEncode(e.key)}:${jsonEncode(e.value)},')
        .join();
    final head = utf8.encode('{"action":${jsonEncode(action)},$more"$pinField":"');
    final tail = utf8.encode('"}\n');
    final buf = Uint8List(head.length + digits.length + tail.length);
    var at = 0;
    for (final b in head) {
      buf[at++] = b;
    }
    for (final d in digits) {
      buf[at++] = 0x30 + d;
    }
    for (final b in tail) {
      buf[at++] = b;
    }
    final r = await askBytes(buf, patience: patience);
    for (var i = 0; i < buf.length; i++) {
      buf[i] = 0;
    }
    return r;
  }

  /// Состояние службы. `null` — ОТВЕТА НЕ БЫЛО, а не «всё плохо».
  ///
  /// Разница принципиальная: не дождались — значит не узнали ничего, и
  /// показывать по этому поводу новый экран нельзя. Чаще всего служба
  /// молчит, потому что карта занята и ждёт касания человека; объявить
  /// в этот момент отказ или пропажу службы — соврать.
  /// Последний «висящий запрос PIN» и признак касания из статуса.
  /// Держим отдельно от DaemonStatus: они не часть состояния Vault и не
  /// должны участвовать в его сравнении, иначе окно перерисовывалось бы
  /// на каждый опрос. Читает их app_model сразу после status().
  Map<String, dynamic>? lastPrompt;
  bool lastTouching = false;
  /// Висящий выбор карточки при регистрации пасскея (см. daemon placement).
  Map<String, dynamic>? lastPlacement;
  /// Выданный доступ для ИИ (MCP): null — не выдан или погас.
  Map<String, dynamic>? lastAi;
  /// Агент представился и просит доступ: {agent, reason, at}.
  Map<String, dynamic>? lastAiRequest;
  /// «Открой экран» от помощника настройки (xfloat_setup open=…).
  Map<String, dynamic>? lastUiGoto;
  Map<String, dynamic>? lastAiPwAsk;
  /// Просьбы агентов подтвердить критичное (удалить, перенести,
  /// отправить): {id, agent, text, at}, старшая первой. Пусто — нет.
  List<Map<String, dynamic>> lastAiConfirms = const [];
  /// Отпечаток содержимого Vault из статуса: сменился — список перечитать.
  String? lastRev;
  /// Когда карта последний раз отвергла PIN — для Touch ID.
  int lastPinFailAt = 0;
  /// На ключе осталась одна попытка PIN (служба знает это по ответам
  /// карты): окно предупреждает и несёт PIN только с согласия человека.
  bool lastPinLastTry = false;

  Future<DaemonStatus?> status() async {
    // ui:true — метка окна: по ней служба знает, что пин-пад есть кому
    // показать, и уводит запрос PIN из системного диалога в приложение.
    final r = await ask({'action': 'status', 'ui': true});
    if (r['daemon'] == 'busy') return null;
    lastPrompt = r['prompt'] as Map<String, dynamic>?;
    lastTouching = r['touching'] == true;
    lastPlacement = r['placement'] as Map<String, dynamic>?;
    lastAi = r['ai'] as Map<String, dynamic>?;
    lastAiRequest = r['ai_request'] as Map<String, dynamic>?;
    lastUiGoto = r['ui_goto'] as Map<String, dynamic>?;
    lastAiPwAsk = r['ai_pw_ask'] as Map<String, dynamic>?;
    // Список — главный источник; одиночное поле `ai_confirm` (старшая)
    // берём, если служба прислала только его.
    final asks = r['ai_confirms'];
    final one = r['ai_confirm'];
    lastAiConfirms = asks is List
        ? [for (final x in asks) if (x is Map<String, dynamic>) x]
        : one is Map<String, dynamic> ? [one] : const [];
    lastRev = r['rev'] as String?;
    lastPinFailAt = (r['pin_fail_at'] as num?)?.toInt() ?? lastPinFailAt;
    lastPinLastTry = r['pin_last_try'] == true;
    return DaemonStatus.from(r);
  }

  Future<List<VaultRecord>> list() async {
    final r = await ask({'action': 'list'});
    if (r['ok'] != true) return const [];
    return [for (final x in (r['records'] as List)) VaultRecord.from(x as Map<String, dynamic>)];
  }

  /// PIN спросит демон у человека сам — мы только ждём исхода.
  Future<Map<String, dynamic>> unlockViaPrompt() =>
      ask({'action': 'unlock', 'prompt': true}, patience: const Duration(seconds: 90));

  Future<void> lock() => ask({'action': 'lock'});
}
