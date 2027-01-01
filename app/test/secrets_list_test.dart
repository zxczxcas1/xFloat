import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/daemon/agent_bin.dart';
import 'package:xfloat/daemon/client.dart';
import 'package:xfloat/i18n.dart';
import 'package:xfloat/main.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/vault_pane.dart';
import 'package:xfloat/tabs.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/key_stage.dart';
import 'package:xfloat/widgets/kit.dart' show Lead, openCard;
import 'package:xfloat/widgets/ui.dart' show Btn;

int _now() => DateTime.now().millisecondsSinceEpoch ~/ 1000;
int _ago({int days = 0, int hours = 0, int mins = 0}) =>
    _now() - days * 86400 - hours * 3600 - mins * 60;

Map<String, dynamic> _rec(String name, String cat, String tier, String user, String tag,
        List<String> auth,
        {String addr = '', int used = 0, int verified = 0, bool totp = false}) =>
    {
      'name': name, 'category': cat, 'tier': tier, 'username': user, 'tag': tag,
      'auth': auth, 'addr': addr, 'desc': '', 'changed': _ago(days: 30), 'used': used,
      'totp': totp, 'passkey': false, 'verified': verified, 'note': '', 'set': true,
    };

List<Map<String, dynamic>> _recordsJson() => [
      _rec('Мой банк', 'biz', 'crit', 'anna.smirnova', 'Личное/Финансы', ['pass', 'totp'],
          addr: 'https://bank.example.com', verified: _ago(days: 20), totp: true),
      _rec('GitHub', 'web', 'crit', 'anna-dev', 'Работа/Код', ['pass', 'totp'],
          addr: 'https://github.example', verified: _ago(days: 12), totp: true),
      _rec('Маркетплейс', 'web', 'norm', 'anna@example.com', 'Личное/Покупки', ['pass'],
          addr: 'https://shop.example', verified: _ago(days: 9)),
      _rec('Таск-трекер', 'web', 'norm', 'anna@example.com', 'Работа/Код', ['pass'],
          addr: 'https://tracker.example.com', used: _ago(mins: 12)),
      _rec('Proxmox — дом', 'srv', 'crit', 'root', 'Дом/Сервера', ['pass', 'ssh'],
          addr: '192.0.2.10', used: _ago(hours: 1), verified: _ago(days: 5)),
      _rec('Почта', 'mail', 'norm', 'anna.smirnova@example.org', 'Личное', ['pass'],
          addr: 'mail.example.org', used: _ago(hours: 3)),
      _rec('NAS', 'srv', 'norm', 'anna', 'Дом/Сервера', ['pass', 'ssh'],
          addr: '198.51.100.7', verified: _ago(days: 33)),
      _rec('Роутер', 'net', 'norm', 'admin', 'Дом/Сеть', ['pass'], addr: '10.0.0.1'),
      _rec('Wi-Fi дом', 'net', 'norm', '', 'Дом/Сеть', ['pass']),
      _rec('Семейное облако', 'web', 'norm', 'anna@example.com', 'Личное/Семья', ['pass'],
          addr: 'https://cloud.example'),
      _rec('Онлайн-кинотеатр', 'web', 'norm', 'anna@example.com', 'Личное/Семья', ['pass'],
          addr: 'https://tv.example'),
      _rec('Госпортал', 'biz', 'crit', 'anna.smirnova', 'Личное/Документы', ['pass', 'totp'],
          addr: 'https://gov.example', totp: true),
      _rec('Мобильный оператор', 'biz', 'norm', 'anna.smirnova', 'Личное', ['pass'],
          addr: 'https://my.mobile.example'),
      _rec('VPN — офис', 'net', 'crit', 'a.smirnova', 'Работа/Офис', ['pass'],
          addr: 'vpn.example.com', verified: _ago(days: 14)),
      _rec('Сервер сборки', 'srv', 'norm', 'deploy', 'Работа/Сервера', ['ssh'],
          addr: '203.0.113.15', verified: _ago(days: 2)),
      _rec('PostgreSQL — прод', 'db', 'crit', 'app_rw', 'Работа/Сервера', ['pass'],
          addr: '198.51.100.20:5432'),
      _rec('Мониторинг', 'srv', 'norm', 'admin', 'Работа/Сервера', ['pass', 'ssh'],
          addr: '192.0.2.44:2222'),
      _rec('Облако', 'web', 'norm', 'anna@example.com', 'Работа/Сервера', ['pass'],
          addr: 'https://console.cloud.example'),
      _rec('Реестр образов', 'web', 'norm', 'anna-dev', 'Работа/Код', ['pass'],
          addr: 'https://registry.example.com'),
      _rec('Учёт', 'web', 'norm', 'anna@example.com', 'Работа/Офис', ['pass'],
          addr: 'https://books.example.com'),
    ];

Map<String, dynamic> _statusJson({bool cardReady = true}) => {
      'ok': true, 'state': 'unlocked', 'present': true,
      'records': _recordsJson().length,
      'serial': '12345678', 'fw': '5.7.1', 'ssh': cardReady, 'device': 'yubikey',
      'readers': 1, 'recovery': true,
      'ports': {'yubikeys': 1, 'rutokens': 0},
      'presence': {'touch': true, 'touch_on': true, 'proof': 'touch', 'second_channel': true, 'totp': false},
      'sync': {'on': true, 'ok_at': _ago(mins: 4), 'unsent_secs': 0},
    };

Future<Map<String, dynamic>> _answer(Map<String, dynamic> req) async {
  switch ('${req['action']}') {
    case 'status':
      return _statusJson();
    case 'list':
      return {'ok': true, 'records': _recordsJson()};
    case 'reminders':
      return {'ok': true, 'notify': true, 'items': const []};
    case 'policy':
      return {'ok': true, 'autolock': true, 'lock_on_removal': true, 'idle_min': 10, 'notify': true};
  }
  return {'ok': false, 'error': 'demo'};
}

class _Settings extends AppSettings {
  /// Настоящий файл настроек не трогаем ни при каких нажатиях.
  @override
  void save() {}
}

class _M extends AppModel {
  /// Что экран попросил: «copy:имя» и «launch:имя:вид».
  final asked = <String>[];
  var locked = 0;

  _M({bool cardReady = true}) {
    status = DaemonStatus.from(_statusJson(cardReady: cardReady));
    records = [for (final r in _recordsJson()) VaultRecord.from(r)];
    autolock = true;
    notify = true;
    idleMinutes = 10;
    primaryKey = '12345678';
    // Итог проверки паролей за сеанс: две записи «требуют внимания».
    pwFlags = {
      'Роутер': {'weak'},
      'Онлайн-кинотеатр': {'pwned'},
    };
    pwChecked = true;
  }

  @override
  Future<Map<String, dynamic>> copy(VaultRecord r, {List<int>? digits, String? access}) async {
    asked.add('copy:${r.name}');
    return {'ok': true};
  }

  @override
  Future<bool> launch(VaultRecord r, String kind, {Access? acc, List<int>? digits}) async {
    asked.add('launch:${r.name}:$kind');
    return true;
  }

  @override
  Future<void> lock() async {
    locked++;
  }
}

_Settings _settings() => _Settings()
  ..themeId = 'brass'
  ..lang = 'ru'
  ..motion = false
  ..bg = 'dust'
  ..favorites = ['Мой банк', 'GitHub', 'Маркетплейс'];

const _symbolFonts = [
  ('Apple Symbols', '/System/Library/Fonts/Apple Symbols.ttf'),
  ('Arial Unicode MS', '/System/Library/Fonts/Supplemental/Arial Unicode.ttf'),
  ('DejaVu Sans', '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'),
];
final _fallback = <String>[];

Future<void> _fonts() async {
  for (final (family, paths) in const [
    ('Golos Text', ['assets/fonts/GolosText.ttf']),
    ('IBM Plex Mono', [
      'assets/fonts/IBMPlexMono-Regular.ttf',
      'assets/fonts/IBMPlexMono-Medium.ttf',
      'assets/fonts/IBMPlexMono-SemiBold.ttf',
    ]),
    ('MaterialIcons', ['fonts/MaterialIcons-Regular.otf']),
  ]) {
    final loader = FontLoader(family);
    for (final path in paths) {
      loader.addFont(rootBundle.load(path).then((d) => ByteData.sublistView(d.buffer.asUint8List())));
    }
    await loader.load();
  }
  // Значки-символы (★ ●) живое окно берёт из системных шрифтов, тестовый
  // движок рисует вместо них квадраты — подгружаем запасные для снимков.
  for (final (family, path) in _symbolFonts) {
    final f = File(path);
    if (!f.existsSync()) continue;
    final loader = FontLoader(family)..addFont(Future.value(ByteData.sublistView(f.readAsBytesSync())));
    await loader.load();
    _fallback.add(family);
  }
}

void _patchGlyphs(RenderObject node) {
  if (node is RenderParagraph) {
    final patched = _withFallback(node.text);
    if (patched != node.text) node.text = patched;
  }
  node.visitChildren(_patchGlyphs);
}

InlineSpan _withFallback(InlineSpan s) {
  if (s is! TextSpan) return s;
  final st = s.style;
  return TextSpan(
    text: s.text,
    style: st?.fontFamily == null ? st : st!.copyWith(fontFamilyFallback: _fallback),
    children: s.children?.map(_withFallback).toList(),
    recognizer: s.recognizer,
    semanticsLabel: s.semanticsLabel,
  );
}

void main() {
  final shots = Platform.environment['XFLOAT_SHOTS'] == '1';
  final dir = Platform.environment['XFLOAT_SHOTS_DIR'] ?? 'build/screens';
  final tag = Platform.environment['XFLOAT_SHOTS_TAG'] ?? 'stalo';
  final key = GlobalKey();

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    await _fonts();
    if (shots) Directory(dir).createSync(recursive: true);
    DaemonClient.fake = _answer;
    AgentBin.fake = (args) async => const AgentRun(false, '', 'demo: no agent binary');
  });

  tearDownAll(() {
    DaemonClient.fake = null;
    AgentBin.fake = null;
  });

  Future<void> shot(WidgetTester tester, String name) async {
    if (!shots) return;
    _patchGlyphs(tester.binding.renderViews.first);
    await tester.pump();
    final b = key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    await tester.runAsync(() async {
      final img = await b.toImage(pixelRatio: 2);
      final png = await img.toByteData(format: ui.ImageByteFormat.png);
      File('$dir/$name.png').writeAsBytesSync(png!.buffer.asUint8List());
      img.dispose();
    });
  }

  /// Окно целиком на вкладке «Секреты».
  Future<_M> open(WidgetTester tester, Size size, {bool cardReady = true}) async {
    uiLang = 'ru';
    catStore = defaultCats();
    tagStore = defaultTags();
    openCard.value = null;
    final settings = _settings()..apply();
    final m = _M(cardReady: cardReady)..requestedTab = Tabs.res;
    await tester.binding.setSurfaceSize(size);
    await tester.pumpWidget(RepaintBoundary(key: key, child: App(model: m, settings: settings)));
    await tester.pump(const Duration(milliseconds: 700));
    await tester.pump(const Duration(milliseconds: 700));
    return m;
  }

  /// Разобрать сцену так, чтобы таймеры окна не пережили проверку.
  Future<void> close(WidgetTester tester) async {
    openCard.value = null;
    // Запросы PIN стоят в очереди сцены ключа, одной на окно: неотвеченный
    // достался бы следующей проверке. Отменяем, как это сделал бы человек.
    while (KeyStage.instance.current != null) {
      KeyStage.instance.answer(null);
    }
    navKey.currentState?.popUntil((r) => r.isFirst);
    await tester.pump(const Duration(milliseconds: 500));
    await tester.pumpWidget(const SizedBox.shrink());
    for (var i = 0; i < 4; i++) {
      await tester.pump(const Duration(seconds: 10));
    }
    await tester.binding.setSurfaceSize(null);
  }

  // ── помощники проверок ──────────────────────────────────────────────

  final pane = find.byType(VaultPane);
  final rows = find.descendant(
      of: pane, matching: find.byWidgetPredicate((w) => w.runtimeType.toString() == '_Row'));
  final list = find.descendant(of: pane, matching: find.byType(ListView));
  final mod = Platform.isMacOS ? LogicalKeyboardKey.metaLeft : LogicalKeyboardKey.controlLeft;

  /// Строки, которые видны в списке ЦЕЛИКОМ (не обрезаны краем прокрутки).
  int wholeRows(WidgetTester tester) {
    final box = tester.getRect(list);
    return rows.evaluate().where((e) {
      final r = tester.getRect(find.byElementPredicate((x) => x == e));
      return r.top >= box.top - .5 && r.bottom <= box.bottom + .5;
    }).length;
  }

  /// Первая на экране строка с таким именем записи (в «Избранном» или
  /// «Недавних» она выше, чем в общем списке).
  Finder rowOf(String name) => find
      .ancestor(of: find.text(name), matching: rows)
      .first;

  /// Золотая «Войти» — у одной строки на экран; вернуть имя её записи.
  String? goldRow(WidgetTester tester) {
    final gold = find.descendant(
        of: pane,
        matching: find.byWidgetPredicate((w) => w is Btn && w.solid && w.label == tr('v2_enter')));
    if (gold.evaluate().length != 1) return null;
    final y = tester.getCenter(gold).dy;
    for (final r in _recordsJson()) {
      final name = r['name'] as String;
      for (final e in find.text(name).evaluate()) {
        final c = tester.getCenter(find.byElementPredicate((x) => x == e));
        if ((c.dy - y).abs() < 14) return name;
      }
    }
    return null;
  }

  Future<void> press(WidgetTester tester, LogicalKeyboardKey k, {bool withMod = false}) async {
    if (withMod) await tester.sendKeyDownEvent(mod);
    await tester.sendKeyEvent(k);
    if (withMod) await tester.sendKeyUpEvent(mod);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
  }

  bool findFocused(WidgetTester tester) => tester
      .widget<EditableText>(find.descendant(of: pane, matching: find.byType(EditableText)))
      .focusNode
      .hasFocus;

  // ── снимки и раскладка ──────────────────────────────────────────────

  for (final (w, h) in const [(420.0, 760.0), (1180.0, 820.0)]) {
    testWidgets('«Секреты» ${w.toInt()}×${h.toInt()}: рисуется без переполнений', (tester) async {
      await open(tester, Size(w, h));
      expect(tester.takeException(), isNull, reason: 'что-то вылезло за край');
      await shot(tester, 'sekrety-$tag-${w.toInt()}');
      await close(tester);
    });
  }

  testWidgets('самое узкое окно 380×620 и шрифт покрупнее — без переполнений', (tester) async {
    await open(tester, const Size(380, 620), cardReady: false);
    expect(tester.takeException(), isNull, reason: '380×620: что-то вылезло за край');
    expect(find.text(tr('card_taken_chip')), findsOneWidget, reason: '«Нужен PIN» не уходит из заголовка');
    await close(tester);
  });

  testWidgets('420×760: видно не меньше восьми записей', (tester) async {
    await open(tester, const Size(420, 760));
    // Было 2,5 записи: полоса ключа, папки в две строки и плитки
    // «Избранного» съедали экран до 545-го пикселя из 760.
    expect(wholeRows(tester), greaterThanOrEqualTo(8));
    await close(tester);
  });

  testWidgets('«Избранное» — строками, одна под другой', (tester) async {
    await open(tester, const Size(420, 760));
    final box = tester.getRect(list);
    final favs = ['Мой банк', 'GitHub', 'Маркетплейс'].map((n) => tester.getRect(rowOf(n))).toList();
    for (final r in favs) {
      expect(r.width, closeTo(box.width - 26, 2), reason: 'строка во всю ширину списка, а не плитка 150 px');
      expect(r.height, lessThanOrEqualTo(48), reason: 'строка, а не плитка');
    }
    expect(favs[1].top, greaterThan(favs[0].top));
    expect(favs[2].top, greaterThan(favs[1].top));
    expect(favs[0].left, favs[2].left, reason: 'друг под другом, без прокрутки вбок');
    // В «Недавних» избранное не повторяется: оно стоит строкой выше.
    expect(find.text('Мой банк'), findsOneWidget, reason: 'критичная бизнес-запись ниже края — в списке один раз');
    await close(tester);
  });

  testWidgets('проверенная запись — с зелёным значком, непроверенная — без', (tester) async {
    await open(tester, const Size(420, 760));
    final t = Theme.of(tester.element(pane)).extension<Tk>()!;
    Lead leadOf(String name) =>
        tester.widget<Lead>(find.descendant(of: rowOf(name), matching: find.byType(Lead)));
    expect(leadOf('Мой банк').tint, t.ok, reason: 'владелец отметил «всё верно» — значок зелёный');
    expect(leadOf('Proxmox — дом').tint, t.ok);
    expect(leadOf('Таск-трекер').tint, isNull, reason: 'не проверялась — значок обычный');
    await close(tester);
  });

  // ── действия в строке ──────────────────────────────────────────────

  testWidgets('значок в строке кладёт пароль в буфер, критичная просит PIN', (tester) async {
    final m = await open(tester, const Size(420, 760));
    final copy = find.descendant(of: rowOf('Маркетплейс'), matching: find.byTooltip(tr('v2_copy_pass')));
    expect(copy, findsOneWidget);
    await tester.tap(copy);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(m.asked, ['copy:Маркетплейс']);
    expect(openCard.value, isNull, reason: 'значок не раскрывает карточку');

    // Критичная: сначала PIN, служба до него не зовётся.
    await tester.tap(find.descendant(of: rowOf('Мой банк'), matching: find.byTooltip(tr('v2_copy_pass'))));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
    expect(find.text(tr('crit_rec')), findsWidgets, reason: 'у критичной записи — PIN');
    expect(m.asked, ['copy:Маркетплейс']);
    await close(tester);
  });

  testWidgets('золотая «Войти» одна — у выбранной строки; остальные контуром', (tester) async {
    await open(tester, const Size(420, 760));
    expect(goldRow(tester), 'Мой банк', reason: 'сначала выбрана первая строка');
    await tester.tap(find.text('Таск-трекер'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 900));
    // Нажатая строка раскрылась карточкой — и выбрана она.
    await tester.tap(find.text('Таск-трекер').first);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 900));
    expect(goldRow(tester), 'Таск-трекер', reason: 'щелчок по строке выбирает её');
    await close(tester);
  });

  // ── клавиатура ────────────────────────────────────────────────────

  testWidgets('курсор в поиске сразу; Cmd/Ctrl+F возвращает его', (tester) async {
    await open(tester, const Size(420, 760));
    expect(findFocused(tester), isTrue, reason: 'показали экран — курсор в поиске');
    FocusManager.instance.primaryFocus?.unfocus();
    await tester.pump();
    expect(findFocused(tester), isFalse);
    await press(tester, LogicalKeyboardKey.keyF, withMod: true);
    expect(findFocused(tester), isTrue, reason: 'сочетание клавиш ставит курсор в поиск');
    expect(find.text(Platform.isMacOS ? 'Cmd+F' : 'Ctrl+F'), findsOneWidget);
    await close(tester);
  });

  testWidgets('стрелки ходят по строкам, Enter копирует, с Cmd/Ctrl — входит', (tester) async {
    final m = await open(tester, const Size(420, 760));
    expect(find.textContaining('Enter'), findsOneWidget, reason: 'подсказка клавиш под списком');
    await press(tester, LogicalKeyboardKey.arrowDown);
    expect(goldRow(tester), 'GitHub');
    await press(tester, LogicalKeyboardKey.arrowDown);
    expect(goldRow(tester), 'Маркетплейс');
    await press(tester, LogicalKeyboardKey.enter);
    expect(m.asked, ['copy:Маркетплейс'], reason: 'Enter — пароль выбранной записи в буфер');
    await press(tester, LogicalKeyboardKey.enter, withMod: true);
    expect(m.asked, ['copy:Маркетплейс', 'launch:Маркетплейс:web'], reason: 'с Cmd/Ctrl — войти');
    await press(tester, LogicalKeyboardKey.arrowUp);
    await press(tester, LogicalKeyboardKey.arrowUp);
    await press(tester, LogicalKeyboardKey.arrowUp);
    expect(goldRow(tester), 'Мой банк', reason: 'выше первой строки не уходим');
    // Критичная запись и с клавиатуры идёт через PIN.
    await press(tester, LogicalKeyboardKey.enter);
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text(tr('crit_rec')), findsWidgets);
    expect(m.asked.length, 2);
    await close(tester);
  });

  testWidgets('набрал — Enter: пароль найденной записи; Esc очищает поиск', (tester) async {
    final m = await open(tester, const Size(420, 760));
    await tester.enterText(find.descendant(of: pane, matching: find.byType(EditableText)), 'nas');
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
    expect(rows, findsOneWidget, reason: 'в списке осталась одна запись');
    expect(goldRow(tester), 'NAS');
    await press(tester, LogicalKeyboardKey.enter, withMod: true);
    expect(m.asked, ['launch:NAS:ssh']);
    await press(tester, LogicalKeyboardKey.enter);
    expect(m.asked, ['launch:NAS:ssh', 'copy:NAS']);
    await press(tester, LogicalKeyboardKey.escape);
    expect(find.text('nas'), findsNothing, reason: 'Esc очищает поле');
    expect(rows.evaluate().length, greaterThan(5), reason: 'и список снова полный');
    await close(tester);
  });

  // ── фильтры ───────────────────────────────────────────────────────

  testWidgets('папки — выпадающим списком в ряду отметок', (tester) async {
    await open(tester, const Size(420, 760));
    final folders = find.text(tr('fold_all'));
    expect(folders, findsOneWidget);
    // Отметки стоят в том же ряду, а не строкой ниже.
    final attn = find.text('${tr('v2_attn')} 2');
    expect(attn, findsOneWidget);
    expect(tester.getCenter(attn).dy, closeTo(tester.getCenter(folders).dy, 1));
    final unchecked = find.textContaining(tr('ver_unchecked'));
    expect(unchecked, findsOneWidget);
    expect(tester.getCenter(unchecked).dy, closeTo(tester.getCenter(folders).dy, 1),
        reason: 'папки и обе отметки — одним рядом: фильтры занимают два ряда, не три');

    await tester.tap(folders);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    // Дерево целиком: верхние папки и вложенные, со счётом.
    for (final name in ['Работа', 'Личное', 'Дом', 'Сервера', 'Сеть']) {
      expect(find.text(name), findsWidgets, reason: 'в меню нет папки «$name»');
    }
    await tester.tap(find.text('Сеть'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
    expect(find.text(tr('fold_all')), findsNothing, reason: 'кнопка названа открытой папкой');
    expect(find.text('Сеть'), findsOneWidget);
    expect(rows, findsNWidgets(2), reason: 'в «Дом/Сеть» — роутер и Wi-Fi');
    expect(tester.takeException(), isNull);
    await close(tester);
  });

  // ── ключ в заголовке окна ───────────────────────────────────────────

  testWidgets('заголовок: ключ, серийник в широком окне, «Заблокировать» работает', (tester) async {
    final m = await open(tester, const Size(1180, 820));
    final bar = tester.getRect(find.text(tr('brand_yk')));
    expect(bar.bottom, lessThan(34), reason: 'ключ — в заголовке окна, а не полосой под ним');
    expect(find.text('12345678'), findsOneWidget);
    await tester.tap(find.text(tr('lock')));
    await tester.pump();
    expect(m.locked, 1);
    // Первая строка экрана начинается сразу под заголовком.
    expect(tester.getRect(find.text(tr('tab_res'))).top, lessThan(34 + 30));
    await close(tester);
  });

  testWidgets('заголовок: связь с ключом ушла — «Нужен PIN» ведёт к вводу PIN', (tester) async {
    await open(tester, const Size(420, 760), cardReady: false);
    final chip = find.text(tr('card_taken_chip'));
    expect(chip, findsOneWidget);
    expect(tester.getRect(chip).bottom, lessThan(34));
    // «Заблокировать» при этом остаётся — подписью или замком с подсказкой.
    expect(find.text(tr('lock')).evaluate().length + find.byTooltip(tr('lock')).evaluate().length,
        greaterThan(0));
    await tester.tap(chip);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
    expect(find.text(tr('card_taken_hint')), findsWidgets, reason: 'открылся ввод PIN с пояснением');
    await close(tester);
  });
}
