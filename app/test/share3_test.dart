// «Поделиться», третий заход: выбор «Как отправить» шестью способами,
// блок «У кого есть доступ» в карточке записи — на выдуманных данных,
// без службы. Имена выдуманы.
//
// Снимки: `XFLOAT_SHOTS=1 XFLOAT_SHOTS_DIR=<папка> flutter test
// test/share3_test.dart` — иначе в build/screens/.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/share_sheet.dart';
import 'package:xfloat/screens/shared_with.dart';
import 'package:xfloat/screens/vault_pane.dart';
import 'package:xfloat/tabs.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/kit.dart';
import 'package:xfloat/widgets/ui.dart';

const _ivan = {
  'id': 'p-1', 'name': 'Иван Петров', 'position': 'бухгалтер',
  'telegram': {'account': 'main', 'chat': '42', 'title': 'Иван П.'},
  'email': 'ivan.petrov@example.com',
};
const _anna = {'id': 'p-2', 'name': 'Анна Смирнова', 'position': 'юрист', 'email': 'anna@example.com'};
const _oleg = {'id': 'p-3', 'name': 'Олег Ким', 'position': 'подрядчик',
  'telegram': {'account': 'main', 'chat': '77', 'title': 'Олег'}};
const _lena = {'id': 'p-4', 'name': 'Елена Орлова', 'position': '', 'email': 'lena@example.com'};

int _ts(int month, int day) => DateTime(DateTime.now().year, month, day, 12).millisecondsSinceEpoch ~/ 1000;

/// История как отдаёт people_list: новые первыми.
Map<String, dynamic> _book() => {
      'ok': true,
      'people': [_ivan, _anna, _oleg, _lena],
      'shares': [
        // Свежая, но не дошла — не в счёт.
        {'ts': _ts(12, 13), 'person': 'p-2', 'name': 'Анна Смирнова — юрист', 'records': ['Банк-клиент'],
          'file_kind': 'mail', 'phrase_kind': 'mail', 'status': 'failed', 'ok': false},
        {'ts': _ts(12, 13), 'person': 'p-1', 'name': 'Иван Петров — бухгалтер', 'records': ['Банк-клиент', 'CRM'],
          'file_kind': 'tg', 'phrase_kind': 'mail', 'status': 'sent', 'ok': true},
        {'ts': _ts(12, 10), 'person': 'p-4', 'name': 'Елена Орлова', 'records': ['Банк-клиент'],
          'file_kind': 'mail', 'phrase_kind': 'mail', 'together': true, 'status': 'sent', 'ok': true},
        {'ts': _ts(12, 9), 'person': 'p-3', 'name': 'Олег Ким — подрядчик', 'records': ['Банк-клиент'],
          'file_kind': 'tg', 'phrase_kind': 'tg', 'status': 'file_only', 'ok': false},
        // Человека уже нет в «Людях» — подпись из истории.
        {'ts': _ts(12, 5), 'person': 'p-9', 'name': 'Пётр Сидоров — аудитор', 'records': ['Банк-клиент'],
          'file_kind': 'mail', 'phrase_kind': 'tg', 'status': 'sent', 'ok': true},
        // Старая передача Ивану — перекрыта свежей.
        {'ts': _ts(11, 1), 'person': 'p-1', 'name': 'Иван Петров — бухгалтер', 'records': ['Банк-клиент'],
          'file_kind': 'mail', 'phrase_kind': 'tg', 'status': 'sent', 'ok': true},
        {'ts': _ts(12, 1), 'person': 'p-2', 'name': 'Анна Смирнова — юрист', 'records': ['Банк-клиент'],
          'file_kind': 'mail', 'phrase_kind': 'mail', 'status': 'denied', 'ok': false},
      ],
    };

const _bank = VaultRecord('Банк-клиент', 'biz', 'norm', 'buh', 'work', ['pass'], 'bank.example.net');

class _M extends AppModel {
  final List<Map<String, dynamic>> sent = [];
  final List<int> tabs = [];
  _M() {
    status = const DaemonStatus(Gate.unlocked, records: 2, proof: 'touch');
    records = const [_bank, VaultRecord('CRM', 'web', 'norm', 'manager', 'work', ['pass'], 'crm.example.net')];
    peopleSeen = _book();
  }

  @override
  void openTab(int i) => tabs.add(i);

  @override
  Future<Map<String, dynamic>> peopleList() async => _book();

  @override
  Future<Map<String, dynamic>> tgAccounts() async => {
        'ok': true, 'installed': true,
        'accounts': [
          {'account': 'main', 'title': '', 'kind': 'user', 'state': 'ready', 'me': {'name': 'Владелец'}},
        ],
        'bots': const [],
      };

  @override
  Future<Map<String, dynamic>> googleStatus() async => {'ok': true, 'clients': const [], 'accounts': const []};

  @override
  Future<List<Map<String, dynamic>>> mailAccounts() async => [
        {'id': 'gmail', 'title': 'Личная', 'email': 'owner@example.com'},
      ];

  @override
  Future<Map<String, dynamic>> shareSend(List<String> names, String person,
      Map<String, dynamic> fileVia, Map<String, dynamic> phraseVia,
      {bool sameChannel = false, bool together = false, String? mode, List<int>? digits,
      Map<String, String> only = const {}, String message = ''}) async {
    sent.add({'person': person, 'file': fileVia, 'phrase': phraseVia, 'same': sameChannel,
      'together': together, 'mode': mode});
    return {'ok': true, 'status': 'sent'};
  }
}

Future<void> _fonts() async {
  for (final (family, path) in const [
    ('Golos Text', 'assets/fonts/GolosText.ttf'),
    ('IBM Plex Mono', 'assets/fonts/IBMPlexMono-Regular.ttf'),
  ]) {
    final loader = FontLoader(family)
      ..addFont(rootBundle.load(path).then((d) => ByteData.sublistView(d.buffer.asUint8List())));
    await loader.load();
  }
}

void main() {
  final shots = Platform.environment['XFLOAT_SHOTS'] == '1';
  final dir = Platform.environment['XFLOAT_SHOTS_DIR'] ?? 'build/screens';
  final key = GlobalKey();
  final settings = AppSettings();

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    await _fonts();
    if (shots) Directory(dir).createSync(recursive: true);
  });

  group('«У кого есть доступ»: какие передачи в счёт', () {
    test('по человеку — последняя дошедшая, свежие первыми', () {
      final l = sharedWith('Банк-клиент', _book());
      expect([for (final s in l) s.person], ['p-1', 'p-4', 'p-3', 'p-9'],
          reason: 'failed и denied не в счёт; Анне ничего не дошло');
      expect(l[0].label, 'Иван Петров — бухгалтер');
      expect(l[0].how, 'Telegram + почта', reason: 'каналы последней передачи, не старой');
      expect(l[0].ts, _ts(12, 13));
      expect(l[1].label, 'Елена Орлова', reason: 'без должности — без тире');
      expect(l[1].how, 'почта, одним письмом');
      expect(l[2].how, 'Telegram', reason: 'file_only — файл дошёл, в счёт');
      expect(l[3].label, 'Пётр Сидоров — аудитор', reason: 'удалённый — подпись из истории');
      expect(sharedWith('CRM', _book()).map((s) => s.person), ['p-1']);
      expect(sharedWith('Нет такой', _book()), isEmpty);
      expect(sharedWith('Банк-клиент', const {}), isEmpty);
    });

    test('дата: в этом году — день и месяц', () {
      final now = DateTime(2026, 12, 13);
      expect(shareDay(DateTime(2026, 12, 13, 9).millisecondsSinceEpoch ~/ 1000, now: now), '13.12');
      expect(shareDay(DateTime(2025, 3, 4, 9).millisecondsSinceEpoch ~/ 1000, now: now), '04.03.25');
    });

    test('способы: согласие и «одним сообщением»', () {
      expect([for (final w in shareWays) w.$1], ['tg_mail', 'mail_tg', 'tg_two', 'tg_one', 'mail_two', 'mail_one']);
      expect([for (final w in shareWays) if (wayRisky(w.$1)) w.$1], ['tg_two', 'tg_one', 'mail_two', 'mail_one']);
      expect([for (final w in shareWays) if (wayTogether(w.$1)) w.$1], ['tg_one', 'mail_one']);
    });
  });

  Future<void> shot(WidgetTester tester, String name) async {
    if (!shots) return;
    final b = key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    await tester.runAsync(() async {
      final img = await b.toImage(pixelRatio: 2);
      final png = await img.toByteData(format: ui.ImageByteFormat.png);
      File('$dir/$name.png').writeAsBytesSync(png!.buffer.asUint8List());
      img.dispose();
    });
  }

  Future<void> host(WidgetTester tester, Size size, Widget child) async {
    await tester.binding.setSurfaceSize(size);
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(MaterialApp(
      theme: ThemeData(extensions: [settings.tk], scaffoldBackgroundColor: settings.tk.ground),
      builder: (context, nav) => RepaintBoundary(key: key, child: nav),
      home: Scaffold(backgroundColor: settings.tk.ground, body: child),
    ));
    for (var i = 0; i < 4; i++) {
      await tester.pump(const Duration(milliseconds: 150));
    }
  }

  Future<void> settle(WidgetTester tester) async {
    for (var i = 0; i < 6; i++) {
      await tester.pump(const Duration(milliseconds: 150));
    }
  }

  Future<void> done(WidgetTester tester) async {
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pump(const Duration(seconds: 5));
    await tester.binding.setSurfaceSize(null);
  }

  Widget opener(_M m, String person) => Builder(builder: (context) => Center(
      child: TextButton(
          onPressed: () => shareSheet(context, m, names: const ['Банк-клиент'], personId: person),
          child: const Text('go'))));

  for (final (name, size) in const [('narrow', Size(380, 720)), ('wide', Size(1180, 820))]) {
    testWidgets('Как отправить ($name): шесть способов, одним письмом — с согласием', (tester) async {
      final m = _M();
      await host(tester, size, opener(m, 'p-1'));
      await tester.tap(find.text('go'));
      await settle(tester);
      expect(tester.takeException(), isNull);
      for (final t in ['Файл — Telegram, пароль — почта', 'Файл — почта, пароль — Telegram',
          'Только Telegram, двумя сообщениями', 'Только Telegram, одним сообщением',
          'Только почта, двумя письмами', 'Только почта, одним письмом']) {
        expect(find.text(t), findsOneWidget, reason: t);
      }
      expect(find.text('рекомендуется'), findsOneWidget);
      expect(find.textContaining('Разрешить?'), findsNothing, reason: 'по умолчанию — разные каналы');
      await shot(tester, 'how-$name');
      await tester.tap(find.text('Только почта, одним письмом'));
      await tester.pump(const Duration(milliseconds: 300));
      expect(find.textContaining('Файл и пароль в одном письме — кто получит письмо, откроет записи'), findsOneWidget);
      expect(find.textContaining('Файл и пароль  ivan.petrov@example.com', findRichText: true), findsOneWidget,
          reason: 'одна строка «Файл и пароль»');
      await shot(tester, 'how-$name-one-letter');
      await tester.tap(find.text('Отправить'));
      await tester.pump(const Duration(milliseconds: 300));
      expect(m.sent, isEmpty, reason: 'без согласия не уходит');
      await tester.tap(find.byType(Sw));
      await tester.pump(const Duration(milliseconds: 400));
      await tester.tap(find.text('Отправить'));
      await settle(tester);
      expect(m.sent, hasLength(1));
      final s = m.sent.single;
      expect(s['mode'], 'mail_one');
      expect(s['together'], isTrue);
      expect(s['same'], isTrue);
      expect(s['file'], {'kind': 'mail', 'account': 'gmail', 'to': 'ivan.petrov@example.com'});
      expect(s['phrase'], s['file']);
      await tester.pump(const Duration(seconds: 3));
      await done(tester);
    });

    testWidgets('Как отправить ($name): без Telegram — его способы недоступны с причиной', (tester) async {
      final m = _M();
      await host(tester, size, opener(m, 'p-2'));
      await tester.tap(find.text('go'));
      await settle(tester);
      expect(tester.takeException(), isNull);
      expect(find.text('Недоступно: у человека не записан Telegram'), findsOneWidget, reason: 'причина — один раз');
      // По умолчанию — почтой двумя письмами, с согласием.
      expect(find.textContaining('Файл и пароль пойдут одним каналом'), findsOneWidget);
      await shot(tester, 'how-$name-no-tg');
      await tester.tap(find.text('Только Telegram, одним сообщением'));
      await tester.pump(const Duration(milliseconds: 300));
      expect(find.textContaining('в одном сообщении'), findsNothing, reason: 'недоступный не выбирается');
      await done(tester);
    });

    testWidgets('Карточка записи ($name): «У кого есть доступ»', (tester) async {
      // Раскрытая карточка — одна на окно, общая метка: от прошлого теста
      // осталась бы раскрытой, и нажатие её свернуло бы.
      openCard.value = null;
      final m = _M();
      await host(tester, Size(size.width, 900),
          VaultPane(model: m, settings: settings, compact: name == 'narrow'));
      await tester.tap(find.text('Банк-клиент').first, warnIfMissed: false);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 900));
      expect(tester.takeException(), isNull);
      expect(find.text('У КОГО ЕСТЬ ДОСТУП'), findsOneWidget);
      expect(find.textContaining('Иван Петров — бухгалтер', findRichText: true), findsOneWidget);
      expect(find.textContaining('13.12 · Telegram + почта', findRichText: true), findsOneWidget);
      expect(find.textContaining('почта, одним письмом', findRichText: true), findsOneWidget);
      expect(find.text('ещё 1'), findsOneWidget, reason: 'четверо — трое строкой и «ещё 1»');
      expect(find.textContaining('Анна', findRichText: true), findsNothing, reason: 'ей ничего не дошло');
      await shot(tester, 'card-$name');
      await tester.tap(find.textContaining('Иван Петров — бухгалтер', findRichText: true));
      await tester.pump(const Duration(milliseconds: 200));
      expect(m.tabs, [Tabs.people]);
      await done(tester);
    });
  }
}
