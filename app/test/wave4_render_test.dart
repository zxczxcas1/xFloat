// Волна 4: «Поделиться», «Люди» и «AI» — на выдуманных данных, без службы:
// модель отдаёт ответы сама, в сокет никто не ходит. Имена выдуманы.
//
// Снимки: `XFLOAT_SHOTS=1 XFLOAT_SHOTS_DIR=<папка> flutter test
// test/wave4_render_test.dart` — иначе в build/screens/.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/access_pane.dart';
import 'package:xfloat/screens/people_pane.dart';
import 'package:xfloat/screens/share_sheet.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/rail.dart';

const _ivan = {
  'id': 'p-1', 'name': 'Иван Петров', 'position': 'бухгалтер',
  'telegram': {'account': 'main', 'chat': '42', 'title': 'Иван П.'},
  'email': 'ivan.petrov@example.com', 'git_login': 'ipetrov',
  'ssh_pubkey': 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq ivan@laptop',
};
const _anna = {'id': 'p-2', 'name': 'Анна Смирнова', 'position': 'подрядчик, сайт', 'email': 'anna@example.com'};
const _oleg = {
  'id': 'p-3', 'name': 'Олег Сидоров', 'position': '',
  'telegram': {'account': 'main', 'chat': '77', 'title': 'Олег'},
};

class _M extends AppModel {
  final List<Map<String, dynamic>> sent = [];
  _M() {
    status = const DaemonStatus(Gate.unlocked, records: 4, proof: 'touch');
    records = const [
      VaultRecord('Банк-клиент', 'biz', 'crit', 'buh', 'work', ['pass'], 'bank.example.com'),
      VaultRecord('1С: Бухгалтерия', 'srv', 'norm', 'admin', 'work', ['pass'], '10.0.0.5'),
      VaultRecord('Почта отдела', 'mail', 'norm', 'otdel@example.com', 'work', ['pass']),
      VaultRecord('Сайт — админка', 'web', 'norm', 'admin', 'work', ['pass'], 'site.example.com'),
    ];
    aiGrant = {
      'grants': [
        {'who': 'Claude Code · Project', 'until': null, 'scope': {'kind': 'all', 'values': []},
         'reveal': false, 'edit': true, 'crit': true, 'tg': ['main/*'], 'mail': ['gmail/*']},
      ]
    };
    aiRequest = {'agent': 'Codex · site', 'reason': 'Обновить сертификат на сайте', 'at': 1};
    aiConfirms = [
      {'id': 7, 'agent': 'Claude Code · Project', 'at': 1,
       'text': 'Поделиться записями (2): Банк-клиент, 1С: Бухгалтерия\nКому: Иван Петров — бухгалтер\n'
           'Файл: Telegram «Иван П.» (main)\nПароль: почта ivan.petrov@example.com (gmail)'},
    ];
  }

  @override
  Future<Map<String, dynamic>> peopleList() async => {
        'ok': true,
        'people': [_ivan, _anna, _oleg],
        'shares': [
          {'ts': 1765630000, 'person': 'p-1', 'name': 'Иван Петров — бухгалтер',
           'records': ['Банк-клиент', '1С: Бухгалтерия'], 'file_kind': 'tg', 'phrase_kind': 'mail',
           'file_via': 'Telegram «Иван П.» (main)', 'phrase_via': 'почта ivan.petrov@example.com (gmail)',
           'ok': true, 'status': 'sent'},
          {'ts': 1765500000, 'person': 'p-2', 'name': 'Анна Смирнова — подрядчик, сайт',
           'records': ['Сайт — админка'], 'file_kind': 'mail', 'phrase_kind': 'mail',
           'ok': false, 'status': 'file_only', 'error': 'сервер отправки отказал',
           'by': 'Claude Code · Project'},
          {'ts': 1765400000, 'person': 'p-1', 'name': 'Иван Петров — бухгалтер',
           'records': ['Почта отдела'], 'file_kind': 'tg', 'phrase_kind': 'mail', 'ok': true, 'status': 'sent'},
        ],
      };

  // Волна 5B: вход людей на серверах (учёт службы).
  @override
  Future<Map<String, dynamic>> peopleAccess() async => {
        'ok': true,
        'grants': [
          {'person': 'p-1', 'name': 'Иван Петров', 'host': '10.0.0.5', 'port': 22, 'login': 'ipetrov'},
        ],
      };

  @override
  Future<Map<String, dynamic>> accessRegistry({int n = 300}) async => {
        'ok': true,
        'grants': [
          {'who': 'Claude Code · Project', 'until': null, 'scope': {'kind': 'all', 'values': []},
           'reveal': false, 'edit': true, 'crit': true, 'tg': ['main/*'], 'mail': ['gmail/*']},
        ],
        'history': [
          {'ev': 'ai_grant', 'agent': 'Codex · site', 'ts': 1765400000, 'ok': true, 'detail': '60 мин; все записи'},
          {'ev': 'ai_revoke', 'agent': 'Codex · site', 'ts': 1765300000, 'ok': true},
        ],
        'ssh_keys': [
          {'ev': 'key_grant', 'agent': 'Claude Code · Project', 'target': 'root@10.0.0.5', 'ok': true},
        ],
        'roles': {},
      };

  @override
  Future<Map<String, dynamic>> tgAccounts() async => {
        'ok': true, 'installed': true,
        'accounts': [
          {'account': 'main', 'title': '', 'kind': 'user', 'state': 'ready', 'me': {'name': 'Владелец'}},
        ],
        'bots': [
          {'account': 'notify', 'kind': 'bot', 'notify': true, 'state': 'ready', 'username': 'demo_bot'},
        ],
      };

  // Google не подключён: в сокет службы тест не ходит.
  @override
  Future<Map<String, dynamic>> googleStatus() async => {'ok': true, 'clients': const [], 'accounts': const []};

  @override
  Future<List<Map<String, dynamic>>> mailAccounts() async => [
        {'id': 'gmail', 'title': 'Личная', 'email': 'owner@example.com'},
      ];

  @override
  Future<List<Map<String, dynamic>>> tgChats({int limit = 100, String? account}) async => [
        {'id': 42, 'title': 'Иван П.', 'kind': 'private'},
        {'id': 77, 'title': 'Олег', 'kind': 'private'},
      ];

  @override
  Future<Map<String, dynamic>> shareSend(List<String> names, String person,
      Map<String, dynamic> fileVia, Map<String, dynamic> phraseVia,
      {bool sameChannel = false, bool together = false, String? mode, List<int>? digits,
      Map<String, String> only = const {}, String message = ''}) async {
    sent.add({'names': names, 'person': person, 'file': fileVia, 'phrase': phraseVia, 'same': sameChannel,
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

  Future<void> shot(WidgetTester tester, String name) async {
    if (!shots) return;
    final b = key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    await tester.runAsync(() async {
      final img = await b.toImage();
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

  // Рельс как в окне: блок Ключи · AI · Люди · Обмен · Смена паролей.
  Widget withRail(Widget pane, int current) => Row(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Rail(
          top: const [
            RailItem('lock', 'res'), RailItem('plane', 'comm'),
            RailItem('globe', 'Web'), RailItem('term', 'SSH'),
            RailItem('key', 'keys'), RailItem('ai', 'AI'), RailItem('people', 'people'),
            RailItem('swap', 'work'), RailItem('rotate', 'rot'),
          ],
          bottom: const [RailItem('help', 'help'), RailItem('sliders', 'set')],
          current: current,
          sepAfter: const {0, 1, 3},
          onPick: (_) {},
        ),
        Expanded(child: pane),
      ]);

  Future<void> done(WidgetTester tester) async {
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.binding.setSurfaceSize(null);
  }

  for (final (name, size, compact) in const [
    ('narrow', Size(380, 620), true),
    ('wide', Size(1180, 820), false),
  ]) {
    testWidgets('Люди ($name): карточки, контакты, выданные доступы', (tester) async {
      await host(tester, size, withRail(PeoplePane(model: _M(), compact: compact), 6));
      expect(tester.takeException(), isNull);
      expect(find.textContaining('Иван Петров', findRichText: true), findsWidgets);
      expect(find.textContaining('бухгалтер', findRichText: true), findsWidgets);
      expect(find.textContaining('Банк-клиент', findRichText: true), findsOneWidget);
      expect(find.textContaining('Git: ipetrov', findRichText: true), findsOneWidget);
      await shot(tester, 'people-$name');
      // Без прокрутки: последняя карточка видна целиком.
      final last = tester.getRect(find.textContaining('Олег Сидоров', findRichText: true).last);
      expect(last.bottom, lessThan(size.height), reason: 'нижняя карточка ушла под край');
      await done(tester);
    });

    testWidgets('AI ($name): запросы и агенты', (tester) async {
      settings.people['Claude Code · Project'] = {'name': 'Claude', 'pos': 'DevOps'};
      await host(tester, size, withRail(AccessPane(model: _M(), settings: settings, compact: compact), 5));
      expect(tester.takeException(), isNull);
      expect(find.textContaining('просит доступ', findRichText: true), findsWidgets);
      expect(find.textContaining('просит подтвердить', findRichText: true), findsWidgets);
      expect(find.textContaining('DevOps', findRichText: true), findsWidgets);
      await shot(tester, 'ai-$name');
      await done(tester);
    });

    testWidgets('Поделиться ($name): что · кому · как', (tester) async {
      final m = _M();
      await host(tester, size, Builder(builder: (context) => Center(
          child: TextButton(
              onPressed: () => shareSheet(context, m, names: const ['Банк-клиент', '1С: Бухгалтерия']),
              child: const Text('go')))));
      await tester.tap(find.text('go'));
      for (var i = 0; i < 6; i++) {
        await tester.pump(const Duration(milliseconds: 150));
      }
      expect(tester.takeException(), isNull);
      await shot(tester, 'share-$name-pick');
      // Выбрали Ивана: по умолчанию файл — Telegram, пароль — почта.
      await tester.tap(find.text('Иван Петров — бухгалтер'));
      await tester.pump(const Duration(milliseconds: 300));
      expect(tester.takeException(), isNull);
      await shot(tester, 'share-$name');
      await tester.tap(find.text('Отправить'));
      for (var i = 0; i < 6; i++) {
        await tester.pump(const Duration(milliseconds: 150));
      }
      // Критичная запись — сначала PIN: пин-пад открылся поверх листа.
      expect(m.sent, isEmpty, reason: 'без PIN критичное не уходит');
      await done(tester);
    });

    testWidgets('Поделиться ($name): один канал — только с согласием', (tester) async {
      final m = _M();
      await host(tester, size, Builder(builder: (context) => Center(
          child: TextButton(
              onPressed: () => shareSheet(context, m, names: const ['Сайт — админка'], personId: 'p-2'),
              child: const Text('go')))));
      await tester.tap(find.text('go'));
      for (var i = 0; i < 6; i++) {
        await tester.pump(const Duration(milliseconds: 150));
      }
      expect(tester.takeException(), isNull);
      // У Анны только почта: оба канала — почта, есть предупреждение.
      expect(find.textContaining('Разрешить?'), findsOneWidget);
      await shot(tester, 'share-$name-same');
      await tester.tap(find.text('Отправить'));
      await tester.pump(const Duration(milliseconds: 300));
      expect(m.sent, isEmpty, reason: 'без согласия кнопка неактивна');
      await done(tester);
    });

    testWidgets('Карточка человека ($name)', (tester) async {
      final m = _M();
      await host(tester, size, Builder(builder: (context) => Center(
          child: TextButton(
              onPressed: () => personSheet(context, m, person: Map<String, dynamic>.from(_ivan)),
              child: const Text('go')))));
      await tester.tap(find.text('go'));
      for (var i = 0; i < 6; i++) {
        await tester.pump(const Duration(milliseconds: 150));
      }
      expect(tester.takeException(), isNull);
      expect(find.text('ipetrov'), findsOneWidget);
      await shot(tester, 'person-$name');
      await done(tester);
    });
  }

  testWidgets('Поделиться: обычные записи уходят без PIN, файл и пароль — разными каналами', (tester) async {
    final m = _M();
    await host(tester, const Size(1180, 820), Builder(builder: (context) => Center(
        child: TextButton(
            onPressed: () => shareSheet(context, m, names: const ['Сайт — админка'], personId: 'p-1'),
            child: const Text('go')))));
    await tester.tap(find.text('go'));
    for (var i = 0; i < 6; i++) {
      await tester.pump(const Duration(milliseconds: 150));
    }
    await tester.tap(find.text('Отправить'));
    for (var i = 0; i < 6; i++) {
      await tester.pump(const Duration(milliseconds: 150));
    }
    expect(m.sent, hasLength(1));
    final s = m.sent.single;
    expect(s['person'], 'p-1');
    expect(s['file'], {'kind': 'tg', 'account': 'main', 'chat': '42'});
    expect(s['phrase'], {'kind': 'mail', 'account': 'gmail', 'to': 'ivan.petrov@example.com'});
    expect(s['same'], isFalse);
    // Всплывашка «Отправлено» живёт пару секунд — дожидаемся её ухода.
    await tester.pump(const Duration(seconds: 3));
    await done(tester);
  });
}
