// «Связь» и лист выдачи с Telegram по аккаунтам — на выдуманных данных:
// два аккаунта Telegram, бот для агентов и бот уведомлений, два ящика.
// Служба не нужна: модель отдаёт ответы сама, в сокет никто не ходит.
//
// Снимки: `XFLOAT_SHOTS=1 XFLOAT_SHOTS_DIR=<папка> flutter test
// test/comm_render_test.dart` — иначе в build/screens/.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/i18n.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/ai_claude.dart';
import 'package:xfloat/screens/comm_pane.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/rail.dart';

class _M extends AppModel {
  _M() {
    status = const DaemonStatus(Gate.unlocked, records: 3, proof: 'touch');
    records = const [
      VaultRecord('Telegram · @helper_bot', 'web', 'norm', '@helper_bot', 'personal', ['token'],
          'api.telegram.org'),
    ];
    aiGrant = {
      'grants': [
        {'who': 'claude', 'until': null, 'scope': {'kind': 'all', 'values': []},
         'tg': ['main/*', 'helper_bot/Лена'], 'mail': ['gmail/*'],
         'google': ['ivan.petrov@example.com/gmail', 'ivan.petrov@example.com/drive#share']},
        {'who': '', 'until': null, 'scope': {'kind': 'all', 'values': []},
         'tg': ['Мама'], 'mail': []},
      ]
    };
  }

  @override
  Future<Map<String, dynamic>> tgAccounts() async => {
        'ok': true, 'installed': true, 'keys': true,
        'accounts': [
          {'account': 'main', 'title': '', 'kind': 'user', 'state': 'ready',
           'me': {'name': 'Иван Петров', 'username': 'ipetrov', 'phone_masked': '+7••••••••00'}},
          {'account': 'rabochiy', 'title': 'Рабочий', 'kind': 'user', 'state': 'need_code'},
        ],
        'bots': [
          {'account': 'notify', 'kind': 'bot', 'notify': true, 'state': 'ready',
           'username': 'demo_bot', 'title': 'Telegram bot'},
          {'account': 'helper_bot', 'kind': 'bot', 'state': 'ready', 'username': 'helper_bot',
           'title': 'Помощник', 'chats': 3},
        ],
      };

  @override
  Future<List<Map<String, dynamic>>> mailAccounts() async => [
        {'id': 'gmail', 'title': 'Личная', 'email': 'ivan.petrov@example.com', 'imap_host': 'imap.gmail.com'},
        {'id': 'work', 'title': '', 'email': 'i.petrov@example.com', 'imap_host': 'mail.example.com'},
      ];

  @override
  Future<Map<String, dynamic>> googleStatus() async => {
        'ok': true,
        'clients': [{'record': 'Google OAuth · demo-project', 'project': 'demo-project', 'in_vault': true}],
        'accounts': [
          {'email': 'ivan.petrov@example.com', 'services': ['gmail', 'drive', 'docs', 'sheets'], 'filters': true, 'crit': false},
          {'email': 'office@petrov.dev.example', 'services': ['drive', 'calendar'], 'filters': false, 'crit': true},
        ],
      };

  @override
  Future<List<Map<String, dynamic>>> tgChats({int limit = 100, String? account}) async => switch (account) {
        'helper_bot' => [
            {'id': 42, 'title': 'Лена', 'kind': 'private', 'unread': 0},
            {'id': -5, 'title': 'Семья', 'kind': 'group', 'unread': 0},
          ],
        _ => [
            for (final (i, t) in ['Мама', 'Работа — общий', 'Новости ИТ', 'Лена'].indexed)
              {'id': i + 1, 'title': t, 'kind': 'private', 'unread': i},
          ],
      };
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
    // Окно того же размера, что поверхность: лист берёт высоту из
    // MediaQuery, и без этого он мерился бы тестовым окном 800×600.
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(MaterialApp(
      theme: ThemeData(extensions: [settings.tk], scaffoldBackgroundColor: settings.tk.ground),
      // Граница снимка — над навигатором: лист выдачи живёт в его слое.
      builder: (context, nav) => RepaintBoundary(key: key, child: nav),
      home: Scaffold(backgroundColor: settings.tk.ground, body: child),
    ));
    await tester.pump(const Duration(milliseconds: 400));
  }

  // Рельс рядом с панелью — как в окне: видно, что «Связь» — свой блок.
  Widget withRail(Widget pane) => Row(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Rail(
          top: const [
            RailItem('globe', 'Web'), RailItem('term', 'SSH'),
            RailItem('lock', 'res'), RailItem('key', 'keys'), RailItem('shield', 'acc'),
            RailItem('swap', 'work'), RailItem('rotate', 'rot'),
            RailItem('plane', 'comm'),
          ],
          bottom: const [RailItem('help', 'help'), RailItem('sliders', 'set')],
          current: 7,
          sepAfter: const {1, 6},
          onPick: (_) {},
        ),
        Expanded(child: pane),
      ]);

  for (final (name, size, compact) in const [
    ('narrow', Size(380, 620), true),
    ('wide', Size(1180, 820), false),
  ]) {
    testWidgets('Связь ($name): всё на месте и ничего не вылезает', (tester) async {
      final m = _M();
      await host(tester, size, withRail(CommPane(model: m, compact: compact)));
      await tester.pump(const Duration(milliseconds: 400));
      expect(tester.takeException(), isNull);
      // Без прокрутки: последняя карточка видна целиком.
      void fits(Finder f) {
        expect(tester.getRect(f.last).bottom, lessThan(size.height), reason: 'нижняя карточка ушла под край');
      }
      // Два аккаунта и оба бота.
      expect(find.text('Иван Петров'), findsOneWidget);
      expect(find.text('Рабочий'), findsOneWidget);
      expect(find.text('@helper_bot'), findsOneWidget);
      expect(find.text('@demo_bot'), findsOneWidget);
      if (compact) {
        // Узкое окно — по разделу: Telegram, почта, Google.
        expect(find.textContaining('claude', findRichText: true), findsNWidgets(2));
        await shot(tester, 'comm-$name');
        fits(find.text('@helper_bot'));
        await tester.tap(find.text(tr('acc_mail')));
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pump(const Duration(milliseconds: 300));
        expect(find.text('Личная'), findsOneWidget);
        expect(find.textContaining('claude', findRichText: true), findsNWidgets(1));
        await shot(tester, 'comm-$name-mail');
        fits(find.text('i.petrov@example.com', findRichText: true));
        await tester.tap(find.text(tr('gg_title')).first);
        await tester.pump(const Duration(milliseconds: 300));
        await tester.pump(const Duration(milliseconds: 300));
        expect(find.text('ivan.petrov@example.com'), findsOneWidget);
        expect(find.text('office@petrov.dev.example'), findsOneWidget);
        // claude — к Gmail и Диску первого аккаунта; второй закрыт.
        expect(find.textContaining('claude', findRichText: true), findsNWidgets(1));
        await shot(tester, 'comm-$name-google');
        fits(find.text('office@petrov.dev.example'));
      } else {
        // Широкое окно — двумя колонками: всё сразу.
        expect(find.text('Личная'), findsOneWidget);
        expect(find.text('ivan.petrov@example.com'), findsOneWidget);
        // Кто допущен: claude — к основному аккаунту, боту, ящику Gmail и
        // Google; старая выдача «Мама» без аккаунта — у основного.
        expect(find.textContaining('claude', findRichText: true), findsNWidgets(4));
        await shot(tester, 'comm-$name');
        fits(find.text('i.petrov@example.com', findRichText: true));
        fits(find.text('@helper_bot'));
      }
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.binding.setSurfaceSize(null);
    });

    testWidgets('Лист выдачи ($name): Telegram по аккаунтам', (tester) async {
      final m = _M();
      await host(tester, size, Builder(builder: (context) => Center(
          child: TextButton(
              onPressed: () => aiGrantSheet(context, m, request: {'agent': 'claude', 'reason': ''}),
              child: const Text('go')))));
      await tester.tap(find.text('go'));
      for (var i = 0; i < 6; i++) {
        await tester.pump(const Duration(milliseconds: 150));
      }
      expect(tester.takeException(), isNull);
      // Группы: два аккаунта и бот; бота уведомлений нет.
      expect(find.textContaining('Иван Петров:'), findsOneWidget);
      expect(find.textContaining('Рабочий:'), findsOneWidget);
      expect(find.textContaining('@helper_bot:'), findsOneWidget);
      expect(find.textContaining('demo_bot'), findsNothing);
      expect(find.textContaining('Личная:'), findsOneWidget);
      // Google — по аккаунтам: оба входа, у второго ничего не выбрано.
      expect(find.textContaining('ivan.petrov@example.com:'), findsOneWidget);
      expect(find.textContaining('office@petrov.dev.example:'), findsOneWidget);
      await shot(tester, 'grant-$name');
      // Низ листа — почта по ящикам и Google.
      await tester.ensureVisible(find.textContaining('office@petrov.dev.example:'));
      await tester.pump(const Duration(milliseconds: 300));
      expect(tester.takeException(), isNull);
      await shot(tester, 'grant-$name-bottom');
      Navigator.of(tester.element(find.textContaining('Рабочий:'))).pop(false);
      await tester.pump(const Duration(milliseconds: 400));
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.binding.setSurfaceSize(null);
    });
  }

  test('кого задевает выдача — как у службы', () {
    expect(commTouches(['*'], 'work'), isTrue);
    expect(commTouches(['work/*'], 'work'), isTrue);
    expect(commTouches(['Work/42'], 'work'), isTrue);
    expect(commTouches(['main/*'], 'work'), isFalse);
    expect(commTouches(['Мама'], 'main', bare: true), isTrue);
    expect(commTouches(['Мама'], 'work'), isFalse);
  });
}
