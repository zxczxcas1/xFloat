// «Поделиться» из списков входов и карточка со всеми входами — на
// выдуманных данных, без службы. Имена выдуманы.
//
// Снимки: `XFLOAT_SHOTS=1 XFLOAT_SHOTS_DIR=<папка> flutter test
// test/share2_render_test.dart` — иначе в build/screens/.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/access_list_pane.dart';
import 'package:xfloat/screens/share_sheet.dart';
import 'package:xfloat/theme.dart';

const _ivan = {
  'id': 'p-1', 'name': 'Иван Петров', 'position': 'администратор',
  'telegram': {'account': 'main', 'chat': '42', 'title': 'Иван П.'},
  'email': 'ivan.petrov@example.com',
};

/// Карточка «Plesk · прод»: панель (обычная, с 2FA), WordPress и SSH root
/// (критичный, с закрытым ключом, через бастион).
const _plesk = VaultRecord('Plesk · прод', 'srv', 'norm', 'admin', 'work', ['pass', 'ssh'], 'docs.example.net', '',
    '', 0, false, false, 0, false, false, false, [
  Access('w1', 'web', 'admin', 'norm', ['pass', 'totp'], addr: 'docs.example.net:8443', label: 'панель', hasTotp: true,
      isSet: true),
  Access('w2', 'web', 'editor', 'norm', ['pass'], addr: 'docs.example.net', label: 'WordPress', isSet: true),
  Access('s1', 'ssh', 'root', 'crit', ['ssh'], label: 'прод', jump: 'Бастион', keyFp: 'SHA256:Qx7…', isSet: true),
], 'w1');

class _M extends AppModel {
  final List<Map<String, dynamic>> sent = [];
  _M() {
    status = const DaemonStatus(Gate.unlocked, records: 3, proof: 'touch');
    records = const [
      _plesk,
      VaultRecord('CRM отдела', 'web', 'norm', 'manager', 'work', ['pass'], 'crm.example.net'),
      VaultRecord('Бастион', 'srv', 'norm', 'jump', 'work', ['ssh'], '10.0.0.1'),
    ];
  }

  @override
  Future<Map<String, dynamic>> peopleList() async => {'ok': true, 'people': [_ivan], 'shares': const []};

  @override
  Future<Map<String, dynamic>> tgAccounts() async => {
        'ok': true, 'installed': true,
        'accounts': [
          {'account': 'main', 'title': '', 'kind': 'user', 'state': 'ready', 'me': {'name': 'Владелец'}},
        ],
        'bots': const [],
      };

  // Google не подключён: в сокет службы тест не ходит.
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
    sent.add({'names': names, 'person': person, 'only': only, 'message': message});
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

  Future<void> settle(WidgetTester tester) async {
    for (var i = 0; i < 6; i++) {
      await tester.pump(const Duration(milliseconds: 150));
    }
  }

  Future<void> done(WidgetTester tester) async {
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.binding.setSurfaceSize(null);
  }

  for (final (name, size, compact) in const [
    ('narrow', Size(380, 620), true),
    ('wide', Size(1180, 820), false),
  ]) {
    testWidgets('Веб ($name): «Поделиться» у входа открывает лист с этим входом', (tester) async {
      final m = _M();
      await host(tester, size, AccessListPane(model: m, type: 'web', compact: compact));
      expect(tester.takeException(), isNull);
      await shot(tester, 'web-list-$name');
      // Кнопка «Поделиться» у входа «WordPress» (вторая строка Plesk).
      // Строки: панель, WordPress, CRM — у каждой своя кнопка; в узком
      // окне — «Ещё» с меню, где «Поделиться» — пункт.
      if (compact) {
        expect(find.byTooltip('Ещё'), findsNWidgets(3));
        await tester.tap(find.byTooltip('Ещё').at(1));
        await settle(tester);
        await shot(tester, 'web-list-$name-menu');
        await tester.tap(find.text('Поделиться'));
      } else {
        expect(find.byTooltip('Поделиться'), findsNWidgets(3));
        await tester.tap(find.byTooltip('Поделиться').at(1));
      }
      await settle(tester);
      expect(tester.takeException(), isNull);
      // Выбран «Только этот вход», и это WordPress.
      expect(find.text('Только этот вход'), findsOneWidget);
      expect(find.text('Все входы · 3'), findsOneWidget);
      await shot(tester, 'share-from-row-$name');
      await tester.tap(find.text('Иван Петров — администратор'));
      await tester.pump(const Duration(milliseconds: 300));
      await shot(tester, 'share-from-row-$name-person');
      // Сообщение к файлу: свёрнуто строкой, раскрывается полем.
      await tester.ensureVisible(find.text('Добавить сообщение'));
      await tester.tap(find.text('Добавить сообщение'));
      await settle(tester);
      await tester.enterText(find.byType(TextField).last, 'Вход: https://plesk.example/ — логин в записи');
      await settle(tester);
      expect(tester.takeException(), isNull);
      await shot(tester, 'share-msg-$name');
      await tester.tap(find.text('Отправить'));
      await settle(tester);
      expect(m.sent.single['only'], {'Plesk · прод': 'w2'}, reason: 'уходит только WordPress');
      expect(m.sent.single['message'], 'Вход: https://plesk.example/ — логин в записи');
      await tester.pump(const Duration(seconds: 3));
      await done(tester);
    });

    testWidgets('Поделиться ($name): карточка со всеми входами', (tester) async {
      final m = _M();
      await host(tester, size, Builder(builder: (context) => Center(
          child: TextButton(
              onPressed: () => shareSheet(context, m, names: const ['Plesk · прод', 'CRM отдела'], personId: 'p-1'),
              child: const Text('go')))));
      await tester.tap(find.text('go'));
      await settle(tester);
      expect(tester.takeException(), isNull);
      // Каждый вход строкой: подпись, логин@адрес; у SSH — ключ и касание.
      expect(find.textContaining('панель · admin@docs.example.net:8443'), findsOneWidget);
      expect(find.textContaining('прод · root@docs.example.net'), findsOneWidget);
      expect(find.byTooltip('С закрытым ключом SSH'), findsOneWidget);
      expect(find.byTooltip('С кодом 2FA'), findsOneWidget);
      await shot(tester, 'share-card-$name');
      // Критичный вход в карточке — PIN перед отправкой.
      await tester.tap(find.text('Отправить'));
      await settle(tester);
      expect(m.sent, isEmpty, reason: 'без PIN критичное не уходит');
      await done(tester);
    });
  }

  testWidgets('Один вход: выбрать другой и вернуться ко всей карточке', (tester) async {
    final m = _M();
    await host(tester, const Size(1180, 820), Builder(builder: (context) => Center(
        child: TextButton(
            onPressed: () => shareSheet(context, m, names: const ['Plesk · прод'], personId: 'p-1',
                only: const {'Plesk · прод': 'w1'}),
            child: const Text('go')))));
    await tester.tap(find.text('go'));
    await settle(tester);
    // Только обычная панель — PIN не нужен, уходит сразу.
    await tester.tap(find.text('Отправить'));
    await settle(tester);
    expect(m.sent.single['only'], {'Plesk · прод': 'w1'});
    await tester.pump(const Duration(seconds: 3));
    // Снова: выбираем WordPress строкой, затем «Все входы» — карточка целиком.
    m.sent.clear();
    await tester.tap(find.text('go'));
    await settle(tester);
    await tester.tap(find.textContaining('WordPress · editor@'));
    await tester.pump(const Duration(milliseconds: 200));
    await tester.tap(find.text('Отправить'));
    await settle(tester);
    expect(m.sent.single['only'], {'Plesk · прод': 'w2'});
    await tester.pump(const Duration(seconds: 3));
    m.sent.clear();
    await tester.tap(find.text('go'));
    await settle(tester);
    await tester.tap(find.text('Все входы · 3'));
    await tester.pump(const Duration(milliseconds: 200));
    await tester.tap(find.text('Отправить'));
    await settle(tester);
    expect(m.sent, isEmpty, reason: 'вся карточка — с критичным SSH, сначала PIN');
    await done(tester);
  });
}
