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
import 'package:xfloat/theme.dart';

class _M extends AppModel {
  /// Что лист попросил у службы — по одному словарю на выдачу.
  final asked = <Map<String, dynamic>>[];

  _M() {
    status = const DaemonStatus(Gate.unlocked, records: 3, proof: 'touch');
    records = const [
      VaultRecord('Сайт — прод', 'srv', 'crit', 'deploy', 'Работа/Серверы', ['pass', 'ssh'],
          '192.0.2.75'),
      VaultRecord('Git', 'srv', 'norm', 'git', 'Работа/Серверы', ['ssh'], '198.51.100.27'),
      VaultRecord('Keycloak', 'web', 'crit', 'admin', 'Работа/Сервисы', ['pass'], 'gate.example.com'),
    ];
    // У другого агента доступ уже есть: новому он не достаётся.
    aiGrant = {
      'grants': [
        {'who': 'Claude Code · notes', 'until': null, 'scope': {'kind': 'all', 'values': []},
         'tg': [], 'mail': []},
      ]
    };
  }

  @override
  Future<Map<String, dynamic>> aiGrantAccess(
      {required int minutes, required String kind,
      List<String> values = const [], required bool reveal, bool edit = false,
      bool once = false, String who = '', int? req,
      List<String> tg = const [], List<String> mail = const [],
      List<String> google = const [], bool auto = false}) async {
    asked.add({
      'minutes': minutes, 'kind': kind, 'values': values, 'reveal': reveal, 'edit': edit,
      'once': once, 'who': who, 'req': req, 'tg': tg, 'mail': mail, 'google': google,
      'auto': auto,
    });
    return {'ok': true};
  }

  @override
  Future<Map<String, dynamic>> tgAccounts() async => {'ok': true, 'accounts': [], 'bots': []};
  @override
  Future<List<Map<String, dynamic>>> mailAccounts() async => [];
  @override
  Future<Map<String, dynamic>> googleStatus() async => {'ok': true, 'clients': [], 'accounts': []};
}

const _ask = {
  'agent': 'Claude Code · site',
  'reason': 'Выкатить правку сайта на прод и посмотреть журнал',
  'id': 7,
  'peer': {'parent': 'claude', 'pid': 48211, 'cwd': '/Users/me/projects/site'},
};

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

  setUp(() {
    // Что выбрали в прошлый раз, лист берёт из настроек окна; на диск в
    // проверке не пишем.
    liveSettings = null;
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

  /// Открыть лист нового агента; вернуть модель и то, чем лист кончился.
  Future<(_M, List<bool>)> open(WidgetTester tester, Size size) async {
    final m = _M();
    final done = <bool>[];
    await tester.binding.setSurfaceSize(size);
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(MaterialApp(
      theme: ThemeData(extensions: [settings.tk], scaffoldBackgroundColor: settings.tk.ground),
      builder: (context, nav) => RepaintBoundary(key: key, child: nav),
      home: Scaffold(
          backgroundColor: settings.tk.ground,
          body: Builder(builder: (context) => Center(
              child: TextButton(
                  onPressed: () async => done.add(await aiGrantSheet(context, m, request: _ask)),
                  child: const Text('go'))))),
    ));
    await tester.tap(find.text('go'));
    for (var i = 0; i < 6; i++) {
      await tester.pump(const Duration(milliseconds: 150));
    }
    return (m, done);
  }

  Future<void> close(WidgetTester tester) async {
    for (var i = 0; i < 6; i++) {
      await tester.pump(const Duration(milliseconds: 150));
    }
    // «Доступ выдан» висит 2,4 с — даём уведомлению уйти самому.
    await tester.pump(const Duration(seconds: 3));
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.binding.setSurfaceSize(null);
  }

  for (final (name, size) in const [
    ('narrow', Size(380, 620)),
    ('wide', Size(1180, 820)),
  ]) {
    testWidgets('Лист выдачи ($name): три строки и всё без прокрутки', (tester) async {
      await open(tester, size);
      // Снимок — первым: им же снимается «как было» на прежнем коде.
      await shot(tester, 'grant-new-$name');
      expect(tester.takeException(), isNull);
      expect(find.text(tr('ai_mcp_p_full')), findsOneWidget);
      expect(find.text(tr('ai_mcp_p_use')), findsOneWidget);
      expect(find.text(tr('ai_mcp_p_custom')), findsOneWidget);
      // Кто просит и что о нём проверила служба — на месте.
      expect(find.textContaining('Claude Code · site'), findsWidgets);
      // Без прокрутки: в простом виде прокручивать нечего вовсе.
      expect(find.byType(SingleChildScrollView), findsNothing);
      for (final f in [find.text(tr('ai_mcp_p_custom')), find.text(tr('ai_mcp_grant'))]) {
        final r = tester.getRect(f);
        expect(r.top, greaterThanOrEqualTo(0));
        expect(r.bottom, lessThanOrEqualTo(size.height), reason: 'ушло под край окна');
      }
      Navigator.of(tester.element(find.text(tr('ai_mcp_grant')))).pop(false);
      await close(tester);
    });
  }

  testWidgets('«Полный доступ» — два нажатия, и уходит всё сразу', (tester) async {
    final (m, done) = await open(tester, const Size(380, 620));
    await tester.tap(find.text(tr('ai_mcp_p_full')));
    await tester.pump(const Duration(milliseconds: 200));
    await shot(tester, 'grant-new-narrow-full');
    expect(tester.takeException(), isNull);
    expect(tester.getRect(find.text(tr('ai_mcp_grant'))).bottom, lessThanOrEqualTo(620));
    await tester.tap(find.text(tr('ai_mcp_grant')));
    await close(tester);
    expect(done, [true]);
    expect(m.asked, hasLength(1));
    final a = m.asked.single;
    expect(a['minutes'], 0, reason: 'пока не отзову');
    expect(a['kind'], 'all');
    expect(a['reveal'], isTrue);
    expect(a['edit'], isTrue);
    expect(a['once'], isTrue);
    expect(a['tg'], ['*']);
    expect(a['mail'], ['*']);
    expect(a['google'], ['*']);
    expect(a['auto'], isFalse, reason: 'без вопроса — только по галочке');
    // Доступ уходит тому, кто спросил, и ровно по тому запросу.
    expect(a['who'], 'Claude Code · site');
    expect(a['req'], 7);
  });

  testWidgets('без выбора — как раньше: час, без показа, правки и связи', (tester) async {
    final (m, done) = await open(tester, const Size(380, 620));
    await tester.tap(find.text(tr('ai_mcp_grant')));
    await close(tester);
    expect(done, [true]);
    final a = m.asked.single;
    expect(a['minutes'], 60);
    expect(a['kind'], 'all');
    expect(a['reveal'], isFalse);
    expect(a['edit'], isFalse);
    expect(a['once'], isTrue);
    expect(a['tg'], isEmpty);
    expect(a['mail'], isEmpty);
    expect(a['google'], isEmpty);
  });

  testWidgets('выбор запоминается: в следующий раз «Полный» уже отмечен', (tester) async {
    final s = AppSettings()..grantPreset = 'full';
    liveSettings = s;
    final (m, done) = await open(tester, const Size(380, 620));
    await tester.tap(find.text(tr('ai_mcp_grant')));
    await close(tester);
    liveSettings = null;
    expect(done, [true]);
    expect(m.asked.single['reveal'], isTrue);
    expect(m.asked.single['minutes'], 0);
  });

  testWidgets('«Без вопроса»: галочка уходит службе и запоминается', (tester) async {
    final s = AppSettings()..grantPreset = 'full'..grantAuto = true;
    liveSettings = s;
    final (m, _) = await open(tester, const Size(380, 620));
    await shot(tester, 'grant-new-narrow-auto');
    expect(find.text(tr('ai_mcp_auto')), findsOneWidget);
    await tester.tap(find.text(tr('ai_mcp_grant')));
    await close(tester);
    expect(m.asked.single['auto'], isTrue);
    // «Только пользоваться» связь не открывает: галочки нет, и она не уходит.
    final (m2, _) = await open(tester, const Size(380, 620));
    await tester.tap(find.text(tr('ai_mcp_p_use')));
    await tester.pump(const Duration(milliseconds: 200));
    expect(find.text(tr('ai_mcp_auto')), findsNothing);
    Navigator.of(tester.element(find.text(tr('ai_mcp_grant')))).pop(false);
    await close(tester);
    liveSettings = null;
    expect(m2.asked, isEmpty);
  });

  testWidgets('Enter выдаёт то, что отмечено', (tester) async {
    final (m, done) = await open(tester, const Size(380, 620));
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await close(tester);
    expect(done, [true]);
    expect(m.asked.single['minutes'], 60);
  });

  testWidgets('«Настроить…» открывает прежние настройки, и можно вернуться', (tester) async {
    final (m, done) = await open(tester, const Size(380, 620));
    await tester.tap(find.text(tr('ai_mcp_p_custom')));
    await tester.pump(const Duration(milliseconds: 300));
    expect(tester.takeException(), isNull);
    expect(find.text(tr('ai_mcp_reveal')), findsOneWidget);
    expect(find.text(tr('ai_mcp_p_full')), findsNothing);
    await shot(tester, 'grant-new-narrow-custom');
    await tester.tap(find.text(tr('ai_mcp_p_back')));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text(tr('ai_mcp_p_full')), findsOneWidget);
    Navigator.of(tester.element(find.text(tr('ai_mcp_grant')))).pop(false);
    await close(tester);
    expect(done, [false]);
    expect(m.asked, isEmpty);
  });
}
