import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/i18n.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/comm_pane.dart';
import 'package:xfloat/screens/mail_rules.dart';
import 'package:xfloat/theme.dart';

final _rules = <Map<String, dynamic>>[
  {'id': 'r1', 'name': 'Ссылки входа', 'enabled': true, 'folder': 'INBOX',
   'match': {'from_contains': 'mail.vendor.example', 'subject_starts': 'Secure link to log in to Vendor'},
   'action': 'delete', 'older_than_hours': 24,
   'last': {'id': 'r1', 'name': 'Ссылки входа', 'matched': 3, 'moved': 3, 'to': 'Удаленные',
            'at': 1797156000, 'more': false}},
  {'id': 'r2', 'name': 'Счета поставщика', 'enabled': true, 'folder': 'INBOX',
   'match': {'from_contains': 'billing@'}, 'action': 'move_to:Счета', 'older_than_hours': 0,
   'last': {'id': 'r2', 'name': 'Счета поставщика', 'matched': 0, 'moved': 0, 'to': '', 'at': 1797156000,
            'need_touch': true, 'error': 'нужно касание'}},
  {'id': 'r3', 'name': 'Рассылки старше двух суток', 'enabled': false, 'folder': 'INBOX/Рассылки',
   'match': {'subject_contains': 'digest'}, 'action': 'delete', 'older_than_hours': 48},
];

class _M extends AppModel {
  final saved = <Map<String, dynamic>>[];
  final runs = <Map<String, dynamic>>[];
  _M() {
    status = const DaemonStatus(Gate.unlocked, records: 1, proof: 'touch');
    aiGrant = {'grants': []};
  }

  @override
  Future<Map<String, dynamic>> tgAccounts() async =>
      {'ok': true, 'installed': true, 'accounts': [], 'bots': []};

  // Google не подключён: в сокет службы тест не ходит.
  @override
  Future<Map<String, dynamic>> googleStatus() async => {'ok': true, 'clients': const [], 'accounts': const []};

  @override
  Future<List<Map<String, dynamic>>> mailAccounts() async => [
        {'id': 'acme', 'title': 'ai@acme.example', 'email': 'ai@acme.example', 'protocol': 'ews',
         'ews_url': 'https://mail.acme.example/EWS/Exchange.asmx', 'rules': _rules},
        {'id': 'gmail', 'title': 'Личная', 'email': 'ivan.petrov@example.com', 'imap_host': 'imap.gmail.com'},
      ];

  @override
  Future<Map<String, dynamic>> mailRules(String id) async =>
      {'ok': true, 'account': id, 'rules': _rules, 'every_min': 30};

  @override
  Future<Map<String, dynamic>> mailRuleSave(String id, Map<String, dynamic> rule) async {
    saved.add(rule);
    return {'ok': true, 'rules': _rules};
  }

  @override
  Future<Map<String, dynamic>> mailRulesRun(String id,
      {String? rule, Map<String, dynamic>? draft, bool dryRun = false}) async {
    runs.add({'rule': rule, 'draft': draft, 'dry': dryRun});
    if (draft != null) {
      return {'ok': true, 'dry_run': true, 'results': [
        {'id': 'r9', 'name': '', 'matched': 4, 'more': false, 'moved': 0, 'to': 'Счета', 'new_folder': true,
         'sample': ['Your receipt from Vendor Inc #2841-1170', 'Your receipt from Vendor Inc #2841-1169']},
      ]};
    }
    return {'ok': true, 'dry_run': dryRun, 'results': [
      {'id': 'r1', 'name': 'Ссылки входа', 'matched': 2, 'more': false, 'moved': dryRun ? 0 : 2, 'to': 'Удаленные'},
      {'id': 'r2', 'name': 'Счета поставщика', 'matched': 5, 'more': false, 'moved': dryRun ? 0 : 5, 'to': 'Счета',
       'new_folder': dryRun},
    ]};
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
    await tester.pump(const Duration(milliseconds: 400));
  }

  Future<void> settle(WidgetTester tester) async {
    for (var i = 0; i < 6; i++) {
      await tester.pump(const Duration(milliseconds: 120));
    }
  }

  /// Нижний край листа — внутри окна: ничего не уехало под край.
  void fits(WidgetTester tester, Size size, Finder last) {
    final r = tester.getRect(last);
    expect(r.bottom, lessThan(size.height), reason: 'низ листа ушёл под край окна');
    expect(r.right, lessThan(size.width));
  }

  for (final (name, size, compact) in const [
    ('narrow', Size(380, 620), true),
    ('wide', Size(1180, 820), false),
  ]) {
    testWidgets('Связь ($name): у ящика — кнопка правил с числом', (tester) async {
      final m = _M();
      await host(tester, size, CommPane(model: m, compact: compact));
      await settle(tester);
      // Узкое окно — по разделам: ящики живут в «Почте».
      if (compact) {
        await tester.tap(find.text(tr('acc_mail')));
        await settle(tester);
      }
      expect(tester.takeException(), isNull);
      expect(find.text(compact ? '3' : '${tr('mr_rules')} 3'), findsOneWidget);
      await shot(tester, 'comm-$name');
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.binding.setSurfaceSize(null);
    });

    testWidgets('Правила ($name): список, проба, форма — без прокрутки', (tester) async {
      final m = _M();
      final acc = (await m.mailAccounts()).first;
      await host(tester, size, Builder(builder: (context) => Center(
          child: TextButton(onPressed: () => mailRulesSheet(context, m, acc), child: const Text('go')))));
      await tester.tap(find.text('go'));
      await settle(tester);
      expect(tester.takeException(), isNull);
      expect(find.text('Ссылки входа'), findsOneWidget);
      expect(find.text('Счета поставщика'), findsOneWidget);
      expect(find.text(tr('mr_touch')), findsOneWidget, reason: 'критичная запись — «нужно касание»');
      expect(find.textContaining('→ ${tr('mr_trash')}'), findsNWidgets(2));
      expect(find.textContaining(trs('mr_age_d', 2)), findsOneWidget, reason: 'возраст агента — словами');
      fits(tester, size, find.text(tr('close')));
      await shot(tester, 'rules-$name');

      // Проба всех включённых: у правил — сколько подходит сейчас.
      await tester.tap(find.text(tr('tok_verify')));
      await settle(tester);
      expect(m.runs.last['dry'], isTrue);
      expect(find.text(trs('mr_found', 2)), findsOneWidget);
      expect(find.textContaining(tr('mr_new_folder')), findsOneWidget);
      await shot(tester, 'rules-$name-check');

      // Форма нового правила: «счета — в папку», проба черновика.
      await tester.tap(find.text(tr('mr_add')));
      await settle(tester);
      expect(find.text(tr('mr_new')), findsOneWidget);
      await tester.enterText(find.byType(TextField).at(2), 'billing@');
      await tester.enterText(find.byType(TextField).at(4), 'Счета');
      await tester.pump();
      await tester.tap(find.text(tr('mr_age_1d')));
      await tester.pump();
      await tester.tap(find.text(tr('tok_verify')));
      await settle(tester);
      expect(tester.takeException(), isNull);
      final d = m.runs.last['draft'] as Map;
      expect(d['action'], 'move_to:Счета');
      expect(d['older_than_hours'], 24);
      expect((d['match'] as Map)['from_contains'], 'billing@');
      expect(find.textContaining(trs('mr_found', 4)), findsOneWidget);
      fits(tester, size, find.text(tr('save')));
      await shot(tester, 'rules-$name-form');

      // Удаление: без папки «куда», тема — «содержит».
      await tester.tap(find.text(tr('delete')));
      await tester.tap(find.text(tr('mr_subj_has')));
      await tester.enterText(find.byType(TextField).at(3), 'digest');
      await tester.pump();
      await tester.tap(find.text(tr('save')));
      await settle(tester);
      final s = m.saved.last;
      expect(s['action'], 'delete');
      expect((s['match'] as Map)['subject_contains'], 'digest');
      expect((s['match'] as Map).containsKey('subject_starts'), isFalse);
      expect(find.text(tr('mr_new')), findsNothing, reason: 'после сохранения — снова список');
      await tester.pump(const Duration(seconds: 3)); // всплывашка «Сохранено» уходит сама
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.binding.setSurfaceSize(null);
    });
  }

  test('правило словами и его итог', () {
    final line = ruleLine(_rules[0]);
    expect(line, contains('mail.vendor.example'));
    expect(line, contains(trs('mr_age_d', 1)));
    expect(line, endsWith('→ ${tr('mr_trash')}'));
    expect(ruleLine(_rules[1]), endsWith('→ Счета'));
    expect(ruleLine(_rules[1]), contains(tr('mr_age_0')));
    expect(ruleAge(6), trs('mr_age_h', 6));
    expect(ruleStatus(_rules[1], null), (tr('mr_touch'), 1));
    expect(ruleStatus(_rules[2], null).$1, tr('mr_never'));
    expect(ruleStatus(_rules[0], null).$1, contains(trs('mr_moved', 3)));
    expect(ruleStatus(const {}, {'matched': 7, 'more': true}).$1, trs('mr_found', '7+'));
    expect(ruleStatus(const {}, {'error': 'x', 'need_touch': true}), (tr('mr_touch'), 2));
  });
}
