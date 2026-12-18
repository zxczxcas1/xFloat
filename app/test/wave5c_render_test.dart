// Волна 5C: окно смены пароля с выбором вида (Linux, PostgreSQL, Forgejo,
// Proxmox, Windows) — на выдуманных данных, без службы.
//
// Снимки: `XFLOAT_SHOTS=1 XFLOAT_SHOTS_DIR=<папка> flutter test
// test/wave5c_render_test.dart` — иначе в build/screens/.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/pw_change.dart';
import 'package:xfloat/theme.dart';

const _pg = VaultRecord('Postgres — прод', 'db', 'norm', '', 'work', ['pass'], 'db.example.lan', '', '', 0, false,
    false, 0, false, false, false, [
  Access('s1', 'ssh', 'root', 'norm', ['pass', 'ssh']),
  Access('d1', 'db', 'app', 'norm', ['pass'], addr: 'db.example.lan:5432'),
]);

const _git = VaultRecord('Forgejo — офис', 'web', 'norm', '', 'work', ['pass'], 'https://git.example.com', '', '', 0,
    false, false, 0, false, false, false, [
  Access('w1', 'web', 'deploy', 'norm', ['pass']),
]);

class _M extends AppModel {
  final List<Map<String, dynamic>> asked = [];
  _M() {
    status = const DaemonStatus(Gate.unlocked, records: 2, proof: 'touch');
    records = const [_pg, _git];
  }

  @override
  Future<Map<String, dynamic>> pwBackendInfo(VaultRecord r) async {
    Map<String, dynamic> ways(Map<String, String?> via) => {
          for (final b in ['linux', 'postgres', 'forgejo', 'proxmox', 'windows'])
            b: via[b] == null
                ? {'ok': false, 'why': 'нет нужного входа'}
                : {'ok': true, 'via': via[b]},
        };
    if (r.name == _pg.name) {
      return {
        'ok': true,
        'targets': [
          {'access': 's1', 'auto': 'linux', 'saved': null,
           'ways': ways({'linux': 'SSH root@db.example.lan:22 · chpasswd'})},
          {'access': 'd1', 'auto': 'postgres', 'saved': null,
           'ways': ways({'linux': 'SSH app@db.example.lan:5432 · chpasswd',
             'postgres': 'роль app · через SSH root@db.example.lan от имени postgres'})},
        ],
      };
    }
    return {
      'ok': true,
      'targets': [
        {'access': 'w1', 'auto': 'forgejo', 'saved': null, 'ways': {
          'linux': {'ok': true, 'via': 'SSH deploy@git.example.com:22 · chpasswd'},
          'postgres': {'ok': false, 'why': 'у входа нет адреса базы'},
          'forgejo': {'ok': false,
            'why': 'для Forgejo нужен токен администратора: вход «Токены» в карточке (права write:admin)'},
          'proxmox': {'ok': true, 'via': 'https://git.example.com:8006 · deploy@pam'},
          'windows': {'ok': true, 'via': 'WinRM http://git.example.com:5985/wsman · deploy'},
        }},
      ],
    };
  }

  @override
  Future<Map<String, dynamic>> pwOnServer(VaultRecord r, String? access, {String? backend}) async {
    asked.add({'name': r.name, 'access': access, 'backend': backend});
    return {'ok': true, 'verified': false, 'note': 'вход паролем на сервере закрыт, проверить нечем'};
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

  Future<void> pump(WidgetTester tester, [int n = 6]) async {
    for (var i = 0; i < n; i++) {
      await tester.pump(const Duration(milliseconds: 150));
    }
  }

  Future<void> open(WidgetTester tester, Size size, _M m, VaultRecord r) async {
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
            child: TextButton(onPressed: () => pwChangeSheet(context, m, r), child: const Text('go')))),
      ),
    ));
    await tester.tap(find.text('go'));
    await pump(tester);
  }

  Future<void> done(WidgetTester tester) async {
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.binding.setSurfaceSize(null);
  }

  for (final (name, size) in const [('narrow', Size(380, 620)), ('wide', Size(1180, 820))]) {
    testWidgets('Смена пароля ($name): PostgreSQL узнан по входу', (tester) async {
      final m = _M();
      await open(tester, size, m, _pg);
      expect(tester.takeException(), isNull);
      // Первый вход — SSH: Linux узнан, путь показан.
      expect(find.textContaining('chpasswd', findRichText: true), findsOneWidget);
      await tester.tap(find.text('app · БД'));
      await pump(tester, 3);
      expect(tester.takeException(), isNull);
      expect(find.textContaining('от имени postgres', findRichText: true), findsOneWidget);
      expect(find.textContaining('узнано по входу', findRichText: true), findsOneWidget);
      for (final b in ['Linux', 'PostgreSQL', 'Forgejo', 'Proxmox', 'Windows']) {
        expect(find.text(b), findsOneWidget, reason: b);
      }
      await shot(tester, 'pw-change-$name-postgres');
      // Без прокрутки: «Закрыть» внизу видна целиком.
      final close = tester.getRect(find.text('Закрыть'));
      expect(close.bottom, lessThan(size.height), reason: 'низ окна ушёл под край');
      // Смена уходит с выбранным видом; «не проверено» — с причиной.
      await tester.tap(find.text('Сменить на сервере'));
      await pump(tester, 3);
      expect(m.asked.single['backend'], 'postgres');
      expect(m.asked.single['access'], 'd1');
      expect(find.textContaining('вход новым не проверен: вход паролем', findRichText: true), findsOneWidget);
      await shot(tester, 'pw-change-$name-postgres-done');
      await done(tester);
    });

    testWidgets('Смена пароля ($name): Forgejo без токена — понятно, чего нет', (tester) async {
      final m = _M();
      await open(tester, size, m, _git);
      expect(tester.takeException(), isNull);
      expect(find.textContaining('токен администратора', findRichText: true), findsOneWidget);
      await shot(tester, 'pw-change-$name-forgejo');
      // Кнопка смены неактивна: путь не готов.
      await tester.tap(find.text('Сменить на сервере'));
      await pump(tester, 2);
      expect(m.asked, isEmpty);
      // Снять выбор — остаётся ручной путь.
      await tester.tap(find.text('Forgejo'));
      await pump(tester, 2);
      expect(find.text('Сменить на сервере'), findsNothing);
      expect(find.text('Создать новый пароль'), findsOneWidget);
      await shot(tester, 'pw-change-$name-manual');
      await done(tester);
    });
  }
}
