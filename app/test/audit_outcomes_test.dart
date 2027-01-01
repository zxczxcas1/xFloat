import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/i18n.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/audit_sheet.dart';
import 'package:xfloat/theme.dart';

const _events = <Map<String, dynamic>>[
  {'ts': 1798444800, 'ev': 'ai_use', 'said': 'ИИ поработал с записью', 'target': 'Сайт — прод',
   'detail': 'ssh: grep -c error /var/log/app.log · код выхода: 1', 'who': 'ai',
   'client': 'ai:Claude Code · site', 'ok': false, 'res': 'err'},
  {'ts': 1798444740, 'ev': 'ai_use', 'said': 'ИИ поработал с записью', 'target': 'Keycloak',
   'detail': 'ssh: ls · записи «Keycloak» нет в пределах выданного доступа', 'who': 'ai',
   'client': 'ai:Claude Code · site', 'ok': false, 'res': 'deny'},
  {'ts': 1798444680, 'ev': 'key_grant', 'said': 'Ключ поставлен на сервер', 'target': 'Git',
   'detail': 'key_deploy:  · 12 с · ssh: connect to host 198.51.100.27 port 22: Connection refused',
   'who': 'ai', 'client': 'ai:Claude Code · site', 'ok': false, 'res': 'err'},
  {'ts': 1798444620, 'ev': 'ai_use', 'said': 'ИИ поработал с записью', 'target': 'Сайт — прод',
   'detail': 'ssh: systemctl status app', 'who': 'ai', 'client': 'ai:Claude Code · site',
   'ok': true, 'res': 'ok'},
  {'ts': 1798444560, 'ev': 'git_sync', 'said': 'Синхронизация', 'target': '', 'detail': '',
   'who': 'service', 'client': 'auto', 'ok': false, 'res': 'err'},
  // Служба прежней версии итога не присылала: неудача читается как отказ.
  {'ts': 1798444500, 'ev': 'unlock', 'said': 'Vault открыт', 'target': '', 'detail': '',
   'who': 'app', 'client': 'com.code-nox.secretsYubikey', 'ok': false},
];

class _M extends AppModel {
  /// Сколько раз повторить события: длинная лента — как в жизни.
  final int times;

  _M({this.times = 1}) {
    status = const DaemonStatus(Gate.unlocked, records: 3, proof: 'touch');
  }

  @override
  Future<Map<String, dynamic>> auditTail([int n = 50]) async =>
      {'ok': true, 'events': [for (var i = 0; i < times; i++) ..._events]};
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

  test('Итог события: три слова, старая служба — как раньше', () {
    expect(auditRes({'ok': true, 'res': 'ok'}), 'ok');
    expect(auditRes({'ok': false, 'res': 'err'}), 'err');
    expect(auditRes({'ok': false, 'res': 'deny'}), 'deny');
    expect(auditRes({'ok': true}), 'ok');
    expect(auditRes({'ok': false}), 'deny');
    expect(auditRes({'ok': false, 'res': 'что-то новое'}), 'deny');
  });

  testWidgets('Длинный журнал помещается в узкое окно, название события читается', (tester) async {
    const size = Size(380, 620);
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
                  onPressed: () => auditSheet(context, _M(times: 8)),
                  child: const Text('go'))))),
    ));
    await tester.tap(find.text('go'));
    for (var i = 0; i < 6; i++) {
      await tester.pump(const Duration(milliseconds: 150));
    }
    await shot(tester, 'audit-long-narrow');
    expect(tester.takeException(), isNull);
    // «Закрыть» — внутри окна, а не за его краем.
    expect(tester.getBottomLeft(find.text(tr('close'))).dy, lessThan(size.height));
    // Название события не съедено до одной буквы именем агента.
    final title = tester.getSize(find.text('ИИ поработал с записью').first);
    expect(title.width, greaterThan(120));
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.binding.setSurfaceSize(null);
  });

  for (final (name, size) in const [
    ('narrow', Size(380, 620)),
    ('wide', Size(1180, 820)),
  ]) {
    testWidgets('Журнал ($name): ошибка команды — не отказ', (tester) async {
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
                    onPressed: () => auditSheet(context, _M()),
                    child: const Text('go'))))),
      ));
      await tester.tap(find.text('go'));
      for (var i = 0; i < 6; i++) {
        await tester.pump(const Duration(milliseconds: 150));
      }
      await shot(tester, 'audit-all-$name');
      expect(tester.takeException(), isNull);

      // Все события: ошибки и отказы подписаны по-разному. Точный счёт —
      // ниже, под фильтрами: в узком окне нижние строки ленты не построены,
      // пока до них не докрутили.
      expect(find.text(tr('au_error')), findsAtLeastNWidgets(2));
      expect(find.text(tr('au_denied')), findsAtLeastNWidgets(1));

      // Четыре фильтра стоят в одну строку — и в самом узком окне.
      final chips = [tr('au_all'), tr('au_only_ai'), tr('au_errs'), tr('au_fails')];
      final tops = chips.map((c) => tester.getTopLeft(find.text(c)).dy.round()).toSet();
      expect(tops.length, 1, reason: 'фильтры журнала — одной строкой');

      // «Отказы» — только отказы: команды с кодом выхода там нет.
      await tester.tap(find.text(tr('au_fails')));
      await tester.pump(const Duration(milliseconds: 200));
      await shot(tester, 'audit-deny-$name');
      expect(find.text(tr('au_denied')), findsNWidgets(2));
      expect(find.text(tr('au_error')), findsNothing);
      expect(find.textContaining('код выхода'), findsNothing);
      expect(find.textContaining('выданного доступа'), findsOneWidget);

      // «Ошибки» — команда, сервер, сеть; неудача ключа — под своим событием.
      await tester.tap(find.text(tr('au_errs')));
      await tester.pump(const Duration(milliseconds: 200));
      await shot(tester, 'audit-err-$name');
      expect(find.text(tr('au_error')), findsNWidgets(3));
      expect(find.text(tr('au_denied')), findsNothing);
      expect(find.textContaining('код выхода'), findsOneWidget);
      expect(find.text('Ключ поставлен на сервер'), findsOneWidget);
      expect(tester.takeException(), isNull);

      await tester.pumpWidget(const SizedBox.shrink());
      await tester.binding.setSurfaceSize(null);
    });
  }
}
