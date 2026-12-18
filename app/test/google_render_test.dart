// Мастер «Подключить Google» — все шесть шагов в узком и широком окне.
// Служба не нужна: модель отвечает сама, файл клиента «находится» в
// загрузках подменой поиска.
//
// Снимки: `XFLOAT_SHOTS=1 XFLOAT_SHOTS_DIR=<папка> flutter test
// test/google_render_test.dart` — иначе в build/screens/.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/i18n.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/google_connect.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/ui.dart';

class _M extends AppModel {
  final added = <String>[];
  _M() {
    status = const DaemonStatus(Gate.unlocked, records: 3, proof: 'touch');
  }

  @override
  Future<Map<String, dynamic>> googleStatus() async => {'ok': true, 'clients': const [], 'accounts': const []};

  @override
  Future<Map<String, dynamic>> googleClientAdd(String json) async {
    added.add(json);
    return {'ok': true, 'record': 'Google OAuth · demo-project', 'project': 'demo-project'};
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
  final tmp = Directory.systemTemp.createTempSync('xf-gg');
  final file = File('${tmp.path}/client_secret_123-abc.apps.googleusercontent.com.json')
    ..writeAsStringSync('{"installed":{"client_id":"123-abc.apps.googleusercontent.com","client_secret":"x"}}');

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    await _fonts();
    if (shots) Directory(dir).createSync(recursive: true);
  });
  tearDownAll(() => tmp.deleteSync(recursive: true));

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

  Future<void> open(WidgetTester tester, Size size, Widget wizard) async {
    await tester.binding.setSurfaceSize(size);
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(MaterialApp(
      theme: ThemeData(extensions: [settings.tk], scaffoldBackgroundColor: settings.tk.ground),
      builder: (context, nav) => RepaintBoundary(key: key, child: nav),
      home: Scaffold(backgroundColor: settings.tk.ground, body: Builder(builder: (context) => Center(
          child: TextButton(onPressed: () => sheet(context, wizard), child: const Text('go'))))),
    ));
    await tester.tap(find.text('go'));
    for (var i = 0; i < 6; i++) {
      await tester.pump(const Duration(milliseconds: 150));
    }
  }

  Future<void> close(WidgetTester tester) async {
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.binding.setSurfaceSize(null);
  }

  for (final (name, size) in const [('narrow', Size(380, 620)), ('wide', Size(1180, 820))]) {
    for (var step = 0; step < 6; step++) {
      testWidgets('Мастер Google ($name), шаг ${step + 1}: влезает без прокрутки', (tester) async {
        final m = _M();
        // Шаг «клиент» ждёт файл — без него; «файл» — с найденным.
        await open(tester, size, GoogleWizard(model: m, start: step,
            finder: () async => step == 4 ? file : null));
        expect(tester.takeException(), isNull);
        expect(find.text(tr('gg_step').replaceAll('%n', '${step + 1}').replaceAll('%m', '6')), findsOneWidget);
        // Главная кнопка шага — на экране целиком.
        final main = find.text(step == 5 ? tr('gg_s6_go') : tr('next'));
        expect(main, findsOneWidget);
        expect(tester.getRect(main).bottom, lessThan(size.height - 20), reason: 'кнопка шага ушла под край');
        if (step == 4) expect(find.text(file.uri.pathSegments.last), findsOneWidget);
        await shot(tester, 'wizard-$name-${step + 1}');
        await close(tester);
      });
    }
  }

  testWidgets('Файл в загрузках: шаг «клиент» сам переходит к нему, «Взять» кладёт в Vault и ведёт ко входу',
      (tester) async {
    final m = _M();
    File? found;
    await open(tester, const Size(380, 620), GoogleWizard(model: m, start: 3, finder: () async => found));
    expect(find.text(tr('gg_s4_t')), findsOneWidget);
    found = file;
    await tester.pump(const Duration(seconds: 2));
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text(tr('gg_s5_t')), findsOneWidget, reason: 'файл появился — мастер на шаге «файл»');
    await tester.runAsync(() async {
      await tester.tap(find.text(tr('gg_s5_take')));
      await Future<void>.delayed(const Duration(milliseconds: 50));
    });
    await tester.pump(const Duration(milliseconds: 100));
    expect(m.added.single, contains('client_secret'));
    expect(find.text(tr('gg_s6_t')), findsOneWidget, reason: 'клиент в Vault — шаг входа');
    await close(tester);
  });

  test('ссылки консоли — сразу в проекте', () {
    expect(ggConsole('apis/library/gmail.googleapis.com', 'demo-project'),
        'https://console.cloud.google.com/apis/library/gmail.googleapis.com?project=demo-project');
    expect(ggConsole('auth/clients/create', ''), 'https://console.cloud.google.com/auth/clients/create');
    expect(ggServiceName('drive'), tr('gg_drive'));
  });
}
