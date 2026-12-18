// Снимок формы записи в МУЛЬТИДОСТУПНОМ виде — чтобы смотреть на неё
// картинкой, а не по описанию словами.
//
// `XFLOAT_FORM=1 flutter test test/form_render_test.dart` кладёт PNG в
// build/card/form.png. Ключ, служба и Vault для этого не нужны — форма
// открывается на выдуманной карточке с тремя доступами (web/ssh/rdp).
//
// Без флага тест ПРОПУСКАЕТСЯ: как card_density_test, он может зависнуть
// на teardown из-за живых таймеров шторки, и в общем прогоне flutter test
// ему делать нечего. PNG пишется ДО конца теста, поэтому снимок будет,
// даже если teardown потом упрётся в таймаут.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/record_form.dart';
import 'package:xfloat/theme.dart';

// Карточка с тремя доступами: первый (web/root) правится основными полями
// формы, остальные (ssh/deploy·крит и rdp/admin) — черновиками в «Ещё
// доступы». Так на снимке видны и селектор метода, и редакторы доступов.
final _rec = VaultRecord(
  'GitLab — lab',
  'srv',
  'norm',
  'root',
  'code',
  const ['pass', 'ssh'],
  'gitlab.lab.example',
  'репозитории площадки',
  '',
  1756000000,
  false,
  false,
  0,
  false,
  false,
  false,
  const [
    Access('a1', 'web', 'root', 'norm', ['pass']),
    Access('a2', 'ssh', 'deploy', 'crit', ['ssh']),
    Access('a3', 'rdp', 'admin', 'norm', ['pass']),
  ],
  'a1',
);

class _M extends AppModel {
  _M() {
    status = const DaemonStatus(Gate.unlocked, records: 1, proof: 'touch');
    records = [_rec];
  }
}

Future<void> _fonts() async {
  for (final (family, path) in const [
    ('Golos Text', 'assets/fonts/GolosText.ttf'),
    ('IBM Plex Mono', 'assets/fonts/IBMPlexMono-Regular.ttf'),
  ]) {
    final loader = FontLoader(family)..addFont(rootBundle.load(path));
    await loader.load();
  }
}

void main() {
  final on = Platform.environment['XFLOAT_FORM'] == '1';
  final key = GlobalKey();

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    if (on) {
      await _fonts();
      Directory('build/card').createSync(recursive: true);
    }
  });

  testWidgets('форма мультидоступа рисуется',
      timeout: const Timeout(Duration(seconds: 45)), (tester) async {
    final settings = AppSettings();
    final model = _M();
    await tester.binding.setSurfaceSize(const Size(380, 1000));
    await tester.pumpWidget(MaterialApp(
      theme: ThemeData(
          extensions: [settings.tk], scaffoldBackgroundColor: settings.tk.ground),
      // RepaintBoundary НАД навигатором: шторка живёт в его оверлее, и без
      // этого снимок захватил бы пустой экран под затемнением.
      builder: (context, child) => RepaintBoundary(key: key, child: child!),
      home: Scaffold(
        backgroundColor: settings.tk.ground,
        body: Builder(builder: (context) {
          WidgetsBinding.instance.addPostFrameCallback(
              (_) => openRecordForm(context, model, edit: _rec));
          return const SizedBox.shrink();
        }),
      ),
    ));
    await tester.pump(); // построить шторку
    await tester.pump(const Duration(milliseconds: 400)); // переход шторки
    expect(tester.takeException(), isNull,
        reason: 'форма мультидоступа — что-то вылезло за край');

    // Прокручиваем к секции «Ещё доступы»: она открыта сама (у карточки
    // есть доп-доступы), но лежит ниже сгиба — а на снимке важны именно её
    // редакторы, ядро мультидоступа.
    await tester.drag(
        find.byType(SingleChildScrollView), const Offset(0, -560));
    await tester.pump();

    // PNG пишем ЗДЕСЬ, до конца теста: teardown с живыми таймерами может
    // упереться в таймаут, но снимок к тому моменту уже на диске.
    final b = key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    await tester.runAsync(() async {
      final img = await b.toImage(pixelRatio: 2);
      final png = await img.toByteData(format: ui.ImageByteFormat.png);
      File('build/card/form.png').writeAsBytesSync(png!.buffer.asUint8List());
      img.dispose();
    });

    // Снять шторку со сцены и прокрутить время, чтобы её таймеры отработали.
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pump(const Duration(seconds: 5));
    await tester.pump(const Duration(seconds: 5));
    await tester.binding.setSurfaceSize(null);
  }, skip: !on);
}
