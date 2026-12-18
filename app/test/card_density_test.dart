// Три плотности карточки записи — чтобы выбирать по картинке, а не по
// описанию словами.
//
// `XFLOAT_CARD=1 flutter test test/card_density_test.dart` кладёт три PNG
// в build/card. Запись взята НАМЕРЕННО перегруженной: длинное имя с
// эмодзи, адрес с портом, описание, заметка, критичный уровень, код 2FA,
// файл ЭЦП и все способы входа разом. Плотность надо смотреть там, где
// её не хватает, а не на пустой карточке.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/vault_pane.dart';
import 'package:xfloat/theme.dart';

const _rec = VaultRecord(
  '🖥️ Proxmox — Main · гипервизор',
  'srv',
  'crit',
  'root',
  'acme',
  ['pass', 'ssh', 'totp'],
  'https://panel.acme.example:8006',
  'основной сервер виртуализации',
  'второй вход для проверки, комментарий №1',
  1756000000,
  false,
  true,
  0,
  false,
  true,
);

class _M extends AppModel {
  _M() {
    status = const DaemonStatus(Gate.unlocked,
        records: 1, serial: '12345678', fw: '5.4.3', proof: 'touch');
    records = const [_rec];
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
  final on = Platform.environment['XFLOAT_CARD'] == '1';
  final key = GlobalKey();

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    await _fonts();
    if (on) Directory('build/card').createSync(recursive: true);
  });

  final settings = AppSettings();
  const variants = [
    ('0-kak-seychas', 0, 0),
    ('1-plotnee', 1, 0),
    ('2-liniya', 2, 0),
    ('2a-vozduh', 2, 1),
    ('2b-zalivka', 2, 2),
  ];

  const widths = [('shirokiy', 760.0), ('uzkiy', 430.0)];

  for (final (name, d, sep) in variants) {
    for (final (how, w) in widths) {
    testWidgets('карточка «$name» на $how рисуется целиком', (tester) async {
      uiDense = d;
      uiSep = sep;
      await tester.binding.setSurfaceSize(Size(w, 1500));
      await tester.pumpWidget(MaterialApp(
        theme: ThemeData(
            extensions: [settings.tk], scaffoldBackgroundColor: settings.tk.ground),
        home: RepaintBoundary(
          key: key,
          child: Scaffold(
            backgroundColor: settings.tk.ground,
            body: VaultPane(model: _M(), settings: settings, compact: true),
          ),
        ),
      ));
      await tester.pump(const Duration(milliseconds: 300));
      // Раскрываем карточку: плотность видна только внутри. Жмём по
      // самой строке записи — раскрытие висит на ней, а не на имени.
      // Именно ТА строка, а не первая попавшаяся: первая — заголовок
      // группы «Серверы», и нажатие на неё группу сворачивало.
      // Строка показывает имя без эмодзи-приставки и адреса — жмём по нему.
      await tester.tap(find.text('Proxmox — Main').first, warnIfMissed: false);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 900));
      expect(tester.takeException(), isNull,
          reason: '«$name» на $how — что-то вылезло за край');

      if (on) {
        final b = key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
        await tester.runAsync(() async {
          final img = await b.toImage(pixelRatio: 2);
          final png = await img.toByteData(format: ui.ImageByteFormat.png);
          File('build/card/$name-$how.png')
              .writeAsBytesSync(png!.buffer.asUint8List());
          img.dispose();
        });
      }
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump(const Duration(seconds: 5));
      await tester.pump(const Duration(seconds: 5));
      await tester.binding.setSurfaceSize(null);
      // Возвращаем ВЫБРАННЫЙ вид, а не нулевой: он и есть боевой.
      uiDense = 2;
      uiSep = 2;
    });
    }
  }
}
