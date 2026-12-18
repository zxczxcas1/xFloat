// «Серверы» в новом виде: строки трёх ступеней защиты и раскрытая
// карточка не вылезают за край ни в узком, ни в широком окне.
//
// `XFLOAT_CARD=1 flutter test test/servers_card_test.dart` кладёт снимки
// в build/card — смотреть вид глазами, а не по описанию.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/servers_pane.dart';
import 'package:xfloat/theme.dart';

VaultRecord _srv(String name, String user, String addr) =>
    VaultRecord(name, 'srv', 'norm', user, null, const ['pass', 'ssh'], addr, '', '', 1756000000);

class _M extends AppModel {
  _M() {
    status = const DaemonStatus(Gate.unlocked,
        records: 3, serial: '12345678', fw: '5.4.3', proof: 'touch');
    records = [
      _srv('🖥️ Proxmox · 10.0.0.110', 'root', '10.0.0.110:8006'),
      _srv('Plesk · 198.51.100.15', 'root', '198.51.100.15'),
      _srv('Почта', 'admin', 'mail3.example.net'),
    ];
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

  const widths = [('shirokiy', 760.0), ('uzkiy', 430.0)];
  // Ступени: по паролю → ключ есть → только ключ. Раскрываем каждую:
  // у первых двух внутри блок «следующий шаг», у третьей — «всё сделано».
  for (final (how, w) in widths) {
    for (final open in ['Proxmox', 'Plesk', 'Почта']) {
      testWidgets('сервер «$open» на $how рисуется целиком', (tester) async {
        final settings = AppSettings();
        settings.servers
          ..clear()
          ..addAll([
            {'host': '10.0.0.110', 'user': 'root', 'port': 22, 'hardened': false},
            {'host': '198.51.100.15', 'user': 'root', 'port': 22, 'deployed': true, 'probedAt': 1764400000000},
            {'host': 'mail3.example.net', 'user': 'admin', 'port': 22, 'deployed': true, 'hardened': true,
              'probedAt': 1764400000000},
          ]);
        await tester.binding.setSurfaceSize(Size(w, 900));
        await tester.pumpWidget(MaterialApp(
          theme: ThemeData(extensions: [settings.tk], scaffoldBackgroundColor: settings.tk.ground),
          home: RepaintBoundary(
            key: key,
            child: Scaffold(
              backgroundColor: settings.tk.ground,
              body: ServersPane(model: _M(), settings: settings, compact: w < 600),
            ),
          ),
        ));
        await tester.pump(const Duration(milliseconds: 900));
        await tester.tap(find.text(open).first, warnIfMissed: false);
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 900));
        expect(tester.takeException(), isNull, reason: '«$open» на $how — что-то вылезло за край');

        if (on) {
          final b = key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
          await tester.runAsync(() async {
            final img = await b.toImage(pixelRatio: 2);
            final png = await img.toByteData(format: ui.ImageByteFormat.png);
            File('build/card/srv-$open-$how.png').writeAsBytesSync(png!.buffer.asUint8List());
            img.dispose();
          });
        }
        await tester.pumpWidget(const SizedBox.shrink());
        await tester.pump(const Duration(seconds: 5));
        await tester.binding.setSurfaceSize(null);
      });
    }
  }
}
