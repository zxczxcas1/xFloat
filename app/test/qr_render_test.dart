// Рисуем QR и КЛАДЁМ ЕГО В ФАЙЛ, чтобы прочитать чужим декодером.
//
// Своим кодом проверять свой QR бессмысленно: сверка «решётка совпала с
// решёткой» пройдёт и на коде, который не читает ни один телефон.
// Поэтому тест только рисует, а читает картинку системный распознаватель
// macOS (scripts/qr-read) — независимо от нас и от пакета `qr`.
import 'dart:io';
import 'dart:ui' as ui;


import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/qr.dart';

void main() {
  // Два размера: 150 — как в просторном окне, 100 — нижняя граница, до
  // которой картинка ужимается в самом узком виде окна (380×460), где
  // иначе «Сохранить» уходило под нижний край.
  for (final size in [100.0, 150.0]) {
  testWidgets('QR ${size.toInt()} рисуется и уезжает в PNG для внешней сверки',
      (tester) async {
    // Тот же вид ссылки, что отдаёт служба: otpauth с секретом, эмитентом
    // и серийником железки. Длина здесь важна — от неё зависит версия QR.
    const uri = 'otpauth://totp/xFloat:12345678'
        '?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=xFloat&period=30&digits=6';
    final key = GlobalKey();
    await tester.pumpWidget(MaterialApp(
      theme: ThemeData(extensions: [themes.first.tk]),
      home: Center(
        child: RepaintBoundary(key: key, child: Qr(uri, size: size)),
      ),
    ));
    await tester.pumpAndSettle();

    final boundary =
        key.currentContext!.findRenderObject() as RenderRepaintBoundary;
    // runAsync обязателен: в тесте время поддельное, а растеризация идёт
    // по-настоящему — без него toImage не дождётся никогда и тест висит.
    //
    // Два масштаба нарочно. 2 — обычный ретиновый экран. 1 — не-ретиновый,
    // где на модуль остаётся три физических пикселя: если код перестаёт
    // читаться там, это надо знать здесь, а не от человека с телефоном.
    for (final ratio in [1.0, 2.0]) {
      final out = File('${Directory.systemTemp.path}'
          '/xfloat-qr-${size.toInt()}-x${ratio.toInt()}.png');
      await tester.runAsync(() async {
        final image = await boundary.toImage(pixelRatio: ratio);
        final png = await image.toByteData(format: ui.ImageByteFormat.png);
        out.writeAsBytesSync(png!.buffer.asUint8List());
      });
      expect(out.lengthSync(), greaterThan(0));
    }
    // Ссылку кладём рядом — сверять будет внешний читатель.
    File('${Directory.systemTemp.path}/xfloat-qr.txt').writeAsStringSync(uri);
  });
  }
}
