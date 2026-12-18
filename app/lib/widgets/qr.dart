// QR — своя рисовалка поверх чужой математики.
//
// Пакет `qr` считает то, где ошибиться легче всего: коррекцию
// Рида—Соломона, выбор маски и версии. Сюда он отдаёт готовую решётку
// «тёмный/светлый», а мы кладём её на холст в нашей теме.
//
// Обёртку `qr_flutter` не взяли намеренно: её последний выпуск — май
// 2023, и она держит этот же `qr` на версии 3.0.2, хотя вышла 4.0.0.
// Всё, что она делала сверх, — вот эти сорок строк.
import 'package:material_ui/material_ui.dart';
import 'package:qr/qr.dart';

import '../theme.dart';

/// Квадрат с QR-кодом строки [data].
///
/// Тихая зона (четыре модуля светлого по краю) обязательна: без неё
/// телефон не находит код на тёмном фоне окна. Поэтому подложка всегда
/// светлая, даже в тёмной теме, — сканеру нужен контраст, а не наша
/// палитра. Скруглять углы подложке можно, самим модулям нельзя.
class Qr extends StatelessWidget {
  final String data;
  final double size;
  const Qr(this.data, {super.key, this.size = 168});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final image = QrImage(QrCode(
      payload: QrPayload.fromString(data),
      errorCorrectLevel: QrErrorCorrectLevel.medium,
    ));
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: const Color(0xFFFFFFFF),
        borderRadius: BorderRadius.circular(9),
        border: Border.all(color: t.line),
      ),
      child: CustomPaint(painter: _QrPainter(image)),
    );
  }
}

class _QrPainter extends CustomPainter {
  final QrImage image;
  _QrPainter(this.image);

  @override
  void paint(Canvas canvas, Size size) {
    const quiet = 4; // тихая зона по стандарту — четыре модуля
    final n = image.moduleCount;
    // Шаг округляем ВНИЗ до целого пикселя: дробный даёт щели между
    // модулями, а сканер читает их как светлые.
    final step = (size.width / (n + quiet * 2)).floorToDouble();
    if (step < 1) return;
    final drawn = step * n;
    final left = (size.width - drawn) / 2;
    final top = (size.height - drawn) / 2;
    final paint = Paint()..color = const Color(0xFF000000);
    for (var r = 0; r < n; r++) {
      for (var c = 0; c < n; c++) {
        if (!image.isDark(r, c)) continue;
        canvas.drawRect(
          Rect.fromLTWH(left + c * step, top + r * step, step, step),
          paint,
        );
      }
    }
  }

  @override
  bool shouldRepaint(_QrPainter old) => old.image != image;
}
