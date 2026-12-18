// Ключ с дышащим свечением — key-art прототипа, цвета из темы.
// Свечение — предрисованный слой, анимируются только opacity и scale.
//
// Дыхание ведёт ТАЙМЕР 30 к/с, не AnimationController: контроллер просил
// кадр на каждый vsync (120 Гц) и не знал про спрятанное окно — экран
// блокировки, часами вися в трее, дважды ловил cpu_resource.diag.
import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../theme.dart';
import 'idle.dart';

class KeyArt extends StatefulWidget {
  final bool calling;
  final double size;

  /// Чья это железка: 'yubikey' или 'rutoken'. Рисунок у них РАЗНЫЙ, и
  /// это не украшение: у ключа есть площадка касания, у токена её нет
  /// вовсе. Рисовать токену площадку значило обещать пальцем то, чего он
  /// не умеет, — на самом видном месте окна.
  final String device;
  const KeyArt({super.key, required this.calling, this.size = 118,
      this.device = 'yubikey'});

  @override
  State<KeyArt> createState() => _KeyArtState();
}

class _KeyArtState extends State<KeyArt> {
  Timer? _tick;
  double _t = 0; // миллисекунды дыхания
  bool _visible = true;
  late final AppLifecycleListener _life;

  /// 0..1 туда-обратно за 3.8 с (как repeat(reverse) на 1900 мс).
  double get _v {
    if (!widget.calling) return 0;
    final phase = (_t / 1900) % 2;
    final lin = phase <= 1 ? phase : 2 - phase;
    return Curves.easeInOut.transform(lin);
  }

  @override
  void initState() {
    super.initState();
    _life = AppLifecycleListener(
      onShow: () => _setVisible(true),
      onHide: () => _setVisible(false),
    );
    uiAwake.addListener(_apply);
    _apply();
  }

  void _setVisible(bool v) {
    _visible = v;
    _apply();
  }

  void _apply() {
    // «Дыхание» ключа — украшение, и при выключенном движении его быть
    // не должно: настройка обещает тишину, а не тишину на фоне.
    final run = _visible && widget.calling && uiMotion && uiAwake.value;
    if (run && _tick == null) {
      _tick = Timer.periodic(const Duration(milliseconds: 33), (_) {
        _t += 33;
        if (mounted) setState(() {});
      });
    } else if (!run) {
      _tick?.cancel();
      _tick = null;
      if (mounted) setState(() {});
    }
  }

  @override
  void didUpdateWidget(KeyArt old) {
    super.didUpdateWidget(old);
    _apply();
  }

  @override
  void dispose() {
    _tick?.cancel();
    uiAwake.removeListener(_apply);
    _life.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final s = widget.size;
    final u = s / 120;
    final v = _v;
    final token = widget.device == 'rutoken';
    // Что «дышит» у железки: у ключа — площадка касания, у токена —
    // светодиод. У обоих это единственное место, которое живёт само.
    final padR = token ? 6.0 : 17.0;
    final padY = token ? 46.0 : 66.0;
    // Дышат ТОЛЬКО композитные свойства (scale/opacity) поверх статичных
    // слоёв: painter'ы отрисовываются один раз в полном разрешении и не
    // перерастеризуются на каждый кадр — ни мыла, ни лишнего CPU.
    // Внешний RepaintBoundary не пускает дыхание перерисовывать сцену.
    return RepaintBoundary(
      child: SizedBox(
        width: s, height: s,
        child: Stack(alignment: Alignment.center, children: [
          Transform.scale(
            scale: .72 + .40 * v,
            child: Opacity(
              opacity: v,
              child: RepaintBoundary(
                child: Container(
                  width: s * 1.15, height: s * 1.15,
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    gradient: RadialGradient(colors: [
                      t.acc.withValues(alpha: .85),
                      t.acc.withValues(alpha: .28),
                      t.acc.withValues(alpha: 0),
                    ], stops: const [0, .42, .68]),
                  ),
                ),
              ),
            ),
          ),
          // Дышащая заливка — отдельным слоем под контуром.
          Positioned(
            left: (60 - padR) * u,
            top: (padY - padR) * u,
            child: Opacity(
              opacity: widget.calling ? .35 + .65 * v : .22,
              child: Container(
                width: padR * 2 * u, height: padR * 2 * u,
                decoration: BoxDecoration(shape: BoxShape.circle, color: t.acc),
              ),
            ),
          ),
          RepaintBoundary(
            child: CustomPaint(
              size: Size.square(s),
              painter: token ? _TokenPainter(t) : _KeyPainter(t),
            ),
          ),
        ]),
      ),
    );
  }
}

class _KeyPainter extends CustomPainter {
  final Tk t;
  const _KeyPainter(this.t);

  @override
  void paint(Canvas canvas, Size size) {
    final u = size.width / 120;
    final stroke = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2 * u
      ..strokeCap = StrokeCap.round
      ..color = t.ink3;
    canvas.drawRRect(
        RRect.fromRectAndRadius(
            Rect.fromLTWH(30 * u, 14 * u, 60 * u, 92 * u), Radius.circular(13 * u)),
        stroke);
    canvas.drawCircle(Offset(60 * u, 26 * u), 5 * u, stroke);
    canvas.drawCircle(Offset(60 * u, 66 * u), 17 * u,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.5 * u
          ..color = t.accDim);
    canvas.drawLine(Offset(46 * u, 92 * u), Offset(74 * u, 92 * u), stroke);
  }

  @override
  bool shouldRepaint(_KeyPainter old) => old.t != t;
}

/// Рутокен: тот же язык линий, что у ключа, но это ДРУГОЙ предмет.
///
/// Различия не декоративные, а по существу. Площадки касания у токена
/// нет — вместо неё светодиод: он и живёт вместо пальца. Корпус короче и
/// шире, сверху — разъём USB-A с двумя выемками, снизу — ушко для шнурка.
/// Человек должен узнавать в рисунке ту железку, что у него в руке, и по
/// той же картинке понимать, чего от него ждут.
class _TokenPainter extends CustomPainter {
  final Tk t;
  const _TokenPainter(this.t);

  @override
  void paint(Canvas canvas, Size size) {
    final u = size.width / 120;
    final stroke = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2 * u
      ..strokeCap = StrokeCap.round
      ..color = t.ink3;
    final thin = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.5 * u
      ..color = t.accDim;

    // Разъём USB-A: узкая площадка сверху с двумя выемками контактов.
    canvas.drawRRect(
        RRect.fromRectAndRadius(
            Rect.fromLTWH(48 * u, 10 * u, 24 * u, 20 * u), Radius.circular(3 * u)),
        stroke);
    canvas.drawLine(Offset(54 * u, 16 * u), Offset(54 * u, 24 * u), thin);
    canvas.drawLine(Offset(66 * u, 16 * u), Offset(66 * u, 24 * u), thin);

    // Корпус — короче и шире ключа: токен в руке лежит именно так.
    canvas.drawRRect(
        RRect.fromRectAndRadius(
            Rect.fromLTWH(28 * u, 30 * u, 64 * u, 76 * u), Radius.circular(11 * u)),
        stroke);

    // Светодиод. Кольцо вокруг него — то же место, что площадка у ключа:
    // человек уже знает, куда смотреть.
    canvas.drawCircle(Offset(60 * u, 46 * u), 6 * u, thin);

    // Ушко для шнурка.
    canvas.drawCircle(Offset(60 * u, 94 * u), 6 * u, stroke);
  }

  @override
  bool shouldRepaint(_TokenPainter old) => old.t != t;
}
