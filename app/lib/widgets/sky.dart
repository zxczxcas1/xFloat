// Живой фон прототипа: пыль, свечение, пиксели — рисуется под интерфейсом,
// цвет берёт из темы, при выключенном движении замирает.
import 'dart:async';
import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../theme.dart';
import 'idle.dart';

class Sky extends StatefulWidget {
  final String mode; // dust | glow | pix | none
  final bool motion;
  /// Мягкие точки — под стеклом приложения; на экране входа фон открыт,
  /// там пыль остаётся чёткой.
  final bool soft;
  const Sky({super.key, required this.mode, required this.motion, this.soft = true});

  @override
  State<Sky> createState() => _SkyState();
}

class _Part {
  double x, y, r, s, o, p;
  _Part(this.x, this.y, this.r, this.s, this.o, this.p);
}

class _SkyState extends State<Sky> {
  // НЕ AnimationController: тот просил кадры на частоте дисплея (120 Гц)
  // и не знал про спрятанное окно — приложение дважды ловило
  // cpu_resource.diag. Фон — декорация: ему хватает 30 к/с, и он обязан
  // замирать, когда окна не видно.
  Timer? _tick;
  double _time = 0;
  late final AppLifecycleListener _life;
  bool _visible = true;


  final _rnd = math.Random(7);
  List<_Part> _parts = [];
  Size _seededFor = Size.zero;

  @override
  void initState() {
    super.initState();
    // Останавливаемся, только когда окна НЕ ВИДНО (трей/свёрнуто).
    // Потеря фокуса — не повод замирать: окно на экране, фон живёт.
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
    final run = _visible && uiAwake.value && widget.motion && widget.mode != 'none';
    if (run && _tick == null) {
      _tick = Timer.periodic(const Duration(milliseconds: 50), (_) {
        _time += 50;
        if (mounted) setState(() {});
      });
    } else if (!run) {
      _tick?.cancel();
      _tick = null;
    }
  }

  void _seed(Size size) {
    _seededFor = size;
    final n = widget.mode == 'pix' ? 78 : 74;
    _parts = [
      for (var i = 0; i < n; i++)
        _Part(
          _rnd.nextDouble() * size.width,
          _rnd.nextDouble() * size.height,
          _rnd.nextDouble() * 2.4 + .8,
          _rnd.nextDouble() * .22 + .05,
          _rnd.nextDouble() * .5 + .25,
          _rnd.nextDouble() * math.pi * 2,
        )
    ];
  }

  @override
  void didUpdateWidget(Sky old) {
    super.didUpdateWidget(old);
    if (old.mode != widget.mode) _seededFor = Size.zero;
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
    if (widget.mode == 'none') return const SizedBox.expand();
    return IgnorePointer(
      child: RepaintBoundary(
        child: CustomPaint(
          size: Size.infinite,
          painter: _SkyPainter(this, t, time: _time),
        ),
      ),
    );
  }
}

class _SkyPainter extends CustomPainter {
  final _SkyState st;
  final Tk t;
  final double time;
  _SkyPainter(this.st, this.t, {required this.time});

  @override
  void paint(Canvas canvas, Size size) {
    if (st._seededFor != size) st._seed(size);
    final ink = t.bgInk;
    final amp = t.bgA;
    final mode = st.widget.mode;
    final motion = st.widget.motion;

    if (mode == 'glow') {
      final s = motion ? time / 1000 : 14.0;
      final blobs = [
        (.28 + math.sin(s * .07) * .16, .32 + math.cos(s * .05) * .14, .52),
        (.74 + math.cos(s * .045) * .14, .68 + math.sin(s * .062) * .15, .44),
      ];
      for (final (bx, by, br) in blobs) {
        final c = Offset(bx * size.width, by * size.height);
        final r = br * size.longestSide * .55;
        canvas.drawCircle(
          c, r,
          Paint()
            ..shader = RadialGradient(colors: [
              ink.withValues(alpha: .3 * amp),
              ink.withValues(alpha: 0),
            ]).createShader(Rect.fromCircle(center: c, radius: r)),
        );
      }
      return;
    }

    // Точки рисуем сразу мягкими — тем же размытием, что раньше давало
    // стекло (BackdropFilter 9–10) поверх всего окна на каждом кадре.
    // Размытие точек линейно: сумма мягких точек = размытая картина, а
    // стоит это 74 крошечных пятна раз в 50 мс вместо двух полноэкранных
    // проходов на каждый кадр 240 Гц.
    final paint = Paint();
    if (st.widget.soft) paint.maskFilter = const MaskFilter.blur(BlurStyle.normal, 9);
    for (final p in st._parts) {
      if (motion) {
        p.y -= p.s * 1.9; // шаг кадра 20 к/с против прежних 60–120
        p.p += .023;
        if (p.y < -8) {
          p.y = size.height + 8;
          p.x = st._rnd.nextDouble() * size.width;
        }
      }
      paint.color = ink.withValues(alpha: (p.o * 1.05 * amp).clamp(0, 1));
      if (mode == 'pix') {
        final px = p.r * 2.6;
        canvas.drawRect(Rect.fromLTWH(p.x, p.y, px, px), paint);
      } else {
        canvas.drawCircle(Offset(p.x, p.y), p.r, paint);
      }
    }
  }

  @override
  bool shouldRepaint(_SkyPainter old) =>
      old.time != time || old.t != t || old.st.widget.soft != st.widget.soft;
}
