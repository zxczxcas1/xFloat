// Объёмная отзывчивость: карточка наклоняется к курсору и приподнимается
// под ним, будто лежит на столе, а не нарисована.
//
// Зачем: без этого выбор из двух вариантов выглядит таблицей с
// переключателями. Наклон стоит дёшево, а разница в ощущении большая —
// предмет отзывается на руку.
//
// Кадры НЕ гоняем: цель меняется только на движение мыши, а промежуточные
// значения считает TweenAnimationBuilder. Ни таймера, ни тикера на
// карточку — иначе десяток карточек означал бы десяток источников кадров.
// Отставание за курсором получается само: каждое новое движение
// перезапускает короткую анимацию от текущего положения.
import 'package:material_ui/material_ui.dart';

class Tilt extends StatefulWidget {
  final Widget child;

  /// Сила наклона в радианах на краю карточки.
  final double strength;

  /// На сколько приподнять к зрителю под курсором.
  final double lift;
  const Tilt({
    super.key,
    required this.child,
    this.strength = .10,
    this.lift = 26,
  });

  @override
  State<Tilt> createState() => _TiltState();
}

class _TiltState extends State<Tilt> {
  Offset _aim = Offset.zero;
  bool _hover = false;

  void _track(Offset local, Size size) {
    if (size.isEmpty) return;
    setState(() {
      _aim = Offset(
        ((local.dx / size.width) * 2 - 1).clamp(-1.0, 1.0),
        ((local.dy / size.height) * 2 - 1).clamp(-1.0, 1.0),
      );
    });
  }

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, box) => MouseRegion(
        onEnter: (_) => setState(() => _hover = true),
        onExit: (_) => setState(() {
          _hover = false;
          _aim = Offset.zero; // вернётся ровно, а не отпустится рывком
        }),
        onHover: (e) => _track(e.localPosition, box.biggest),
        child: TweenAnimationBuilder<Offset>(
          tween: Tween(begin: Offset.zero, end: _aim),
          duration: const Duration(milliseconds: 280),
          curve: Curves.easeOutCubic,
          builder: (context, v, child) {
            final m = Matrix4.identity()
              // Перспектива: без неё наклон читается сжатием, а не объёмом.
              ..setEntry(3, 2, 0.0012)
              ..translateByDouble(0.0, 0.0, _hover ? -widget.lift : 0.0, 1.0)
              ..rotateY(v.dx * widget.strength)
              ..rotateX(-v.dy * widget.strength);
            return Transform(
              alignment: Alignment.center,
              transform: m,
              child: child,
            );
          },
          child: widget.child,
        ),
      ),
    );
  }
}
