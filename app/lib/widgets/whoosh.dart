// Переход между шагами мастера: провал вперёд.
//
// Ощущение простое: камера ныряет СКВОЗЬ текущий экран вглубь, и там из
// глубины поднимается следующий. Уходящий налетает на зрителя, растёт и
// растворяется; приходящий выплывает издалека — маленький, смазанный,
// чуть наклонённый, — и встаёт ровно.
//
// Штатный AnimatedSwitcher так не умеет: он отдаёт обеим половинам один
// прогресс, и уходящий обязан двигаться туда же, откуда приходит новый.
// Получается вежливое подрагивание. Здесь свой контроллер и две роли.
//
// Глубина настоящая, а не имитация масштабом: в матрице задана
// перспектива (entry 3,2), поэтому дальний кадр сходится к точке схода и
// лёгкий наклон по X читается как объём.
//
// Смаз нарастает к середине пути и гаснет к краям — он и даёт скорость.
// Дорогие слои (перспектива, размытие) живут РОВНО столько, сколько идёт
// переход: в покое возвращается голый ребёнок, без единого лишнего слоя,
// а RepaintBoundary не пускает движение перерисовывать остальной экран.
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';

import '../theme.dart';

class Whoosh extends StatefulWidget {
  /// Ребёнок с ключом: смена ключа и запускает переход.
  final Widget child;
  final Duration duration;

  /// Сила смаза на пике. 0 — выключить.
  final double blur;

  final Duration coalesce;
  const Whoosh({
    super.key,
    required this.child,
    this.duration = const Duration(milliseconds: 620),
    this.blur = 8,
    this.coalesce = const Duration(milliseconds: 260),
  });

  @override
  State<Whoosh> createState() => _WhooshState();
}

class _WhooshState extends State<Whoosh> with SingleTickerProviderStateMixin {
  late final AnimationController _c;
  Widget? _leaving;

  @override
  void initState() {
    super.initState();
    _c = AnimationController(vsync: this, duration: widget.duration, value: 1);
    _c.addStatusListener((s) {
      // Уходящий кадр держим ровно до конца полёта и сразу отпускаем,
      // иначе он остаётся в дереве и зря считается.
      if (s == AnimationStatus.completed && _leaving != null) {
        setState(() => _leaving = null);
      }
    });
  }

  /// Когда в последний раз менялся ключ — для склейки быстрых смен.
  DateTime? _changedAt;

  @override
  void didUpdateWidget(Whoosh old) {
    super.didUpdateWidget(old);
    if (old.child.key == widget.child.key) return;
    // Движение выключено — меняем содержимое БЕЗ полёта. Нырок сквозь
    // экран на шестьсот миллисекунд и есть то самое движение, ради
    // которого настройку выключают; оставлять его включённым значило бы
    // выключить фон и сделать вид, что просьбу услышали.
    if (!uiMotion) {
      _leaving = null;
      _c.value = 1;
      return;
    }
    final now = DateTime.now();
    final quick = _changedAt != null &&
        now.difference(_changedAt!) < widget.coalesce &&
        _c.isAnimating;
    _changedAt = now;
    // Смена догнала предыдущую — полёт НЕ перезапускаем. Он и так несёт
    // свежее содержимое, а второй старт сбросил бы его в начало: именно
    // это и выглядело рывками. Уходящий кадр при этом остаётся прежним —
    // он всё равно уже растворяется.
    if (quick) return;
    _leaving = old.child;
    _c.forward(from: 0);
  }

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    // Высота меняется ПЛАВНО. Экраны разного размера (нумпад против одной
    // кнопки), и без этого соседи прыгали бы на месте: содержимое летит
    // красиво, а всё вокруг него скачет — движение выглядит рваным.
    return AnimatedSize(
      duration: widget.duration,
      curve: Curves.easeOutCubic,
      alignment: Alignment.topCenter,
      child: _flight(),
    );
  }

  Widget _flight() {
    return RepaintBoundary(
      child: AnimatedBuilder(
        animation: _c,
        builder: (context, _) {
          final v = _c.value;
          if (v >= 1) return widget.child; // покой — никаких слоёв
          final blur = widget.blur * (1 - (2 * v - 1).abs());

          // Приходящий: из глубины к зрителю. easeOutExpo — быстрый
          // подлёт и мягкая остановка, тот самый «вжух».
          final inT = Curves.easeOutExpo.transform(v);
          final incoming = _layer(
            widget.child,
            z: -420 * (1 - inT),
            tilt: -0.28 * (1 - inT),
            opacity: (v * 2.4).clamp(0.0, 1.0),
            blur: blur,
          );

          if (_leaving == null) return incoming;

          // Уходящий: налетает на зрителя и растворяется РАНЬШЕ, чем
          // подойдёт новый, — иначе два кадра наложатся в кашу.
          final outT = Curves.easeInCubic.transform(v);
          final leaving = IgnorePointer(
            child: _layer(
              _leaving!,
              z: 260 * outT,
              tilt: 0.16 * outT,
              opacity: (1 - v * 2.0).clamp(0.0, 1.0),
              blur: blur,
            ),
          );

          // Уходящий кладём ПОЗИЦИОНИРОВАННЫМ: так он не участвует в
          // расчёте размера, и высота считается только по приходящему.
          // Иначе стопка держала бы размер по большему из двух, а в конце
          // перехода схлопывалась рывком — то самое дёрганье.
          return Stack(
            alignment: Alignment.topCenter,
            children: [
              Positioned(top: 0, left: 0, right: 0, child: leaving),
              incoming,
            ],
          );
        },
      ),
    );
  }

  /// Кадр в глубине: [z] — расстояние (минус — вдаль), [tilt] — наклон по X.
  Widget _layer(
    Widget child, {
    required double z,
    required double tilt,
    required double opacity,
    required double blur,
  }) {
    final m = Matrix4.identity()
      // Перспектива: без неё z и наклон дали бы просто масштаб и сжатие.
      ..setEntry(3, 2, 0.0011)
      ..translateByDouble(0.0, 0.0, z, 1.0)
      ..rotateX(tilt);

    Widget w = Transform(
      transform: m,
      alignment: Alignment.center,
      child: Opacity(opacity: opacity, child: child),
    );
    if (blur > 0.05) {
      w = ImageFiltered(
        imageFilter: ui.ImageFilter.blur(
          // По ходу движения смаз сильнее: равномерное размытие читается
          // как расфокус, а не как скорость.
          sigmaX: blur * .4,
          sigmaY: blur,
          tileMode: TileMode.decal,
        ),
        child: w,
      );
    }
    return w;
  }
}
