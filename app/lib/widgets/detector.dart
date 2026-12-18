import 'dart:async';
import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../theme.dart';
import 'idle.dart';
import 'key_art.dart';
import 'ui.dart';

class Detector extends StatefulWidget {
  /// Ключ найден — сыграть встречу и позвать [onSettled] по её концу.
  final bool found;
  final VoidCallback? onSettled;
  final double size;

  /// Чего ждём ОТ ЧЕЛОВЕКА прямо сейчас: `touch` — касания площадки,
  /// `code` — кода из аутентификатора, `channel` — кнопки в чате.
  /// `null` — ничего не ждём.
  ///
  /// Своё состояние сцены, а не просто другая подпись. Прежде окно в этот
  /// момент выглядело ровно как секунду назад: менялся текст, а ключ
  /// продолжал висеть как ни в чём не бывало — и человек, не прочитав
  /// строку, просто ждал. Ждала на самом деле железка, и ждала его.
  ///
  /// Ритм РАЗНЫЙ по смыслу. Касание — двойной удар, как палец по
  /// площадке: движение зовёт повторить его рукой. Код и чат — медленный
  /// вдох: там от руки ничего не нужно, нужно посмотреть в телефон, и
  /// частый пульс торопил бы зря. У Рутокена площадки нет вовсе, так что
  /// двойного удара он не покажет никогда.
  final String? awaiting;

  /// Чья железка на сцене: 'yubikey' или 'rutoken'. У них РАЗНЫЙ рисунок
  /// (см. KeyArt) — у токена нет площадки касания, и рисовать её значило
  /// бы обещать пальцем то, чего он не умеет.
  final String device;
  const Detector({
    super.key,
    required this.found,
    this.onSettled,
    this.size = 150,
    this.awaiting,
    this.device = 'yubikey',
  });

  @override
  State<Detector> createState() => _DetectorState();
}

class _DetectorState extends State<Detector> with SingleTickerProviderStateMixin {
  Timer? _tick;
  double _t = 0;
  bool _visible = true;
  late final AppLifecycleListener _life;
  late final AnimationController _burst;

  /// Куда тянется ключ и где он сейчас. Ключ разворачивается К КУРСОРУ —
  /// предмет в объёме, с которым человек взаимодействует, а не картинка.
  /// Текущий угол догоняет цель с отставанием: мгновенный поворот выдал
  /// бы рывок на каждое движение мыши, а инерция читается как вес.
  Offset _aim = Offset.zero;
  Offset _now = Offset.zero;
  bool _hover = false;

  /// Угол, на котором ключ застали в момент вставки: от него начинается
  /// оборот, чтобы движение не стартовало рывком.
  double _idleRy = 0;
  double _idleRx = 0;

  @override
  void initState() {
    super.initState();
    _burst = AnimationController(
      vsync: this,
      // Оборот должен читаться как жест, а не мелькнуть: и 1050, и 1300 мс
      // выглядели торопливыми.
      duration: const Duration(milliseconds: 1750),
    )..addStatusListener((s) {
        if (s == AnimationStatus.completed) widget.onSettled?.call();
      });
    _life = AppLifecycleListener(
      onShow: () => _setVisible(true),
      onHide: () => _setVisible(false),
    );
    uiAwake.addListener(_apply);
    _apply();
    if (widget.found) _burst.value = 1;
  }

  void _setVisible(bool v) {
    _visible = v;
    _apply();
  }

  void _apply() {
    // Кадры нужны и в ожидании: ключ найден, но сцена живёт — пульс
    // зовёт человека. Без этого таймер молчал бы ровно тогда, когда от
    // движения больше всего толку.
    // При выключенном движении кадры нужны ТОЛЬКО для ожидания: пульс
    // зовёт человека и заменить его нечем. Праздное парение ключа —
    // ровно то украшение, от которого настройка и избавляет.
    // Праздное парение — украшение: замирает, когда человек ничего не
    // делает (idle.dart). Ожидание касания не замирает никогда.
    final run = _visible &&
        (widget.awaiting != null || (uiMotion && uiAwake.value && !widget.found));
    if (run && _tick == null) {
      _tick = Timer.periodic(const Duration(milliseconds: 33), (_) {
        _t += 33;
        // Догоняем цель по чуть-чуть: это и даёт инерцию.
        _now = Offset(
          _now.dx + (_aim.dx - _now.dx) * .12,
          _now.dy + (_aim.dy - _now.dy) * .12,
        );
        if (mounted) setState(() {});
      });
    } else if (!run) {
      _tick?.cancel();
      _tick = null;
    }
  }

  /// Положение курсора → цель поворота, −1…1 от центра виджета.
  void _track(Offset local) {
    final s = widget.size;
    _aim = Offset(
      ((local.dx / s) * 2 - 1).clamp(-1.0, 1.0),
      ((local.dy / s) * 2 - 1).clamp(-1.0, 1.0),
    );
  }

  @override
  void didUpdateWidget(Detector old) {
    super.didUpdateWidget(old);
    _apply();
    if (widget.found && !old.found) _burst.forward(from: 0);
  }

  @override
  void dispose() {
    _tick?.cancel();
    uiAwake.removeListener(_apply);
    _life.dispose();
    _burst.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return RepaintBoundary(
      child: MouseRegion(
        onEnter: (_) => _hover = true,
        onExit: (_) {
          _hover = false;
          _aim = Offset.zero; // вернётся к покачиванию плавно, догоняя
        },
        onHover: (e) => _track(e.localPosition),
        child: SizedBox(
        width: widget.size,
        height: widget.size,
        child: AnimatedBuilder(
          animation: _burst,
          builder: (context, _) {
            // ВАЖНО: `raw` — сырой ход контроллера. Кривую накладываем
            // ровно один раз на каждую величину. Оборот раньше считался
            // от УЖЕ сглаженного значения — кривая поверх кривой, и весь
            // разгон сваливался в первые кадры: отсюда и был рывок.
            final raw = _burst.value;
            final b = Curves.easeOutCubic.transform(raw);

            // Поворот. В ожидании — медленное покачивание: предмет висит
            // в воздухе и живёт. На встрече — затухающее колебание вокруг
            // прямого положения: ключ доворачивается лицом и садится.
            double ry, rx, z;
            if (widget.found) {
              // ОДИН осмысленный оборот вокруг своей оси — и лицом к
              // человеку. Раньше здесь было затухающее колебание: оно
              // начиналось с −54°, тогда как ключ висел под ±9°, — разрыв
              // в первом же кадре, а полтора периода косинуса читались
              // дрожью, а не разворотом.
              //
              // Разрыва больше нет: оборот отсчитывается ОТ ТОГО УГЛА, на
              // котором ключ застали. (1−e)·(2π+угол) при e=0 совпадает с
              // текущим положением с точностью до полного круга, при e=1
              // даёт ровный ноль — то есть движение начинается ровно
              // оттуда, где ключ был, и заканчивается строго лицом.
              // Кривая с ПЛАВНЫМ разгоном и таким же торможением: у
              // easeOutQuart почти вся скорость приходилась на первые
              // кадры, и оборот начинался рывком. Здесь ключ трогается
              // мягко, идёт ровно и мягко останавливается — жест видно
              // целиком, а не мельком.
              final e = Curves.easeInOutCubic.transform(raw);
              ry = (1 - e) * (math.pi * 2 + _idleRy);
              rx = (1 - e) * _idleRx;
              // Глубиной не двигаем: ключ уже здесь, а прыжок вдаль на
              // первом кадре был бы вторым разрывом.
              z = 0;
            } else {
              // Покачивание само по себе + доворот к курсору. Когда мышь
              // ушла, цель — центр, и ключ плавно возвращается к своему
              // дыханию: резкого «отпускания» не происходит.
              final s = _t / 1000;
              ry = 0.16 * math.sin(s * 0.62) + 0.42 * _now.dx;
              rx = 0.07 * math.sin(s * 0.41 + 1.1) - 0.30 * _now.dy;
              // Запоминаем, где ключ висел: от этого угла и пойдёт оборот,
              // когда ключ вставят, — иначе разворот начнётся с рывка.
              _idleRy = ry;
              _idleRx = rx;
              // Под курсором ключ чуть подаётся навстречу — как будто его
              // можно взять.
              z = 34 * (_hover ? 1 : 0) * (1 - _now.distance.clamp(0, 1) * .4);
            }

            final m = Matrix4.identity()
              // Перспектива настоящая: без неё поворот выглядел бы
              // плоским сжатием, а не объёмом.
              ..setEntry(3, 2, 0.0016)
              ..translateByDouble(0.0, 0.0, z, 1.0)
              ..rotateY(ry)
              ..rotateX(rx);

            // Пульс ожидания. 0…1 по кругу, ритм — по тому, чего ждём.
            final wait = widget.awaiting;
            double pulse = 0;
            if (wait != null) {
              if (wait == 'touch') {
                // Двойной удар и пауза: та-та … та-та. Палец по площадке.
                final ph = (_t % 1200) / 1200;
                double hit(double c) =>
                    math.max(0, 1 - (((ph - c).abs()) / .10)).toDouble();
                pulse = math.max(hit(.06), hit(.24));
              } else {
                // Медленный вдох: ждём телефон, торопить нечем.
                pulse = (math.sin((_t % 2200) / 2200 * 2 * math.pi) + 1) / 2;
              }
            }

            return Stack(alignment: Alignment.center, children: [
              // Ожидание: кольцо сходится к ключу в такт пульсу. Оно
              // ЗА ключом, поэтому не спорит с его контуром — тем самым,
              // из-за которого забраковали бегущие кольца первой версии.
              if (wait != null)
                Opacity(
                  opacity: (.20 + .55 * pulse).clamp(0.0, 1.0),
                  child: Container(
                    width: widget.size * (1.02 - .16 * pulse),
                    height: widget.size * (1.02 - .16 * pulse),
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      border: Border.all(
                        color: t.acc.withValues(alpha: .55),
                        width: 1.4 + 1.6 * pulse,
                      ),
                    ),
                  ),
                ),
              // Значок «что от вас нужно» — у нижнего края ключа, там же,
              // где на встрече встаёт галочка. Одно место для ответов
              // сцены: человек уже знает, куда смотреть.
              if (wait != null)
                Transform.translate(
                  offset: Offset(0, widget.size * .46),
                  child: Opacity(
                    opacity: (.55 + .45 * pulse).clamp(0.0, 1.0),
                    child: Ic(
                      switch (wait) {
                        'touch' => 'touch',
                        'code' => 'clock',
                        _ => 'mail',
                      },
                      widget.size * .17,
                      t.acc,
                    ),
                  ),
                ),
              // Вспышка на встрече: ореол разгорается и гаснет, в том же
              // зелёном, что и галочка, — они одно событие.
              if (widget.found)
                Opacity(
                  opacity: (math.sin(b * math.pi) * .85).clamp(0.0, 1.0),
                  child: Container(
                    width: widget.size * (.55 + .55 * b),
                    height: widget.size * (.55 + .55 * b),
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      gradient: RadialGradient(colors: [
                        t.ok.withValues(alpha: .55),
                        t.ok.withValues(alpha: .16),
                        t.ok.withValues(alpha: 0),
                      ], stops: const [0, .45, 1]),
                    ),
                  ),
                ),
              Transform(
                alignment: Alignment.center,
                transform: m,
                child: Transform.scale(
                  // Лёгкий «вдох» на середине оборота: движение получает
                  // вес, но глубиной мы не двигаем — прыжок вдаль на
                  // первом кадре был бы разрывом.
                  scale: widget.found ? 1 + .09 * math.sin(b * math.pi) : 1,
                  child: KeyArt(calling: !widget.found, size: widget.size * .78,
                      device: widget.device),
                ),
              ),
              if (widget.found)
                Transform.translate(
                  // Смещаем НЕМНОГО — так знак ложится на сам ключ, ближе
                  // к нижнему правому краю. Через Positioned он уезжал к
                  // границе виджета и висел сбоку огрызком.
                  offset: Offset(widget.size * .22, widget.size * .30),
                  child: Opacity(
                    opacity: ((b - .5) / .5).clamp(0, 1),
                    child: Transform.scale(
                      scale: .5 + .5 * Curves.easeOutBack
                          .transform(((b - .5) / .5).clamp(0, 1)),
                      child: Container(
                        width: widget.size * .25,
                        height: widget.size * .25,
                        decoration: BoxDecoration(
                          color: t.ok,
                          shape: BoxShape.circle,
                          boxShadow: [
                            BoxShadow(
                              color: t.ok.withValues(alpha: .5),
                              blurRadius: 18,
                            ),
                          ],
                        ),
                        child: Icon(Icons.check_rounded,
                            size: widget.size * .16, color: t.deep),
                      ),
                    ),
                  ),
                ),
            ]);
          },
        ),
        ),
      ),
    );
  }
}
