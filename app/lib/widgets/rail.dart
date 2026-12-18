// Левый рельс навигации: иконки, бегущая метка, подсказки.

import 'package:material_ui/material_ui.dart';

import '../theme.dart';
import 'ui.dart';

class RailItem {
  final String icon;
  final String tip;
  const RailItem(this.icon, this.tip);
}

class Rail extends StatelessWidget {
  final List<RailItem> top;
  final List<RailItem> bottom;
  final int current;
  final ValueChanged<int> onPick;
  /// Что стоит НАД нижней группой и вкладкой не является — переключатель
  /// языка. Метку бегунка это не сбивает: нижние пункты считаются от низа
  /// колонки, а не от этого места.
  final Widget? extra;
  final Set<int> sepAfter;
  const Rail({super.key, required this.top, required this.bottom,
      required this.current, required this.onPick, this.extra,
      this.sepAfter = const {}});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    const slot = 42.0; // 38 кнопка + 4 зазор
    const pad = 11.0; // отступ колонки сверху и снизу
    const mark = 26.0; // высота бегущей метки
    const fp = 4.0; // поле внутри рамки сверху и снизу
    const fb = 1.0; // толщина рамки
    const gap = 10.0; // зазор между блоками
    const frame = fp + fb; // сдвиг первого пункта внутри рамки

    // Сколько блоков стоит ВЫШЕ пункта: каждый добавляет свои поля и зазор.
    double blocksAbove(int i) =>
        (2 * frame + gap) * sepAfter.where((k) => k < i).length;

    Widget box(List<Widget> kids) => Container(
          width: 48,
          padding: const EdgeInsets.symmetric(vertical: fp),
          decoration: BoxDecoration(
            color: t.acc.withValues(alpha: .035),
            borderRadius: BorderRadius.circular(13),
            border: Border.all(color: t.acc.withValues(alpha: .32), width: fb),
          ),
          child: Column(mainAxisSize: MainAxisSize.min, children: kids),
        );

    Widget btn(int i, RailItem it) => _RailBtn(
        item: it, active: i == current, onTap: () => onPick(i));

    // Без BackdropFilter: фон уже мягкий (Sky), а живое размытие под
    // рельсом пересчитывалось на каждом кадре окна.
    return ClipRect(
      child: RepaintBoundary(
        child: Container(
          width: 56,
          decoration: BoxDecoration(
            color: t.deep.withValues(alpha: .68),
            border: Border(right: BorderSide(color: t.line)),
          ),
          child: LayoutBuilder(builder: (context, bx) {
            // Нижние пункты («Справка», «Настройки») прижаты к низу
            // распоркой, поэтому их место НЕ продолжает верхний список.
            // Пока метка считалась одной формулой на всех, при выборе
            // этих двух она уезжала наверх — к чужим иконкам.
            final low = current - top.length;
            final markTop = low < 0
                ? pad + frame + current * slot + blocksAbove(current) +
                    (slot - mark) / 2 - 2
                : bx.maxHeight - pad - frame - (bottom.length - low) * slot +
                    (slot - mark) / 2 - 2;
            return Stack(alignment: Alignment.topCenter, children: [
              AnimatedPositioned(
                duration: const Duration(milliseconds: 560),
                curve: const Cubic(.34, 1.36, .64, 1),
                top: markTop - (36 - mark) / 2,
                child: IgnorePointer(
                  child: Container(
                    width: 36, height: 36,
                    decoration: BoxDecoration(
                      color: t.acc.withValues(alpha: .13),
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: t.acc.withValues(alpha: .28)),
                    ),
                  ),
                ),
              ),
              Positioned.fill(
                top: pad, bottom: pad,
                child: Column(children: [
                  // Верх — блоками по разделителям sepAfter.
                  for (final (gi, g) in _groups(top.length).indexed) ...[
                    if (gi > 0) const SizedBox(height: gap),
                    box([for (final i in g) btn(i, top[i])]),
                  ],
                  const Spacer(),
                  if (extra != null) ...[extra!, const SizedBox(height: 6)],
                  if (bottom.isNotEmpty)
                    box([
                      for (var i = 0; i < bottom.length; i++)
                        btn(top.length + i, bottom[i]),
                    ]),
                ]),
              ),
            ]);
          }),
        ),
      ),
    );
  }
}

extension on Rail {
  /// Номера верхних пунктов, разложенные по блокам (граница — sepAfter).
  List<List<int>> _groups(int n) {
    final out = <List<int>>[[]];
    for (var i = 0; i < n; i++) {
      out.last.add(i);
      if (sepAfter.contains(i) && i < n - 1) out.add([]);
    }
    return out;
  }
}

class _RailBtn extends StatefulWidget {
  final RailItem item;
  final bool active;
  final VoidCallback onTap;
  const _RailBtn({required this.item, required this.active, required this.onTap});

  @override
  State<_RailBtn> createState() => _RailBtnState();
}

/// Кнопка рельса. Подпись при наведении — своя, а не системная
/// подсказка: та появляется НАД иконкой и через паузу, то есть в рельсе
/// шириной 56 пикселей она перекрывает соседний пункт и приходит тогда,
/// когда человек уже увёл мышь. Наша выезжает СБОКУ и сразу.
class _RailBtnState extends State<_RailBtn> {
  bool _hover = false;
  final _link = LayerLink();
  final _tip = OverlayPortalController();

  void _setHover(bool on) {
    if (_hover == on) return;
    setState(() => _hover = on);
    on ? _tip.show() : _tip.hide();
  }

  @override
  void dispose() {
    if (_tip.isShowing) _tip.hide();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Padding(
      padding: const EdgeInsets.only(bottom: 4),
      child: CompositedTransformTarget(
        link: _link,
        child: OverlayPortal(
          controller: _tip,
          overlayChildBuilder: (context) => Positioned(
            left: 0, top: 0,
            child: CompositedTransformFollower(
              link: _link,
              targetAnchor: Alignment.centerRight,
              followerAnchor: Alignment.centerLeft,
              offset: const Offset(10, 0),
              child: const IgnorePointer(child: _Tip()),
            ),
          ),
          child: MouseRegion(
            onEnter: (_) => _setHover(true),
            onExit: (_) => _setHover(false),
            child: GestureDetector(
              onTap: widget.onTap,
              child: AnimatedContainer(
                duration: const Duration(milliseconds: 220),
                curve: spring,
                width: 38, height: 38,
                transform: Matrix4.identity()
                  ..scaleByDouble(_hover ? 1.08 : 1.0, _hover ? 1.08 : 1.0, 1, 1),
                transformAlignment: Alignment.center,
                decoration: BoxDecoration(
                  color: widget.active
                      ? Colors.transparent
                      : _hover
                          ? t.surf
                          : Colors.transparent,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Center(
                  child: widget.item.icon.startsWith('txt:')
                      // Крупнее и контрастнее: на 10.5 и цвете ink3 буквы
                      // и тонкие линии значков читались мыльными.
                      ? Text(widget.item.icon.substring(4),
                          style: ui(t, 11.5, weight: 600,
                              color: widget.active ? t.acc : _hover ? t.ink : t.ink2)
                              .copyWith(letterSpacing: .4))
                      : Ic(widget.item.icon, 20,
                          widget.active
                              ? t.acc
                              : _hover
                                  ? t.ink
                                  : t.ink2),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// Сама подпись: выезжает из-под иконки и проявляется. Держим её
/// отдельным виджетом с собственной анимацией входа — так она играет
/// один раз при появлении и не дёргается на каждой перерисовке рельса.
class _Tip extends StatefulWidget {
  const _Tip();

  @override
  State<_Tip> createState() => _TipState();
}

class _TipState extends State<_Tip> {
  double _v = 0;

  @override
  void initState() {
    super.initState();
    // Первый кадр — из исходного состояния, следующий — уже в конечное:
    // иначе анимировать нечего, виджет сразу рождается на месте.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) setState(() => _v = 1);
    });
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final item = context.findAncestorWidgetOfExactType<_RailBtn>();
    return AnimatedSlide(
      duration: const Duration(milliseconds: 260),
      curve: spring,
      offset: Offset(_v == 1 ? 0 : -.22, 0),
      child: AnimatedOpacity(
        duration: const Duration(milliseconds: 180),
        opacity: _v,
        child: Material(
          color: Colors.transparent,
          child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 7),
            decoration: BoxDecoration(
              color: t.surf2,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: t.line),
              boxShadow: const [
                BoxShadow(color: Color(0x66000000), blurRadius: 18,
                    offset: Offset(0, 6)),
              ],
            ),
            child: Text(item?.item.tip ?? '',
                style: ui(t, 12.5, weight: 600, color: t.ink)),
          ),
        ),
      ),
    );
  }
}

/// Переключатель языка на рельсе, рядом со справкой.
///
/// В Настройках он был двумя кнопками внутри строки — то есть за двумя
/// нажатиями и на другом экране. Язык переключают, когда текст УЖЕ перед
/// глазами и непонятен; ходить за этим в настройки поздно. Значок
/// показывает язык, который включится по нажатию, а не текущий: кнопка
/// обещает действие, а не состояние.
class LangSwitch extends StatefulWidget {
  final String lang;
  final ValueChanged<String> onPick;
  const LangSwitch({super.key, required this.lang, required this.onPick});

  @override
  State<LangSwitch> createState() => _LangSwitchState();
}

class _LangSwitchState extends State<LangSwitch> {
  bool _hover = false;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final next = widget.lang == 'ru' ? 'en' : 'ru';
    return Tooltip(
      message: next == 'en' ? 'Switch to English' : 'Переключить на русский',
      waitDuration: const Duration(milliseconds: 400),
      child: MouseRegion(
        onEnter: (_) => setState(() => _hover = true),
        onExit: (_) => setState(() => _hover = false),
        child: GestureDetector(
          onTap: () => widget.onPick(next),
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 160),
            width: 34, height: 24,
            alignment: Alignment.center,
            decoration: BoxDecoration(
              color: _hover ? t.surf3 : Colors.transparent,
              borderRadius: BorderRadius.circular(7),
              border: Border.all(color: _hover ? t.accDim : t.lineSoft),
            ),
            child: Text(next.toUpperCase(),
                style: mono(t, 10.5,
                    weight: FontWeight.w600,
                    color: _hover ? t.acc : t.ink3,
                    spacing: .8)),
          ),
        ),
      ),
    );
  }
}
