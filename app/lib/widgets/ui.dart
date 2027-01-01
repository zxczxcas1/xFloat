// Общие элементы прототипа: кнопки, чипы, переключатель, тосты, шторки.
import 'dart:math' as math;
import 'dart:ui' show ImageFilter;

import 'package:material_ui/material_ui.dart';
import 'package:flutter_svg/flutter_svg.dart';

import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import '../theme.dart';

/// Иконка из авторского набора прототипа (assets/icons/*.svg),
/// перекрашивается в любой цвет темы.
class Ic extends StatelessWidget {
  final String name;
  final double size;
  final Color color;
  const Ic(this.name, this.size, this.color, {super.key});

  @override
  Widget build(BuildContext context) => SvgPicture.asset(
        'assets/icons/$name.svg',
        width: size, height: size,
        colorFilter: ColorFilter.mode(color, BlendMode.srcIn),
      );
}

String mailIconOf(String addrOrHost) =>
    RegExp(r'gmail\.com|googlemail\.com').hasMatch(addrOrHost.toLowerCase()) ? 'gmail' : 'mail';

const double chipPadH = 10, chipPadV = 6, chipRadius = 8;
const double chipFont = 11.5, chipIcon = 13;

class Btn extends StatefulWidget {
  /// Пустая подпись — кнопка становится КВАДРАТНОЙ и показывает только
  /// значок. Тогда обязателен `tip`: значок без подписи и без подсказки
  /// человек читать не обязан.
  final String label;
  final String? icon;
  /// Подсказка при наведении. Нужна там, где подписи нет.
  final String? tip;
  final VoidCallback? onTap;
  final bool solid, quiet, danger, sm;
  const Btn(this.label,
      {super.key, this.icon, this.tip, this.onTap,
       this.solid = false, this.quiet = false, this.danger = false, this.sm = true})
      : assert(label != '' || icon != null, 'кнопка без подписи обязана иметь значок'),
        assert(label != '' || tip != null, 'кнопка без подписи обязана иметь подсказку');

  @override
  State<Btn> createState() => _BtnState();
}

class _BtnState extends State<Btn> {
  bool _hover = false, _down = false;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final off = widget.onTap == null;
    Color bg, fg, br;
    if (widget.solid) {
      bg = _hover ? t.accHot : t.acc; fg = t.onAcc; br = bg;
    } else if (widget.danger) {
      bg = _hover ? t.crit.withValues(alpha: .14) : Colors.transparent;
      fg = t.crit; br = t.crit.withValues(alpha: _hover ? 1 : .45);
    } else if (widget.quiet) {
      bg = _hover ? t.surf3 : Colors.transparent;
      fg = _hover ? t.ink : t.ink2; br = Colors.transparent;
    } else {
      bg = _hover ? t.surf2 : t.surf3; fg = t.ink;
      br = _hover ? t.accDim : t.line;
    }
    final iconOnly = widget.label.isEmpty;
    final core = MouseRegion(
      cursor: off ? SystemMouseCursors.basic : SystemMouseCursors.click,
      onEnter: off ? null : (_) => setState(() => _hover = true),
      onExit: off ? null : (_) => setState(() => _hover = false),
      child: GestureDetector(
        onTapDown: off ? null : (_) => setState(() => _down = true),
        onTapCancel: off ? null : () => setState(() => _down = false),
        onTapUp: off ? null : (_) => setState(() => _down = false),
        onTap: widget.onTap,
        child: AnimatedScale(
          duration: const Duration(milliseconds: 130),
          curve: ease,
          scale: _down ? .96 : 1,
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 180),
            padding: iconOnly
                // Равные поля со всех сторон — иначе «квадратная» кнопка
                // выходит прямоугольной на глаз.
                ? EdgeInsets.all(widget.sm ? 6 : 8)
                : widget.sm
                    ? const EdgeInsets.symmetric(
                        horizontal: chipPadH, vertical: chipPadV)
                    : const EdgeInsets.symmetric(horizontal: 13, vertical: 8),
            decoration: BoxDecoration(
              color: bg,
              borderRadius: BorderRadius.circular(widget.sm ? chipRadius : 9),
              border: Border.all(color: br),
            ),
            // Содержимое по центру: кнопка, растянутая по сетке, иначе
            // прижимала бы подпись к левому краю, и ряд равных кнопок
            // читался бы как ряд разных.
            child: Row(
                mainAxisSize: MainAxisSize.min,
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
              if (widget.icon != null) ...[
                // Значок БЕЗ подписи несёт весь смысл кнопки — красим
                // его как текст, а не приглушённым: приглушённый читался
                // бы как «недоступно».
                Ic(widget.icon!, iconOnly ? 15 : chipIcon,
                    widget.solid ? t.onAcc : (iconOnly ? fg : t.ink3)),
                if (!iconOnly) const SizedBox(width: 6),
              ],
              if (!iconOnly)
                Flexible(
                  child: Text(widget.label,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: ui(t, widget.sm ? chipFont : 12.5,
                          weight: widget.solid ? 600 : 400, color: fg)),
                ),
            ]),
          ),
        ),
      ),
    );
    // Подсказку вешаем только там, где она есть: у кнопки с подписью
    // всплывашка поверх той же надписи — шум.
    // Приглушение — последним слоем, чтобы гасить и подпись, и значок, и
    // рамку разом, не разбирая четыре набора цветов выше.
    final shown = off ? Opacity(opacity: .45, child: core) : core;
    return widget.tip == null
        ? shown
        : Tooltip(message: widget.tip!, waitDuration: const Duration(milliseconds: 400), child: shown);
  }
}

/// .chip прототипа: точка + подпись в цвете состояния.
class StChip extends StatelessWidget {
  final String label;
  final Color color;
  const StChip(this.label, this.color, {super.key});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
      decoration: BoxDecoration(
        color: color.withValues(alpha: .14),
        borderRadius: BorderRadius.circular(99),
        border: Border.all(color: color.withValues(alpha: .4)),
      ),
      child: Row(mainAxisSize: MainAxisSize.min, children: [
        Container(width: 6, height: 6,
            decoration: BoxDecoration(color: color, shape: BoxShape.circle)),
        const SizedBox(width: 6),
        Text(label, style: ui(t, 11.5, weight: 600, color: color)),
      ]),
    );
  }
}

/// .sw прототипа: переключатель с пружиной.
class Sw extends StatelessWidget {
  final bool on;
  final ValueChanged<bool> onChanged;
  const Sw(this.on, this.onChanged, {super.key});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return GestureDetector(
      onTap: () => onChanged(!on),
      child: AnimatedContainer(
        duration: const Duration(milliseconds: 300),
        width: 42, height: 24,
        decoration: BoxDecoration(
          color: on ? t.accWash : t.surf3,
          borderRadius: BorderRadius.circular(99),
          border: Border.all(color: on ? t.acc : t.line),
        ),
        child: AnimatedAlign(
          duration: const Duration(milliseconds: 360),
          curve: spring,
          alignment: on ? Alignment.centerRight : Alignment.centerLeft,
          child: Container(
            width: 18, height: 18,
            margin: const EdgeInsets.symmetric(horizontal: 2),
            decoration: BoxDecoration(
                color: on ? t.acc : t.ink3, shape: BoxShape.circle),
          ),
        ),
      ),
    );
  }
}

/// set-row прототипа: заголовок, подпись и элемент управления справа.
class SetRow extends StatelessWidget {
  final String title, sub;
  final Widget? trailing;
  /// Что стоит ПОД строкой и относится к ней: набор кнопок выбора и
  /// прочее, что не влезает справа. Раньше такое клали соседним
  /// виджетом, и оно висело снаружи карточки — настройка выглядела
  /// оборванной, а кнопки под ней ничьими.
  final Widget? below;
  final bool flat;
  const SetRow(this.title, this.sub,
      {super.key, this.trailing, this.below, this.flat = false});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final body = Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Row(children: [
        Expanded(
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(title, style: ui(t, 12.5, weight: 600)),
            Text(sub, style: ui(t, 11.5, color: t.ink3)),
          ]),
        ),
        if (trailing != null) ...[const SizedBox(width: 12), trailing!],
      ]),
      if (below != null) ...[const SizedBox(height: 10), below!],
    ]);
    if (flat) {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 10, horizontal: 2),
        child: body,
      );
    }
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: t.surf2.withValues(alpha: .8),
        borderRadius: BorderRadius.circular(11),
        border: Border.all(color: t.lineSoft),
      ),
      child: body,
    );
  }
}

/// Группа настроек: заголовок и строки через волосяную линию.
///
/// Пустые места в списке — `null`, а не `SizedBox.shrink()`: строка
/// настройки, которой сейчас нет (выбора железки при одном ключе,
/// например), не должна оставлять за собой разделитель в пустоту.
class SetGroup extends StatelessWidget {
  final String title;
  final List<Widget?> rows;
  const SetGroup(this.title, this.rows, {super.key});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final live = <Widget>[for (final r in rows) ?r];
    if (live.isEmpty) return const SizedBox.shrink();
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Padding(
        padding: const EdgeInsets.fromLTRB(2, 16, 2, 4),
        child: Text(title.toUpperCase(), style: lbl(t)),
      ),
      for (var i = 0; i < live.length; i++) ...[
        live[i],
        ?(i == live.length - 1 ? null : Container(height: 1, color: t.lineSoft)),
      ],
    ]);
  }
}

/// Голос, переживающий перестройку.
///
/// Долгие операции (проверка резерва, смена рабочего ключа, стирание)
/// идут секундами, а панель за это время перестраивается — карточки
/// ключей живут внутри FutureBuilder, чей запрос перезапускается при
/// каждой перестройке. Контекст кнопки к концу операции уже мёртв,
/// `context.mounted` возвращает false, и подтверждение молча пропадает:
/// человек нажал «Проверить», ввёл PIN и не узнал ничего.
///
/// Поэтому наложение и тему берём ДО ожидания и говорим уже через них.
class Toaster {
  final OverlayState overlay;
  final Tk t;
  const Toaster(this.overlay, this.t);

  factory Toaster.of(BuildContext context) => Toaster(
        // Корневое наложение: оно живёт, пока живёт приложение.
        Overlay.of(context, rootOverlay: true),
        Theme.of(context).extension<Tk>()!,
      );

  void show(String message) => _toast(overlay, t, message);
}

/// Тост прототипа: пилюля снизу с пружиной.
void toast(BuildContext context, String message) =>
    Toaster.of(context).show(message);

void _toast(OverlayState overlay, Tk t, String message) {
  // Ошибка это или удача — узнаём по самому тексту: готовые тексты
  // ошибок лежат в словаре под ключами `e_` (см. isErrorText).
  final bad = isErrorText(message);
  // Ошибка, у которой есть куда идти, показывается с кнопкой: текст
  // «Настройки → Telegram» всё равно отправляет человека искать.
  // Такая всплывашка живёт дольше — на неё надо успеть нажать.
  final tab = errTabFor(message);
  final hasBtn = tab != null && errOpenTab != null;
  late OverlayEntry entry;
  entry = OverlayEntry(
    builder: (context) => Positioned(
      // Отступы по краям + перенос строк: длинное сообщение складывается,
      // а не уезжает за окно.
      bottom: 18, left: 14, right: 14,
      child: Center(
        child: TweenAnimationBuilder<double>(
          tween: Tween(begin: 0, end: 1),
          duration: const Duration(milliseconds: 400),
          curve: spring,
          builder: (context, v, child) => Opacity(
            opacity: v.clamp(0, 1),
            child: Transform.translate(offset: Offset(0, 16 * (1 - v)), child: child),
          ),
          child: Material(
            color: Colors.transparent,
            child: Container(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 9),
              decoration: BoxDecoration(
                color: t.surf3,
                borderRadius: BorderRadius.circular(99),
                border: Border.all(color: t.line),
                boxShadow: const [
                  BoxShadow(color: Color(0x66000000), blurRadius: 34, offset: Offset(0, 10)),
                ],
              ),
              child: Row(mainAxisSize: MainAxisSize.min, children: [
                // Значок по смыслу, а не всегда галочка. Отказ с зелёной
                // галочкой человек читает как удачу и идёт дальше —
                // а дальше не работает.
                Ic(bad ? 'x' : 'check', 15, bad ? t.crit : t.acc),
                const SizedBox(width: 9),
                Flexible(
                    child: Text(message,
                        style: ui(t, 12.5), maxLines: 3, softWrap: true)),
                if (hasBtn) ...[
                  const SizedBox(width: 10),
                  Btn(tr('open'), onTap: () {
                    entry.remove();
                    // Сначала закрыть то, что открыто ПОВЕРХ, и лишь
                    // потом переключать вкладку.
                    //
                    // Вкладки живут под модальными окнами: мастер
                    // рабочего места — диалог во весь экран с почти
                    // непрозрачной подложкой. Кнопка честно переключала
                    // вкладку, человек честно не видел ничего — и
                    // говорил, что кнопки никуда не ведут. Он был прав:
                    // «ведёт» — значит человек оказался там, куда звали,
                    // а не «состояние изменилось где-то за шторкой».
                    Navigator.maybeOf(overlay.context)
                        ?.popUntil((r) => r.isFirst);
                    errOpenTab!(tab);
                  }),
                ],
              ]),
            ),
          ),
        ),
      ),
    ),
  );
  overlay.insert(entry);
  Future.delayed(Duration(milliseconds: hasBtn ? 7000 : 2400), () {
    // Кнопка могла уже убрать всплывашку — снимать дважды нельзя.
    if (entry.mounted) entry.remove();
  });
}

Widget wizardBox(BuildContext context,
    {required double width, required Widget child, double pad = 24}) {
  final t = Theme.of(context).extension<Tk>()!;
  final sz = MediaQuery.of(context).size;
  return Center(
    child: Material(
      color: Colors.transparent,
      child: Container(
        width: math.min(width, sz.width - 24),
        constraints: BoxConstraints(maxHeight: sz.height - 56),
        padding: EdgeInsets.all(pad),
        decoration: BoxDecoration(
          color: t.surf,
          borderRadius: BorderRadius.circular(16),
          border: Border.all(color: t.line),
          boxShadow: const [
            BoxShadow(
                color: Color(0x80000000), blurRadius: 70, offset: Offset(0, 28)),
          ],
        ),
        child: SingleChildScrollView(child: child),
      ),
    ),
  );
}

/// Шторка прототипа (.sheet): затемнение + карточка с пружиной.
Future<T?> sheet<T>(BuildContext context, Widget child) {
  final t = Theme.of(context).extension<Tk>()!;
  return showGeneralDialog<T>(
    context: context,
    barrierDismissible: true,
    // Подпись для голосового доступа — её ЧИТАЮТ вслух, значит она текст.
    barrierLabel: tr('close_low'),
    barrierColor: t.deep.withValues(alpha: .26),
    transitionDuration: const Duration(milliseconds: 300),
    transitionBuilder: (context, a, _, page) {
      final v = CurvedAnimation(parent: a, curve: spring);
      return FadeTransition(
        opacity: a,
        child: ScaleTransition(
          scale: Tween(begin: .94, end: 1.0).animate(v),
          child: page,
        ),
      );
    },
    pageBuilder: (context, _, _) => Center(
      child: Material(
        color: Colors.transparent,
        child: Builder(builder: (context) {
        // Размер — по окну, а не числом. 430×520 не помещались в самое
        // узкое окно, которое мы же и разрешаем (380×460): шторка
        // вылезала за края. А в высоком окне лишняя высота, наоборот,
        // избавляет от прокрутки — ровно то, чего мы и добиваемся.
        final sz = MediaQuery.of(context).size;
        final live = Theme.of(context).extension<Tk>()!;
        final edge = live.light ? Colors.black : Colors.white;
        return Container(
          width: math.min(520.0, sz.width - 24),
          constraints: BoxConstraints(maxHeight: sz.height - 56),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(16),
            boxShadow: const [
              BoxShadow(color: Color(0x66000000), blurRadius: 60, offset: Offset(0, 24)),
            ],
          ),
          child: ClipRRect(
            borderRadius: BorderRadius.circular(16),
            child: BackdropFilter(
              filter: ImageFilter.blur(sigmaX: 18, sigmaY: 18),
              child: Container(
                padding: const EdgeInsets.all(16),
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(16),
                  gradient: LinearGradient(
                    begin: Alignment.topCenter,
                    end: Alignment.bottomCenter,
                    colors: [
                      live.surf2.withValues(alpha: live.light ? .86 : .58),
                      live.surf.withValues(alpha: live.light ? .80 : .50),
                    ],
                  ),
                  border: Border.all(color: edge.withValues(alpha: .09)),
                ),
                child: child,
              ),
            ),
          ),
        );
        }),
      ),
    ),
  );
}

/// Карточка «значок · название · пояснение · действия».
///
/// Один вид на все разделы: раньше каждая панель рисовала свою разметку,
/// и они разъезжались — где-то жирный заголовок с пояснением, где-то
/// одна серая строка. В узком окне действия уезжают на свою строку:
/// кнопки с длинными подписями съедали всю ширину, и заголовок сжимался
/// в колонку по букве.
class InfoCard extends StatelessWidget {
  final String icon;
  final String title;
  final String? sub;
  final List<Widget> actions;
  /// Требует внимания: жёлтый фон и рамка.
  final bool warn;
  /// Цвет значка, когда состояние хорошее (обычно t.ok).
  final Color? tint;
  final bool compact;
  /// Правый край шапки — чип состояния.
  final Widget? trailing;
  /// Своё содержимое под пояснением: строки «ключ — значение» и прочее.
  final Widget? body;
  const InfoCard({
    super.key,
    required this.icon,
    required this.title,
    this.sub,
    this.actions = const [],
    this.warn = false,
    this.tint,
    this.compact = false,
    this.trailing,
    this.body,
  });

  bool get stacked => compact || actions.length > 2;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final text = Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text(title, style: ui(t, 12.5, weight: 600)),
      if (sub != null) ...[
        const SizedBox(height: 2),
        Text(sub!, style: ui(t, 11.5, color: t.ink3)),
      ],
    ]);
    final head = Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Padding(
        padding: const EdgeInsets.only(top: 1),
        child: Ic(icon, 17, warn ? t.warn : (tint ?? t.ink3)),
      ),
      const SizedBox(width: 10),
      Expanded(child: text),
      if (trailing != null) ...[const SizedBox(width: 10), trailing!],
    ]);
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: warn ? t.warn.withValues(alpha: .1) : null,
        borderRadius: BorderRadius.circular(15),
        border: Border.all(
            color: warn ? t.warn.withValues(alpha: .45) : t.lineSoft),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        if (stacked || actions.isEmpty) head else
          Row(children: [
            Expanded(child: head),
            for (final a in actions) ...[const SizedBox(width: 7), a],
          ]),
        if (body != null) ...[const SizedBox(height: 10), body!],
        if (stacked && actions.isNotEmpty) ...[
          const SizedBox(height: 11),
          Wrap(spacing: 7, runSpacing: 7, children: actions),
        ],
      ]),
    );
  }
}

/// Строка «ключ — значение» внутри карточки.
class KvRow extends StatelessWidget {
  final String k;
  final String v;
  /// Значение, которое надо заметить: например «пар SSH нет».
  final bool hot;
  const KvRow(this.k, this.v, {super.key, this.hot = false});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Container(
      padding: const EdgeInsets.symmetric(vertical: 7),
      decoration: BoxDecoration(
        border: Border(bottom: BorderSide(color: t.lineSoft)),
      ),
      child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Expanded(child: Text(k, style: ui(t, 11.5, color: t.ink3))),
        const SizedBox(width: 12),
        Flexible(
          child: Text(v,
              textAlign: TextAlign.right,
              style: mono(t, 12.5, color: hot ? t.warn : t.ink2)),
        ),
      ]),
    );
  }
}

class Countdown extends StatelessWidget {
  final int left, total;
  final double size;
  const Countdown({super.key, required this.left, required this.total,
      this.size = 54});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final frac = total <= 0 ? 0.0 : (left / total).clamp(0.0, 1.0);
    // Последние пять секунд — тревожным цветом: успеваешь или уже нет,
    // человек должен видеть это заранее, а не по факту.
    final color = left <= 5 ? t.crit : t.acc;
    return SizedBox(
      width: size, height: size,
      child: Stack(alignment: Alignment.center, children: [
        CustomPaint(
            size: Size.square(size),
            painter: _RingPainter(frac, color, t.lineSoft, size / 18)),
        Text('$left',
            style: mono(t, size * .28, weight: FontWeight.w600, color: color)),
      ]),
    );
  }
}

class _RingPainter extends CustomPainter {
  final double frac, w;
  final Color color, rest;
  const _RingPainter(this.frac, this.color, this.rest, this.w);

  @override
  void paint(Canvas canvas, Size size) {
    final r = Rect.fromLTWH(w, w, size.width - w * 2, size.height - w * 2);
    canvas.drawArc(r, 0, math.pi * 2, false,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = w
          ..color = rest);
    if (frac <= 0) return;
    canvas.drawArc(r, -math.pi / 2, math.pi * 2 * frac, false,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = w
          ..strokeCap = StrokeCap.round
          ..color = color);
  }

  @override
  bool shouldRepaint(_RingPainter old) =>
      old.frac != frac || old.color != color;
}


/// Поле поиска с крестиком сброса.
///
/// Необязательные [controller] и [focusNode] — когда полем управляет экран:
/// «Секреты» ставят в него курсор при показе и по Cmd/Ctrl+F, очищают по
/// Esc. [autofocus] — курсор в поле сразу; [trail] — мелкая подпись у
/// правого края пустого поля (подсказка сочетания клавиш).
class FindField extends StatefulWidget {
  final String hint;
  final String initial;
  final ValueChanged<String> onChanged;
  final TextEditingController? controller;
  final FocusNode? focusNode;
  final bool autofocus;
  final String? trail;
  const FindField(
      {super.key, required this.hint, this.initial = '', required this.onChanged,
       this.controller, this.focusNode, this.autofocus = false, this.trail});

  @override
  State<FindField> createState() => _FindFieldState();
}

class _FindFieldState extends State<FindField> {
  TextEditingController? _own;
  TextEditingController get _ctrl =>
      widget.controller ?? (_own ??= TextEditingController(text: widget.initial));

  @override
  void initState() {
    super.initState();
    // Поле могли очистить снаружи (Esc, «Сбросить») — крестик и подпись
    // у края обязаны это заметить.
    widget.controller?.addListener(_ext);
  }

  void _ext() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    widget.controller?.removeListener(_ext);
    _own?.dispose();
    super.dispose();
  }

  void _set(String v) {
    widget.onChanged(v);
    setState(() {}); // показать или убрать крестик
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return SizedBox(
      height: 34,
      child: TextField(
        controller: _ctrl,
        focusNode: widget.focusNode,
        autofocus: widget.autofocus,
        onChanged: _set,
        style: ui(t, 12.5),
        cursorColor: t.acc,
        decoration: InputDecoration(
          hintText: widget.hint,
          hintStyle: ui(t, 12.5, color: t.ink3),
          prefixIcon: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 10),
            child: Ic('search', 15, t.ink3),
          ),
          prefixIconConstraints: const BoxConstraints(minWidth: 35, minHeight: 15),
          suffixIcon: _ctrl.text.isEmpty
              ? (widget.trail == null
                  ? null
                  : Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 10),
                      child: Text(widget.trail!, style: mono(t, 10.5, color: t.ink3)),
                    ))
              : GestureDetector(
                  onTap: () {
                    _ctrl.clear();
                    _set('');
                  },
                  child: Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 10),
                    child: Ic('x', 13, t.ink3),
                  ),
                ),
          suffixIconConstraints: const BoxConstraints(minWidth: 33, minHeight: 13),
          isDense: true,
          contentPadding: const EdgeInsets.symmetric(vertical: 8),
          filled: true,
          fillColor: t.surf2,
          enabledBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(11),
              borderSide: BorderSide(color: t.line)),
          focusedBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(11),
              borderSide: BorderSide(color: t.acc)),
        ),
      ),
    );
  }
}

MenuStyle _ddStyle(Tk t) => MenuStyle(
      backgroundColor: WidgetStatePropertyAll(t.surf2),
      surfaceTintColor: const WidgetStatePropertyAll(Colors.transparent),
      side: WidgetStatePropertyAll(BorderSide(color: t.line)),
      padding: const WidgetStatePropertyAll(EdgeInsets.all(5)),
      elevation: const WidgetStatePropertyAll(24),
      shadowColor: const WidgetStatePropertyAll(Color(0xB3000000)),
      shape: WidgetStatePropertyAll(
          RoundedRectangleBorder(borderRadius: BorderRadius.circular(11))),
    );

ButtonStyle _ddItem(Tk t) => MenuItemButton.styleFrom(
      minimumSize: const Size.fromHeight(34),
      padding: const EdgeInsets.symmetric(horizontal: 9),
      visualDensity: VisualDensity.compact,
      overlayColor: t.surf3,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(7)),
    );

/// Вид выпадающего меню и его пункта — для меню, собранных в экране
/// (папки «Секретов»): тот же, что у [PickDd].
MenuStyle ddMenuStyle(Tk t) => _ddStyle(t);
ButtonStyle ddItemStyle(Tk t) => _ddItem(t);

/// Выпадающий выбор одного пункта (группировка, сортировка).
class PickDd extends StatelessWidget {
  final String label;
  final String icon;
  final List<String> items;
  final int current;
  final ValueChanged<int> onPick;
  const PickDd(
      {super.key, required this.label, required this.icon, required this.items,
       required this.current, required this.onPick});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return MenuAnchor(
      alignmentOffset: const Offset(0, 6),
      style: _ddStyle(t),
      menuChildren: [
        for (var i = 0; i < items.length; i++)
          MenuItemButton(
            style: _ddItem(t),
            onPressed: () => onPick(i),
            child: Row(children: [
              Ic('check', 13, i == current ? t.acc : Colors.transparent),
              const SizedBox(width: 9),
              Text(items[i],
                  style: ui(t, 12.5, color: i == current ? t.acc : t.ink2)),
            ]),
          ),
      ],
      builder: (context, controller, _) => Btn(label, icon: icon,
          onTap: () => controller.isOpen ? controller.close() : controller.open()),
    );
  }
}

/// Фильтр по тегам (мультивыбор) — словарь тегов общий (tagStore).
class TagsDd extends StatelessWidget {
  final Set<String> active;
  final ValueChanged<String> onToggle;
  final VoidCallback onClear;
  const TagsDd(
      {super.key, required this.active, required this.onToggle, required this.onClear});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return MenuAnchor(
      alignmentOffset: const Offset(0, 6),
      style: _ddStyle(t),
      menuChildren: [
        for (final e in tagStore.entries)
          MenuItemButton(
            style: _ddItem(t),
            closeOnActivate: false,
            onPressed: () => onToggle(e.key),
            child: Row(children: [
              Container(width: 10, height: 10,
                  decoration: BoxDecoration(
                      color: t.tagDot(e.value.h),
                      borderRadius: BorderRadius.circular(3))),
              const SizedBox(width: 7),
              Text(e.value.name,
                  style: ui(t, 11.5,
                      color: active.contains(e.key) ? t.ink : t.ink2)),
              if (active.contains(e.key)) ...[
                const SizedBox(width: 6),
                Ic('check', 12, t.acc),
              ],
            ]),
          ),
        if (active.isNotEmpty)
          MenuItemButton(
            style: _ddItem(t),
            onPressed: onClear,
            child: Row(children: [
              Ic('x', 12, t.ink3),
              const SizedBox(width: 7),
              Text(tr('clear_tags'), style: ui(t, 11.5, color: t.ink2)),
            ]),
          ),
      ],
      builder: (context, controller, _) => Btn(
          active.isEmpty ? tr('tags') : '${tr('tags')} · ${active.length}',
          icon: 'group',
          onTap: () => controller.isOpen ? controller.close() : controller.open()),
    );
  }
}

/// Выпадающий мультивыбор (значение, подпись) — как TagsDd, но с любым
/// списком: чаты Telegram и папки почты в выдаче доступа ИИ. Меню не
/// закрывается на каждом щелчке: выбирают обычно несколько.
class MultiDd extends StatelessWidget {
  final String label;
  final String icon;
  final List<(String, String)> items;
  final Set<String> selected;
  final ValueChanged<String> onToggle;
  const MultiDd(
      {super.key, required this.label, required this.icon, required this.items,
       required this.selected, required this.onToggle});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return MenuAnchor(
      alignmentOffset: const Offset(0, 6),
      style: _ddStyle(t),
      menuChildren: [
        for (final (v, l) in items)
          MenuItemButton(
            style: _ddItem(t),
            closeOnActivate: false,
            onPressed: () => onToggle(v),
            child: Row(children: [
              Ic('check', 13, selected.contains(v) ? t.acc : Colors.transparent),
              const SizedBox(width: 9),
              Text(l, style: ui(t, 12.5, color: selected.contains(v) ? t.acc : t.ink2)),
            ]),
          ),
      ],
      builder: (context, controller, _) => Btn(label, icon: icon,
          onTap: () => controller.isOpen ? controller.close() : controller.open()),
    );
  }
}
