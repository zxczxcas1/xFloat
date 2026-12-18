// Оформление: темы, акцент, живой фон, движение, окно и масштаб — всё
// настоящее, применяется мгновенно и сохраняется. Темы и фоны — чипами
// со свотчами: узнаются по цвету, полноразмерные карточки не нужны.
//
// Живёт ШТОРКОЙ из Настроек, а не вкладкой рельса: это свойства ЭТОГО
// компьютера, и место им среди остальных его свойств. Вкладка ради
// пяти переключателей весила столько же, сколько «Секреты».
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../i18n.dart';
import '../theme.dart';
import '../widgets/ui.dart';
import '../window_modes.dart';

/// Открыть «Оформление» шторкой. Высота ограничена и содержимое
/// прокручивается: в узком окне пять сеток выбора не влезают целиком, а
/// шторка, вылезающая за экран, прячет свои же кнопки.
Future<void> openLookSheet(
        BuildContext context, AppSettings settings, bool compact) =>
    sheet(
        context,
        StatefulBuilder(
            builder: (context, refresh) => ConstrainedBox(
                  constraints: BoxConstraints(
                      maxHeight: MediaQuery.of(context).size.height * .72),
                  child: SingleChildScrollView(
                    child: _Look(
                        settings: settings,
                        compact: compact,
                        onChanged: () => refresh(() {})),
                  ),
                )));

class _Look extends StatelessWidget {
  final AppSettings settings;
  final bool compact;
  /// Шторка живёт вне дерева панели, и своей перестройки у неё нет:
  /// выбрал тему — а чипы остались с прежним выделением. Перерисовку
  /// просим у StatefulBuilder шторки.
  final VoidCallback onChanged;
  const _Look({required this.settings, required this.compact,
      required this.onChanged});

  void _save() {
    settings.save();
    onChanged();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(tr('tab_look'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 4),
        Text(tr('look_sub'), style: ui(t, 12.5, color: t.ink3)),
        const SizedBox(height: 14),

        // Все выборы — сетками с одинаковыми ячейками: ничего не пляшет.
        // Фоны и вид при запуске — всегда одной строкой по четыре.
        _label(t, tr('theme_lbl')),
        _grid(compact ? 3 : 5, compact ? 1.55 : 1.7, [
          for (final m in themes)
            _Cell(
              active: settings.themeId == m.id,
              onTap: () {
                settings.themeId = m.id;
                _save();
              },
              child: Column(mainAxisAlignment: MainAxisAlignment.center,
                  children: [
                Row(mainAxisAlignment: MainAxisAlignment.center, children: [
                  for (final c in m.sw)
                    Container(
                      width: 13, height: 13,
                      margin: const EdgeInsets.symmetric(horizontal: 1.5),
                      decoration: BoxDecoration(
                        color: c,
                        borderRadius: BorderRadius.circular(4),
                        border: Border.all(
                            color: t.ink.withValues(alpha: .14)),
                      ),
                    ),
                ]),
                const SizedBox(height: 6),
                Text(tr('theme_${m.id}'),
                    style: ui(t, 11.5,
                        weight: settings.themeId == m.id ? 600 : 400,
                        color: settings.themeId == m.id ? t.acc : t.ink2)),
              ]),
            ),
        ]),
        const SizedBox(height: 13),

        _label(t, tr('accent_t')),
        Wrap(spacing: 8, children: [
          for (var i = 0; i < accents.length; i++)
            _AccDot(
              // Нулевой кружок значит «как у темы» — и показывает РОДНОЙ
              // акцент выбранной темы, а не вечное золото: у «Полночи»
              // он синий, у «Тумана» — глубокий синий. Остальные — в
              // исполнении под тему (светлой — тёмные варианты).
              color: i == 0
                  ? themes
                      .firstWhere((m) => m.id == settings.themeId,
                          orElse: () => themes.first)
                      .tk
                      .acc
                  : (settings.tk.light ? accentsLight : accents)[i].$1,
              active: settings.accent == i,
              onTap: () {
                settings.accent = i;
                _save();
              },
            ),
        ]),
        const SizedBox(height: 13),

        _label(t, tr('bg_t')),
        _grid(4, compact ? 1.05 : 1.5, [
          for (final id in const ['dust', 'glow', 'pix', 'none'])
            _Cell(
              active: settings.bg == id,
              onTap: () {
                settings.bg = id;
                _save();
              },
              child: Column(children: [
                Expanded(
                  child: ClipRRect(
                    borderRadius: BorderRadius.circular(5),
                    child: SizedBox.expand(
                        child: CustomPaint(painter: _BgPreview(t, id))),
                  ),
                ),
                const SizedBox(height: 6),
                Text(tr('bg_$id'),
                    style: ui(t, 11.5,
                        weight: settings.bg == id ? 600 : 400,
                        color: settings.bg == id ? t.acc : t.ink2),
                    overflow: TextOverflow.ellipsis),
              ]),
            ),
        ]),
        const SizedBox(height: 13),

        _label(t, tr('view_t')),
        // В узком окне четыре колонки не вмещают подпись: «Свой размер»
        // обрезался до «Свой раз…». Два ряда по два — влезает целиком.
        _grid(compact ? 2 : 4, compact ? 4.6 : 2.9, [
          for (final id in const ['dock', 'half', 'wide', 'free'])
            _Cell(
              active: settings.view == id,
              onTap: () async {
                settings.view = id;
                _save();
                await applyView(id);
                if (context.mounted) {
                  toast(context,
                      Platform.isLinux
                          ? tr('view_saved_linux')
                          : tr('view_saved'));
                }
              },
              child: Center(
                child: Text(tr('view_$id'),
                    style: ui(t, 11.5,
                        weight: settings.view == id ? 600 : 400,
                        color: settings.view == id ? t.acc : t.ink2),
                    overflow: TextOverflow.ellipsis),
              ),
            ),
        ]),
        const SizedBox(height: 13),

        // Те же правила, что в Настройках: настройка — строка, не карточка.
        SetGroup(tr('look_grp_other'), [
          SetRow(tr('scale_t'), tr('scale_s'),
              flat: true,
              trailing: _Stepper(
                value: settings.textScale,
                onChanged: (v) {
                  settings.textScale = v;
                  _save();
                },
              )),
          SetRow(tr('motion_t'), tr('motion_s'),
              flat: true,
              trailing: Sw(settings.motion, (v) {
                settings.motion = v;
                _save();
              })),
        ]),
        const SizedBox(height: 14),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('close'), sm: false,
              onTap: () => Navigator.of(context).pop()),
        ]),
      ],
    );
  }

  Widget _label(Tk t, String text) => Padding(
        padding: const EdgeInsets.only(bottom: 7),
        child: Text(text.toUpperCase(), style: lbl(t)),
      );

  Widget _grid(int cols, double aspect, List<Widget> children) =>
      GridView.count(
        crossAxisCount: cols,
        shrinkWrap: true,
        physics: const NeverScrollableScrollPhysics(),
        mainAxisSpacing: 7, crossAxisSpacing: 7,
        childAspectRatio: aspect,
        children: children,
      );
}

/// Ячейка выбора: одинаковый размер задаёт сетка, содержимое — своё.
class _Cell extends StatelessWidget {
  final bool active;
  final VoidCallback onTap;
  final Widget child;
  const _Cell({required this.active, required this.onTap, required this.child});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return GestureDetector(
      onTap: onTap,
      child: AnimatedContainer(
        duration: const Duration(milliseconds: 180),
        padding: const EdgeInsets.all(8),
        decoration: BoxDecoration(
          color: active ? t.accWash : t.surf2.withValues(alpha: .7),
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: active ? t.acc : t.lineSoft),
        ),
        child: child,
      ),
    );
  }
}

/// Степпер «− 100% +»: шаг 5%, границы 90–120.
class _Stepper extends StatefulWidget {
  final double value;
  final ValueChanged<double> onChanged;
  const _Stepper({required this.value, required this.onChanged});

  @override
  State<_Stepper> createState() => _StepperState();
}

class _StepperState extends State<_Stepper> {
  late double _v = widget.value;

  void _bump(int dir) {
    final next = ((_v * 100).round() + dir * 5).clamp(90, 120) / 100;
    setState(() => _v = next);
    widget.onChanged(next);
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    Widget btn(String label, int dir) => GestureDetector(
          onTap: () => _bump(dir),
          child: Container(
            width: 26, height: 26,
            alignment: Alignment.center,
            decoration: BoxDecoration(
              color: t.surf3.withValues(alpha: .7),
              borderRadius: BorderRadius.circular(7),
              border: Border.all(color: t.lineSoft),
            ),
            child: Text(label, style: ui(t, 12.5, weight: 600, color: t.ink2)),
          ),
        );
    return Row(mainAxisSize: MainAxisSize.min, children: [
      btn('−', -1),
      SizedBox(
          width: 46,
          child: Text('${(_v * 100).round()}%',
              textAlign: TextAlign.center,
              style: mono(t, 12.5, color: t.acc))),
      btn('+', 1),
    ]);
  }
}

class _AccDot extends StatefulWidget {
  final Color color;
  final bool active;
  final VoidCallback onTap;
  const _AccDot({required this.color, required this.active, required this.onTap});

  @override
  State<_AccDot> createState() => _AccDotState();
}

class _AccDotState extends State<_AccDot> {
  bool _hover = false;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return MouseRegion(
      onEnter: (_) => setState(() => _hover = true),
      onExit: (_) => setState(() => _hover = false),
      child: GestureDetector(
        onTap: widget.onTap,
        child: AnimatedScale(
          scale: _hover || widget.active ? 1.12 : 1,
          duration: const Duration(milliseconds: 200),
          curve: spring,
          child: Container(
            width: 30, height: 30,
            decoration: BoxDecoration(
              color: widget.color,
              shape: BoxShape.circle,
              border: Border.all(
                  width: 2,
                  color: widget.active ? t.ink : Colors.transparent),
            ),
          ),
        ),
      ),
    );
  }
}

class _BgPreview extends CustomPainter {
  final Tk t;
  final String id;
  _BgPreview(this.t, this.id);

  @override
  void paint(Canvas canvas, Size size) {
    canvas.drawRect(Offset.zero & size, Paint()..color = t.ground);
    final rnd = List.generate(60, (i) => ((i * 37) % 100) / 100);
    final a = t.bgInk;
    if (id == 'none') return;
    if (id == 'glow') {
      for (final (bx, by) in const [(.3, .4), (.72, .62)]) {
        final c = Offset(bx * size.width, by * size.height);
        final r = size.width * .42;
        canvas.drawCircle(c, r, Paint()
          ..shader = RadialGradient(colors: [
            a.withValues(alpha: .3 * t.bgA), a.withValues(alpha: 0)
          ]).createShader(Rect.fromCircle(center: c, radius: r)));
      }
      return;
    }
    if (id == 'pix') {
      const px = 6.0;
      final colors = [a, t.ok, t.warn];
      for (var i = 0; i < 22; i++) {
        canvas.drawRect(
          Rect.fromLTWH(
              (rnd[i] * size.width / px).floorToDouble() * px,
              (rnd[(i + 20) % 60] * size.height / px).floorToDouble() * px,
              px, px),
          Paint()..color = colors[i % 3].withValues(alpha: .72 * t.bgA),
        );
      }
      return;
    }
    for (var i = 0; i < 24; i++) {
      canvas.drawCircle(
        Offset(rnd[i] * size.width, rnd[(i + 17) % 60] * size.height),
        rnd[(i + 33) % 60] * 2.2 + .8,
        Paint()..color = a.withValues(alpha: .55 * t.bgA),
      );
    }
  }

  @override
  bool shouldRepaint(_BgPreview old) => old.t != t || old.id != id;
}
