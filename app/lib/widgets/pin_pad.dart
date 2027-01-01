import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../i18n.dart';
import '../theme.dart';
import 'key_stage.dart';
import 'ui.dart';


const rtPinMin = 4;
const rtPinCurMax = 12;
const rtPinNewMax = 8;

class PinPad extends StatefulWidget {
  final int length;
  /// Сколько цифр ДОСТАТОЧНО. Задан — ввод переменной длины: набрали не
  /// меньше и нажали «Готово» (или Enter). Нужен там, где длина кода нам
  /// заранее неизвестна: у Рутокена заводской PIN восьмизначный, а
  /// заданный нами — шестизначный, и пад фиксированной длины не пускал
  /// бы то один, то другой.
  final int? minLength;
  final bool enabled;
  final bool error;
  /// Узкое окно: зазоры и кнопки ужимаются, чтобы ворота влезали без
  /// прокрутки. Ширина кнопок не трогается — по ширине пад и так влезает.
  final bool dense;
  final void Function(List<int> digits) onComplete;
  const PinPad({super.key, required this.onComplete,
      this.length = 6, this.minLength, this.enabled = true,
      this.error = false, this.dense = false});

  @override
  State<PinPad> createState() => PinPadState();
}

class PinPadState extends State<PinPad> with SingleTickerProviderStateMixin {
  final List<int> _digits = [];
  final _keys = FocusNode(debugLabel: 'pinpad');
  late final AnimationController shake =
      AnimationController(vsync: this, duration: const Duration(milliseconds: 420));

  void clear() {
    for (var i = 0; i < _digits.length; i++) {
      _digits[i] = 0;
    }
    _digits.clear();
    if (mounted) setState(() {});
  }

  void _push(int d) {
    if (!widget.enabled || _digits.length >= widget.length) return;
    setState(() => _digits.add(d));
    if (_digits.length == widget.length) {
      final out = List<int>.from(_digits);
      clear();
      widget.onComplete(out);
    }
  }

  /// Отправить то, что набрано, — для ввода переменной длины.
  void _submit() {
    final min = widget.minLength;
    if (min == null || _digits.length < min) return;
    final out = List<int>.from(_digits);
    clear();
    widget.onComplete(out);
  }

  void _pop() {
    if (_digits.isEmpty) return;
    setState(() {
      _digits[_digits.length - 1] = 0;
      _digits.removeLast();
    });
  }

  @override
  void didUpdateWidget(PinPad oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.error && !oldWidget.error) shake.forward(from: 0);
  }

  @override
  void initState() {
    super.initState();
    // Забираем фокус сразу: нумпад — единственное, что делают на этом
    // экране, и щёлкать по нему перед вводом человек не должен.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _keys.requestFocus();
    });
  }

  @override
  void dispose() {
    // Занулить без перерисовки: элемент уже уходит из дерева.
    for (var i = 0; i < _digits.length; i++) {
      _digits[i] = 0;
    }
    _digits.clear();
    _keys.dispose();
    shake.dispose();
    super.dispose();
  }

  /// Клавиатура: цифры (и основной ряд, и нумпад), Backspace, Escape.
  KeyEventResult _onKey(FocusNode _, KeyEvent e) {
    if (!widget.enabled || e is! KeyDownEvent) return KeyEventResult.ignored;
    final k = e.logicalKey;
    if (k == LogicalKeyboardKey.backspace || k == LogicalKeyboardKey.delete) {
      _pop();
      return KeyEventResult.handled;
    }
    if (k == LogicalKeyboardKey.escape) {
      clear();
      return KeyEventResult.handled;
    }
    if (k == LogicalKeyboardKey.enter || k == LogicalKeyboardKey.numpadEnter) {
      _submit();
      return KeyEventResult.handled;
    }
    // Цифра: и верхний ряд, и цифровой блок. Берём из символа — так
    // раскладка не мешает (в кириллице цифры те же).
    final ch = e.character;
    if (ch != null && ch.length == 1) {
      final c = ch.codeUnitAt(0);
      if (c >= 0x30 && c <= 0x39) {
        _push(c - 0x30);
        return KeyEventResult.handled;
      }
    }
    return KeyEventResult.ignored;
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Focus(
      focusNode: _keys,
      autofocus: true,
      onKeyEvent: _onKey,
      child: AnimatedBuilder(
      animation: shake,
      builder: (context, child) {
        final v = shake.value;
        final dx = math.sin(v * math.pi * 5) * 7 * (1 - v);
        return Transform.translate(offset: Offset(dx, 0), child: child);
      },
      child: Column(mainAxisSize: MainAxisSize.min, children: [
        // точки
        Row(mainAxisSize: MainAxisSize.min, children: [
          for (var i = 0; i < widget.length; i++)
            AnimatedContainer(
              duration: const Duration(milliseconds: 400),
              curve: const Cubic(.34, 1.15, .5, 1),
              margin: const EdgeInsets.symmetric(horizontal: 5.5),
              width: 11, height: 11,
              transform: Matrix4.identity()
                ..scaleByDouble(i < _digits.length ? 1.26 : 1.0,
                    i < _digits.length ? 1.26 : 1.0, 1, 1),
              transformAlignment: Alignment.center,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                color: widget.error
                    ? t.crit
                    : (i < _digits.length ? t.acc : Colors.transparent),
                border: Border.all(
                    width: 1.5,
                    color: widget.error
                        ? t.crit
                        : (i < _digits.length ? t.acc : t.line)),
                boxShadow: i < _digits.length && !widget.error
                    ? [BoxShadow(color: t.accWash, blurRadius: 12)]
                    : null,
              ),
            ),
        ]),
        SizedBox(height: widget.dense ? 14 : 22),
        for (final row in const [[1, 2, 3], [4, 5, 6], [7, 8, 9]])
          Padding(
            padding: EdgeInsets.only(bottom: widget.dense ? 7 : 9),
            child: Row(mainAxisSize: MainAxisSize.min, children: [
              for (final d in row)
                _Kbtn(label: '$d', dense: widget.dense,
                    enabled: widget.enabled, onTap: () => _push(d)),
            ]),
          ),
        Row(mainAxisSize: MainAxisSize.min, children: [
          _Kbtn(label: tr('pin_clear'), small: true, dense: widget.dense,
              enabled: widget.enabled, onTap: clear),
          _Kbtn(label: '0', dense: widget.dense,
              enabled: widget.enabled, onTap: () => _push(0)),
          _Kbtn(label: tr('pin_del'), small: true, dense: widget.dense,
              enabled: widget.enabled, onTap: _pop),
        ]),
        // Ввод переменной длины: без кнопки человеку нечем сказать «всё».
        // Появляется, только когда набрано достаточно, — иначе она
        // предлагала бы отправить заведомо короткий код.
        if (widget.minLength != null) ...[
          const SizedBox(height: 12),
          Btn(tr('pin_done'),
              solid: true,
              sm: false,
              onTap: widget.enabled && _digits.length >= widget.minLength!
                  ? _submit
                  : null),
        ],
      ]),
      ),
    );
  }
}

class _Kbtn extends StatefulWidget {
  final String label;
  final bool small, enabled;
  final VoidCallback onTap;
  final bool dense;
  const _Kbtn({required this.label, required this.onTap,
      this.small = false, this.enabled = true, this.dense = false});

  @override
  State<_Kbtn> createState() => _KbtnState();
}

class _KbtnState extends State<_Kbtn> with SingleTickerProviderStateMixin {
  bool _hover = false;
  late final AnimationController _wave =
      AnimationController(vsync: this, duration: const Duration(milliseconds: 780));

  @override
  void dispose() {
    _wave.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 4.5),
      child: MouseRegion(
        onEnter: (_) => setState(() => _hover = true),
        onExit: (_) => setState(() => _hover = false),
        child: GestureDetector(
          onTap: widget.enabled
              ? () {
                  _wave.forward(from: 0);
                  widget.onTap();
                }
              : null,
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 260),
            curve: ease,
            width: 60, height: widget.dense ? 42 : 52,
            // Выключенная клавиша обязана ВЫГЛЯДЕТЬ выключенной — тот же
            // урок, что у Btn (btn_test): раньше она светилась под
            // курсором и молчала.
            decoration: BoxDecoration(
              color: widget.enabled && _hover ? t.surf3 : t.surf2,
              borderRadius: BorderRadius.circular(11),
              border: Border.all(
                  color: widget.enabled && _hover ? t.accDim : t.lineSoft),
            ),
            child: ClipRRect(
              borderRadius: BorderRadius.circular(11),
              child: Stack(alignment: Alignment.center, children: [
                // волна от нажатия — как .wave прототипа
                AnimatedBuilder(
                  animation: _wave,
                  builder: (context, _) {
                    final v = _wave.value;
                    if (v == 0 || v == 1) return const SizedBox();
                    return Opacity(
                      opacity: (.34 * (1 - v)).clamp(0, 1),
                      child: Transform.scale(
                        scale: 1 + 12 * v,
                        child: Container(
                          width: 8, height: 8,
                          decoration:
                              BoxDecoration(color: t.acc, shape: BoxShape.circle),
                        ),
                      ),
                    );
                  },
                ),
                Text(widget.label,
                    style: widget.small
                        ? ui(t, 11.5, color: t.ink3)
                        : mono(t, 18)),
              ]),
            ),
          ),
        ),
      ),
    );
  }
}

/// На ключе осталась ОДНА попытка PIN: спросить согласие, прежде чем
/// отправить PIN. Неверный ввод запрёт ключ (нужен PUK), поэтому служба
/// несёт такой PIN к карте только с этим «да» (`last_try` в запросе).
Future<bool> confirmLastTry(BuildContext context) async {
  final t = Theme.of(context).extension<Tk>()!;
  final go = await sheet<bool>(
    context,
    Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(tr('pin_last_t'), style: ui(t, 15, weight: 600, color: t.crit)),
          const SizedBox(height: 8),
          Text(tr('pin_last_s'), style: ui(t, 12.5, color: t.ink2)),
          const SizedBox(height: 14),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('cancel'), quiet: true, sm: false,
                onTap: () => Navigator.of(context).pop(false)),
            const SizedBox(width: 8),
            Btn(tr('pin_last_go'), danger: true, sm: false,
                onTap: () => Navigator.of(context).pop(true)),
          ]),
        ]),
  );
  return go == true;
}

/// Шторка PIN для критичных операций: тот же нумпад в затемнении.
/// [token] — PIN спрашивают у Рутокена: он бывает и восьмизначным
/// (заводской 12345678), жёсткая шестёрка отправляла обрезанный PIN и
/// жгла попытку (ревизия). Длина до 12, отправка кнопкой от 6.
Future<List<int>?> askPin(BuildContext context, String title, String sub,
    {bool token = false, bool autoBio = true}) {
  if (KeyStage.instance.attached) {
    return KeyStage.instance.ask(title, sub, token: token, autoBio: autoBio);
  }
  final t = Theme.of(context).extension<Tk>()!;
  return showGeneralDialog<List<int>>(
    context: context,
    barrierDismissible: true,
    barrierLabel: tr('cancel').toLowerCase(),
    barrierColor: t.deep.withValues(alpha: .84),
    transitionDuration: const Duration(milliseconds: 300),
    transitionBuilder: (context, a, _, page) => FadeTransition(
      opacity: a,
      child: ScaleTransition(
        scale: Tween(begin: .94, end: 1.0)
            .animate(CurvedAnimation(parent: a, curve: spring)),
        child: page,
      ),
    ),
    // Подложка обязательна. Без неё заголовок, пояснение и нумпад висели
    // прямо поверх страницы, а длинное пояснение растягивалось во всю
    // ширину окна и налезало на содержимое под собой. Пока подписи были
    // короткими, это сходило за «прозрачный поверх затемнения».
    pageBuilder: (context, _, _) => Center(
      child: Material(
        color: Colors.transparent,
        child: Container(
          // Не шире окна: при 380 точках ширины жёсткие 400 увозили
          // края нумпада за экран (ревизия).
          width: math.min(400, MediaQuery.of(context).size.width - 24),
          padding: const EdgeInsets.fromLTRB(24, 22, 24, 20),
          decoration: BoxDecoration(
            color: t.surf,
            borderRadius: BorderRadius.circular(16),
            border: Border.all(color: t.line),
            boxShadow: const [
              BoxShadow(color: Color(0x99000000), blurRadius: 70, offset: Offset(0, 28)),
            ],
          ),
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            Text(title, style: ui(t, 15, weight: 600), textAlign: TextAlign.center),
            const SizedBox(height: 7),
            Text(sub,
                style: ui(t, 12.5, color: t.ink2), textAlign: TextAlign.center),
            const SizedBox(height: 18),
            PinPad(
                length: token ? rtPinCurMax : 6,
                minLength: token ? rtPinMin : null,
                onComplete: (d) => Navigator.of(context).pop(d)),
            const SizedBox(height: 12),
            Btn(tr('cancel'), quiet: true, onTap: () => Navigator.of(context).pop()),
          ]),
        ),
      ),
    ),
  );
}
