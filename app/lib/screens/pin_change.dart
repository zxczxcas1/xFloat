// Смена PIN на уже настроенном ключе: старый → новый → повтор.
//
// Отдельно от мастера первого запуска намеренно. Тот меняет заводскую
// тройку PIN+PUK+mgmt и выдаёт новый PUK на бумагу; здесь ключ уже
// настроен, и человек просит поменять ровно PIN — трогать его PUK и
// mgmt мы не вправе.
//
// PIN строкой в Dart не становится нигде: оба живут буферами цифр и
// зануляются — и при успехе, и при отказе, и при выходе из окна.
import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../bio.dart';
import '../errors.dart';
import '../i18n.dart';
import '../theme.dart';
import '../widgets/key_art.dart';
import '../widgets/pin_pad.dart';
import '../widgets/detector.dart';
import '../widgets/ui.dart';

Future<void> openPinChange(BuildContext context, AppModel model) {
  return showGeneralDialog(
    context: context,
    barrierDismissible: false,
    barrierLabel: 'pin',
    barrierColor: Theme.of(context).extension<Tk>()!.deep.withValues(alpha: .88),
    transitionDuration: const Duration(milliseconds: 320),
    transitionBuilder: (context, a, _, page) => FadeTransition(
      opacity: a,
      child: ScaleTransition(
        scale: Tween(begin: .96, end: 1.0)
            .animate(CurvedAnimation(parent: a, curve: spring)),
        child: page,
      ),
    ),
    pageBuilder: (context, _, _) => _PinChange(model: model),
  );
}

enum _Step { cur, new1, new2, working, done }

class _PinChange extends StatefulWidget {
  final AppModel model;
  const _PinChange({required this.model});

  @override
  State<_PinChange> createState() => _PinChangeState();
}

class _PinChangeState extends State<_PinChange> {
  _Step _step = _Step.cur;
  List<int> _cur = [];
  List<int> _first = [];
  String? _error;

  void _wipe() {
    for (var i = 0; i < _cur.length; i++) { _cur[i] = 0; }
    for (var i = 0; i < _first.length; i++) { _first[i] = 0; }
    _cur = [];
    _first = [];
  }

  @override
  void dispose() {
    _wipe();
    super.dispose();
  }

  Future<void> _onPin(List<int> digits) async {
    final token = widget.model.status.isToken;
    if (digits.length < (token ? rtPinMin : 6)) {
      setState(() => _error = tr(token ? 'e_pin_len_rt' : 'e_pin_len'));
      return;
    }
    if (_step == _Step.cur) {
      _cur = digits;
      setState(() {
        _error = null;
        _step = _Step.new1;
      });
      return;
    }
    if (_step == _Step.new1) {
      // Совпадение со старым ключ отвергнет и потратит попытку — ловим
      // здесь, до карты.
      final same = digits.length == _cur.length &&
          List.generate(digits.length, (i) => digits[i] == _cur[i]).every((x) => x);
      if (same) {
        for (var i = 0; i < digits.length; i++) { digits[i] = 0; }
        setState(() => _error = tr('pinc_same'));
        return;
      }
      _first = digits;
      setState(() {
        _error = null;
        _step = _Step.new2;
      });
      return;
    }
    // Повтор — сверка.
    final same = digits.length == _first.length &&
        List.generate(digits.length, (i) => digits[i] == _first[i]).every((x) => x);
    if (!same) {
      for (var i = 0; i < _first.length; i++) { _first[i] = 0; }
      for (var i = 0; i < digits.length; i++) { digits[i] = 0; }
      _first = [];
      setState(() {
        _error = tr('setup_mismatch');
        _step = _Step.new1;
      });
      return;
    }
    setState(() {
      _error = null;
      _step = _Step.working;
    });
    // Буферы зануляет сама модель — сразу после сборки запроса.
    final res = await widget.model.changePin(_cur, digits);
    for (var i = 0; i < _first.length; i++) { _first[i] = 0; }
    _cur = [];
    _first = [];
    if (!mounted) return;
    if (res['ok'] == true) {
      // PIN сменился — копия под Touch ID устарела. Выбрасываем: иначе
      // она подставляла бы старый PIN и жгла попытки.
      await Bio.clear();
      if (!mounted) return;
      setState(() => _step = _Step.done);
    } else {
      setState(() {
        // Возвращаем к вводу ТЕКУЩЕГО PIN: ошибка почти всегда в нём,
        // и человек должен видеть, что переспрашивают именно его.
        _error = errOf(res);
        _step = _Step.cur;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return wizardBox(context,
        width: 400,
        pad: 24,
        child: AnimatedSize(
            duration: const Duration(milliseconds: 300),
            curve: ease,
            child: switch (_step) {
              _Step.working => _working(t),
              _Step.done => _done(t),
              _ => _pinStep(t),
            },
          ));
  }

  Widget _pinStep(Tk t) {
    final token = widget.model.status.isToken;
    // Токену — свои слова: у него нет ни PUK, ни management-ключа, ни
    // «трёх попыток» нашего счёта (ревизия).
    final (title, hint) = switch (_step) {
      _Step.cur => (tr('pinc_cur'),
          tr(token ? 'pinc_cur_s_rt' : 'pinc_cur_s')),
      _Step.new1 => (tr('pinc_new'),
          tr(token ? 'pinc_new_s_rt' : 'pinc_new_s')),
      _ => (tr('setup_pin2'), tr('setup_pin2_s')),
    };
    return Column(mainAxisSize: MainAxisSize.min, children: [
      Text(tr('pinc_t').toUpperCase(), style: lbl(t)),
      const SizedBox(height: 14),
      const SizedBox(height: 2),
      // Тот же ключ, что на воротах и в сцене касания: PIN везде в одной стилистике.
      Detector(found: true, size: 72, device: widget.model.status.device),
      const SizedBox(height: 10),
      Text(title, style: ui(t, 18, weight: 600)),
      const SizedBox(height: 7),
      SizedBox(
        width: 320,
        child: Text(_error ?? hint,
            style: ui(t, 12.5, color: _error != null ? t.crit : t.ink2),
            textAlign: TextAlign.center),
      ),
      const SizedBox(height: 20),
      // Нынешний код токена может быть любой длины — заводской у
      // Рутокена восьмизначный. Новый — 6–8 цифр, как и обещает текст:
      // жёсткая шестёрка не давала задумать восьмизначный (ревизия).
      PinPad(
        key: ValueKey(_step),
        length: token && _step == _Step.cur ? rtPinCurMax : 8,
        minLength: token ? rtPinMin : 6,
        error: _error != null,
        onComplete: _onPin,
      ),
      const SizedBox(height: 14),
      // Уйти отсюда, ничего не сменив, безопасно — и это должно быть
      // видно кнопкой, а не догадкой.
      Btn(_step == _Step.cur ? tr('cancel') : tr('pinc_restart'), quiet: true,
          onTap: () {
        _wipe();
        if (_step == _Step.cur) {
          Navigator.of(context).pop();
        } else {
          setState(() {
            _error = null;
            _step = _Step.cur;
          });
        }
      }),
    ]);
  }

  Widget _working(Tk t) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 24),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          const KeyArt(calling: true, size: 96),
          const SizedBox(height: 20),
          Text(tr('pinc_working'), style: ui(t, 15, weight: 600)),
        ]),
      );

  Widget _done(Tk t) => Column(mainAxisSize: MainAxisSize.min, children: [
        const SizedBox(height: 8),
        Ic('check', 34, t.ok),
        const SizedBox(height: 14),
        Text(tr('pinc_done'), style: ui(t, 18, weight: 600)),
        const SizedBox(height: 8),
        SizedBox(
          width: 330,
          child: Text(tr('pinc_done_s'),
              style: ui(t, 12.5, color: t.ink2), textAlign: TextAlign.center),
        ),
        const SizedBox(height: 20),
        Btn(tr('close'), solid: true, sm: false,
            onTap: () => Navigator.of(context).pop()),
      ]);
}
