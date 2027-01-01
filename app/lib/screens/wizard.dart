// Мастер первичной настройки: смена заводских PIN/PUK/mgmt за один проход.
// Новый PIN набирается дважды нумпадом (строки с ним не создаём — только
// буферы цифр, зануляются). Демон возвращает PUK — показываем один раз,
// на бумагу; в приложении он не оседает.
import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../theme.dart';
import '../widgets/key_art.dart';
import '../widgets/pin_pad.dart';
import '../widgets/detector.dart';
import '../widgets/ui.dart';

Future<void> openWizard(BuildContext context, AppModel model) {
  return showGeneralDialog(
    context: context,
    barrierDismissible: false,
    barrierLabel: 'setup',
    barrierColor: Theme.of(context).extension<Tk>()!.deep.withValues(alpha: .88),
    transitionDuration: const Duration(milliseconds: 340),
    transitionBuilder: (context, a, _, page) => FadeTransition(
      opacity: a,
      child: ScaleTransition(
        scale: Tween(begin: .96, end: 1.0)
            .animate(CurvedAnimation(parent: a, curve: spring)),
        child: page,
      ),
    ),
    pageBuilder: (context, _, _) => _Wizard(model: model),
  );
}

/// `cur` — ТЕКУЩИЙ PIN. Его надо спрашивать, а не подставлять: раньше
/// интерфейс всегда слал заводской 123456, и на ключе с уже изменённым
/// PIN каждый прогон мастера тратил одну попытку из трёх. Три прогона —
/// и ключ заперт. Так и был потерян стендовый 87654321.
enum _Step { cur, pin1, pin2, working, puk, done }

class _Wizard extends StatefulWidget {
  final AppModel model;
  const _Wizard({required this.model});

  @override
  State<_Wizard> createState() => _WizardState();
}

class _WizardState extends State<_Wizard> {
  @override
  void dispose() {
    // Введённый обратно PUK держать дольше мастера незачем.
    _pukBack.clear();
    _pukBack.dispose();
    super.dispose();
  }

  _Step _step = _Step.cur;
  /// Текущий PIN — живёт зануляемым буфером цифр, строкой не становится.
  List<int> _cur = [];
  List<int> _first = [];
  String? _puk;
  /// PUK, введённый обратно с бумаги. Третий мастер, показывающий PUK
  /// один раз, — и до сегодняшнего дня третий, отпускавший человека без
  /// проверки. Правило у нас записано в тексте резервной фразы:
  /// непроверенная запись бэкапом не считается.
  final TextEditingController _pukBack = TextEditingController();
  /// Что не вышло, хотя PIN сменился. Молчать об этом нельзя: человек
  /// решил бы, что не случилось ничего, и остался бы с новым PIN,
  /// считая его старым.
  String? _note;
  String? _error;

  Future<void> _onPin(List<int> digits) async {
    final token = widget.model.status.isToken;
    final minLen = token ? rtPinMin : 6;
    final lenErr = token ? tr('e_pin_len_rt') : tr('e_pin_len');
    if (_step == _Step.cur) {
      if (digits.length < minLen) {
        setState(() => _error = lenErr);
        return;
      }
      _cur = digits;
      setState(() {
        _error = null;
        _step = _Step.pin1;
      });
      return;
    }
    if (_step == _Step.pin1) {
      if (digits.length < minLen) {
        setState(() => _error = lenErr);
        return;
      }
      _first = digits;
      setState(() {
        _error = null;
        _step = _Step.pin2;
      });
      return;
    }
    // pin2 — сверка
    final same = digits.length == _first.length &&
        List.generate(digits.length, (i) => digits[i] == _first[i])
            .every((x) => x);
    if (!same) {
      for (var i = 0; i < _first.length; i++) { _first[i] = 0; }
      for (var i = 0; i < digits.length; i++) { digits[i] = 0; }
      setState(() {
        _error = tr('setup_mismatch');
        _step = _Step.pin1;
      });
      return;
    }
    setState(() => _step = _Step.working);
    // Текущий PIN — тот, что ввёл человек. Подставлять заводской вслепую
    // нельзя: на железке с изменённым PIN это тратит попытку, а три
    // такие попытки её запирают.
    //
    // У токена меняется ОДИН код: ни PUK нашего распоряжения, ни кода
    // управления у него нет. Звать сюда мастер PIV значило бы получить
    // отказ на ровном месте.
    final res = widget.model.status.isToken
        ? await widget.model.changePin(_cur, digits)
        : await widget.model.firstRun(_cur, digits);
    for (var i = 0; i < _first.length; i++) { _first[i] = 0; }
    for (var i = 0; i < _cur.length; i++) { _cur[i] = 0; }
    if (!mounted) return;
    if (res['ok'] == true) {
      setState(() {
        _puk = res['puk'] as String?;
        _note = res['note'] as String?;
        _step = _Step.puk;
      });
    } else {
      setState(() {
        _error = errOf(res);
        // Возвращаем к ВВОДУ ТЕКУЩЕГО PIN: ошибка почти всегда именно
        // в нём, и человек должен видеть, что переспрашивают его, а не
        // придуманный новый.
        _cur = [];
        _first = [];
        _step = _Step.cur;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Center(
      child: Material(
        color: Colors.transparent,
        child: Container(
          width: 400,
          padding: const EdgeInsets.all(24),
          decoration: BoxDecoration(
            color: t.surf,
            borderRadius: BorderRadius.circular(16),
            border: Border.all(color: t.line),
            boxShadow: const [
              BoxShadow(color: Color(0x99000000), blurRadius: 70, offset: Offset(0, 28)),
            ],
          ),
          child: AnimatedSize(
            duration: const Duration(milliseconds: 300),
            curve: ease,
            child: switch (_step) {
              _Step.cur || _Step.pin1 || _Step.pin2 => _pinStep(t),
              _Step.working => _working(t),
              _Step.puk => _pukStep(t),
              _Step.done => const SizedBox.shrink(),
            },
          ),
        ),
      ),
    );
  }

  Widget _pinStep(Tk t) {
    final cur = _step == _Step.cur;
    final first = _step == _Step.pin1;
    // Шаг «текущий PIN» — новый и самый важный: раньше его не было вовсе,
    // интерфейс молча слал заводской, и на ключе с изменённым PIN это
    // тратило попытку. Три прогона запирали ключ.
    final token = widget.model.status.isToken;
    final (title, hint) = cur
        ? (
            tr('wz_cur_pin'),
            token
                ? tr('wz_cur_rt')
                : tr('wz_cur_yk')
          )
        : first
            ? (tr('setup_pin1'), tr(token ? 'setup_pin1_s_rt' : 'setup_pin1_s'))
            : (tr('setup_pin2'), tr('setup_pin2_s'));

    return Column(mainAxisSize: MainAxisSize.min, children: [
      Text(tr('setup_title'), style: lbl(t)),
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
      PinPad(
        key: ValueKey(_step),
        // Нынешний код токена может быть любой длины (заводской — восемь
        // цифр), поэтому здесь ввод переменной длины. Новый PIN задаём
        // мы, и он ровно шестизначный.
        length: token ? (cur ? rtPinCurMax : rtPinNewMax) : 6,
        minLength: token ? rtPinMin : null,
        error: _error != null,
        onComplete: _onPin,
      ),
      const SizedBox(height: 14),
      Btn(cur ? tr('cancel') : tr('wz_restart'), quiet: true, onTap: () {
        for (var i = 0; i < _first.length; i++) {
          _first[i] = 0;
        }
        for (var i = 0; i < _cur.length; i++) {
          _cur[i] = 0;
        }
        if (cur) {
          Navigator.of(context).pop();
        } else {
          setState(() {
            _cur = [];
            _first = [];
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
          Text(tr('setup_working'), style: ui(t, 15, weight: 600)),
        ]),
      );

  Widget _pukStep(Tk t) {
    final got = _puk != null && _puk!.isNotEmpty;
    return Column(mainAxisSize: MainAxisSize.min, children: [
      Text(got ? tr('setup_puk_t') : tr('wz_done_t'), style: ui(t, 18, weight: 600)),
      const SizedBox(height: 8),
      SizedBox(
        width: 330,
        child: Text(
          got
              ? tr('setup_puk_s')
              : tr('wz_done_s'),
          style: ui(t, 12.5, color: t.ink2),
          textAlign: TextAlign.center,
        ),
      ),
      const SizedBox(height: 20),
      if (got)
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 26, vertical: 18),
          decoration: BoxDecoration(
            color: t.surf2,
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: t.accDim),
          ),
          child: Text(
            // группируем по 4 для читаемости на бумаге
            _puk!.replaceAllMapped(RegExp(r'.{4}'), (m) => '${m[0]} ').trim(),
            style: mono(t, 26, weight: FontWeight.w600, color: t.acc, spacing: 4),
          ),
        ),
      // Пустого блока PUK не показываем: переписать на бумагу число,
      // которое ничего не открывает, — хуже, чем не показать вовсе.
      if (!got && _note != null)
        Container(
          width: 340,
          padding: const EdgeInsets.all(13),
          decoration: BoxDecoration(
            color: t.warn.withValues(alpha: .12),
            borderRadius: BorderRadius.circular(11),
            border: Border.all(color: t.warn.withValues(alpha: .45)),
          ),
          child: Text(_note!, style: ui(t, 12.5, color: t.ink2)),
        ),
      const SizedBox(height: 20),
      if (got)
        SizedBox(
          width: 320,
          child: Text(tr('setup_second'),
              style: ui(t, 11.5, color: t.ink3), textAlign: TextAlign.center),
        ),
      const SizedBox(height: 16),
      if (got) ...[
        const SizedBox(height: 14),
        Text(tr('ew_puk_back'), style: ui(t, 12.5, color: t.ink2),
            textAlign: TextAlign.center),
        const SizedBox(height: 8),
        SizedBox(
          width: 220,
          child: TextField(
            controller: _pukBack,
            onChanged: (_) => setState(() {}),
            keyboardType: TextInputType.number,
            textAlign: TextAlign.center,
            style: mono(t, 15, spacing: 3),
            decoration: InputDecoration(
              isDense: true,
              contentPadding:
                  const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              filled: true,
              fillColor: t.surf,
              enabledBorder: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(10),
                  borderSide: BorderSide(color: t.lineSoft)),
              focusedBorder: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(10),
                  borderSide: BorderSide(color: t.acc)),
            ),
          ),
        ),
        const SizedBox(height: 14),
      ],
      Btn(got ? tr('setup_puk_done') : tr('wz_got_it'), solid: true, sm: false,
          onTap: (got && _pukBack.text.replaceAll(' ', '') != _puk) ? null : () {
        if (mounted) Navigator.of(context).pop();
        toast(context, got ? tr('setup_done') : tr('wz_done_t'));
      }),
    ]);
  }
}
