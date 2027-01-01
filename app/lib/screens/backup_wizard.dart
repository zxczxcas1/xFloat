// Мастер резервного ключа. Ключи симметричны (ARCHITECTURE §7): второй
// получает обёртки ТЕХ ЖЕ DEK под собственный 9D и — по выбору — весь
// шифротекст (зеркало) либо только обёртку. Непроверенный бэкап бэкапом
// не считается, поэтому мастер заканчивается проверкой: резерв обязан
// открыть Vault сам, без участия первого ключа.
import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../theme.dart';
import '../widgets/key_art.dart';
import '../widgets/pin_pad.dart';
import '../widgets/detector.dart';
import '../widgets/ui.dart';

/// Возвращает true, когда резерв доведён до конца (проверен его PIN),
/// null — когда мастер закрыли раньше: вызывающий не должен ругаться
/// «копирование не прошло» после простой отмены (ревизия).
Future<bool?> openBackupWizard(BuildContext context, AppModel model) {
  return showGeneralDialog<bool>(
    context: context,
    barrierDismissible: false,
    barrierLabel: 'backup',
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
    pageBuilder: (context, _, _) => _BkWizard(model: model),
  );
}

/// Резервный ключ ВСЕГДА готовится с нуля: стираем, задаём ему СВОИ
/// PIN/PUK/mgmt и только потом пишем обёртки. Иначе в сейф ложился ключ
/// с зеркалом всего Vault под заводским PIN 123456, который знают
/// все, — а если на ключе уже что-то было, человек не узнавал об этом
/// вовсе. Стирание показывается и подтверждается отдельным шагом.
enum _Step { scan, plan, erase, curpin, pin1, pin2, working, puk, verify, done }

class _BkWizard extends StatefulWidget {
  final AppModel model;
  const _BkWizard({required this.model});

  @override
  State<_BkWizard> createState() => _BkWizardState();
}

class _BkWizardState extends State<_BkWizard> {
  _Step _step = _Step.scan;
  Timer? _poll;
  String? _serial, _fw;
  /// Порода резервной железки. Резервом может быть и токен, и ключ:
  /// семья держится на общих ключах Vault, а не на виде устройства.
  String _device = 'yubikey';
  bool get _isToken => _device == 'rutoken';
  /// Нынешний PIN резервного ТОКЕНА. У ключа его не спрашивают: ключ
  /// стирается целиком, а токен стирать целиком нельзя.
  List<int> _cur = [];
  bool _hasVault = false;
  bool _mirror = true;
  bool _touch = false;
  int _records = 0;
  String? _error;
  bool _pinErr = false;
  /// Новый PIN резервного ключа — буферами цифр, строкой не становится.
  List<int> _newPin = [];
  List<int> _first = [];
  String? _puk;
  /// PUK, введённый обратно с бумаги: «Записал» откроется, когда сойдётся.
  final TextEditingController _pukBack = TextEditingController();
  /// Что сейчас делаем — стираем, задаём коды, пишем: шаги долгие, и
  /// молчаливое ожидание неотличимо от зависшего.
  String _doing = '';

  @override
  void initState() {
    super.initState();
    _scan();
    _poll = Timer.periodic(const Duration(milliseconds: 1500), (_) {
      if (_step == _Step.scan) _scan();
    });
  }

  Future<void> _scan() async {
    final r = await widget.model.backupTargets();
    if (!mounted || _step != _Step.scan) return;
    // Кандидаты — ОБЕИХ пород: резервом может быть и ключ, и токен.
    final cards = [
      ...(r['cards'] as List? ?? const []).cast<Map<String, dynamic>>(),
      ...(r['tokens'] as List? ?? const []).cast<Map<String, dynamic>>(),
    ].where((c) => c['current'] != true).toList();
    if (cards.isEmpty) return;
    // Предпочитаем ПУСТУЮ железку: заводим резерв, а не переписываем
    // чужое Vault, если рядом лежит чистая.
    final c = cards.firstWhere((x) => x['has_vault'] != true,
        orElse: () => cards.first);
    setState(() {
      _serial = '${c['serial']}';
      _fw = c['fw'] as String?;
      _device = c['device'] as String? ?? 'yubikey';
      _hasVault = c['has_vault'] == true;
      _step = _Step.plan;
    });
  }

  List<int> _copy(List<int> src) => List<int>.from(src);

  void _wipePins() {
    for (var i = 0; i < _newPin.length; i++) { _newPin[i] = 0; }
    for (var i = 0; i < _first.length; i++) { _first[i] = 0; }
    for (var i = 0; i < _cur.length; i++) { _cur[i] = 0; }
    _newPin = [];
    _first = [];
    _cur = [];
  }

  @override
  void dispose() {
    _poll?.cancel();
    _wipePins();
    _pukBack.clear();
    _pukBack.dispose();
    super.dispose();
  }

  /// Новый PIN резервного ключа: дважды, как в мастере первого запуска.
  Future<void> _onPin(List<int> digits) async {
    if (digits.length < (_isToken ? rtPinMin : 6)) {
      setState(() => _error = tr(_isToken ? 'e_pin_len_rt' : 'e_pin_len'));
      return;
    }
    // Нынешний PIN токена: без него на него нечего записать, а стирать
    // токен целиком мы не вправе.
    if (_step == _Step.curpin) {
      _cur = List<int>.from(digits);
      setState(() {
        _error = null;
        _step = _Step.pin1;
      });
      return;
    }
    if (_step == _Step.pin1) {
      _first = digits;
      setState(() {
        _error = null;
        _step = _Step.pin2;
      });
      return;
    }
    final same = digits.length == _first.length &&
        List.generate(digits.length, (i) => digits[i] == _first[i]).every((x) => x);
    if (!same) {
      _wipePins();
      setState(() {
        _error = tr('setup_mismatch');
        _step = _Step.pin1;
      });
      return;
    }
    _newPin = digits;
    await _write();
  }

  /// Три шага подряд, и они НЕ откатываются: стереть → задать свои коды →
  /// написать обёртки. Поэтому говорим, что именно делаем сейчас.
  Future<void> _write() async {
    final serial = _serial;
    if (serial == null) return;
    if (_isToken) {
      await _writeToken(serial);
      return;
    }
    setState(() {
      _error = null;
      _doing = tr('bk_do_wipe');
      _step = _Step.working;
    });
    final wipe = await widget.model.wipeKey(serial);
    if (!mounted) return;
    if (wipe['ok'] != true) {
      setState(() {
        _error = errOf(wipe);
        _step = _Step.plan;
      });
      return;
    }
    // После сброса ключ заводской: старый PIN — 123456.
    setState(() => _doing = tr('bk_do_creds'));
    final fr = await widget.model.firstRun(
        [1, 2, 3, 4, 5, 6], _copy(_newPin), serial: serial);
    if (!mounted) return;
    if (fr['ok'] != true) {
      setState(() {
        _error = errOf(fr);
        _step = _Step.plan;
      });
      return;
    }
    _puk = fr['puk'] as String?;
    setState(() => _doing = tr('bk_do_write'));
    final r = await widget.model.addBackupKey(serial,
        mirror: _mirror, touch: _touch, force: true, pinTarget: _copy(_newPin));
    if (!mounted) return;
    if (r['ok'] == true) {
      setState(() => _step = _Step.puk);
    } else {
      setState(() {
        _error = errOf(r);
        _step = _Step.plan;
      });
    }
  }

  /// Резервный ТОКЕН: стирания нет — пишем его нынешним PIN, а потом
  /// сразу меняем PIN на новый. Порядок именно такой: сменив код первым,
  /// мы записывали бы уже другим, и любая осечка посередине оставила бы
  /// токен с новым кодом и без Vault.
  ///
  /// PIN меняем ОБЯЗАТЕЛЬНО, а не «по желанию»: резерв получает копию
  /// всего Vault, и оставить его под заводским кодом значило бы
  /// положить в сейф зеркало под кодом, который знают все.
  Future<void> _writeToken(String serial) async {
    setState(() {
      _error = null;
      _doing = tr('bk_do_write');
      _step = _Step.working;
    });
    final r = await widget.model.addBackupKey(serial,
        mirror: _mirror, touch: false, force: true, pinTarget: _copy(_cur),
        device: 'rutoken');
    if (!mounted) return;
    if (r['ok'] != true) {
      setState(() {
        _error = errOf(r);
        _step = _Step.plan;
      });
      return;
    }
    setState(() => _doing = tr('bk_do_creds'));
    final pc = await widget.model.changePin(_copy(_cur), _copy(_newPin),
        serial: serial, device: 'rutoken');
    if (!mounted) return;
    if (pc['ok'] != true) {
      setState(() {
        // Vault на токене уже есть, а код сменить не вышло. Молчать
        // нельзя: человек унесёт в сейф зеркало под прежним кодом.
        _error = '${tr('bk_pin_failed')} ${errOf(pc)}';
        _step = _Step.plan;
      });
      return;
    }
    setState(() => _step = _Step.verify);
  }

  Future<void> _verify(List<int> digits) async {
    final serial = _serial;
    if (serial == null) return;
    setState(() {
      _pinErr = false;
      _error = null;
    });
    final r = await widget.model.verifyBackup(serial, digits, device: _device);
    if (!mounted) return;
    if (r['ok'] == true) {
      setState(() {
        _records = (r['records'] as num?)?.toInt() ?? 0;
        _step = _Step.done;
      });
      await Future.delayed(const Duration(milliseconds: 1600));
      if (mounted) Navigator.of(context).pop(true);
    } else {
      setState(() {
        _pinErr = true;
        _error = errOf(r);
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return wizardBox(context,
        width: 460,
        pad: 24,
        child: AnimatedSize(
            duration: const Duration(milliseconds: 300),
            curve: ease,
            child: switch (_step) {
              _Step.scan => _scanStep(t),
              _Step.plan => _planStep(t),
              _Step.erase => _eraseStep(t),
              _Step.curpin => _curPinStep(t),
              _Step.pin1 || _Step.pin2 => _pinStep(t),
              _Step.working => _center(t, _doing),
              _Step.puk => _pukStep(t),
              _Step.verify => _verifyStep(t),
              _Step.done => _center(t, '${tr('bk_done')} · $_records'),
            },
          ));
  }

  /// Стирание. Резервный ключ готовится с нуля ВСЕГДА — и человек должен
  /// увидеть это до, а не узнать после. Если на ключе уже есть
  /// Vault, говорим об этом отдельно и громко.
  Widget _eraseStep(Tk t) => Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(tr('bk_title'), style: lbl(t)),
          const SizedBox(height: 12),
          Text(tr('bk_erase_t'), style: ui(t, 18, weight: 600)),
          const SizedBox(height: 8),
          Text(tr('bk_erase_s'), style: ui(t, 12.5, color: t.ink2)),
          if (_hasVault) ...[
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: t.crit.withValues(alpha: .12),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: t.crit.withValues(alpha: .5)),
              ),
              child: Text('${tr('bk_erase_vault')} $_serial',
                  style: ui(t, 12.5, color: t.crit)),
            ),
          ],
          const SizedBox(height: 16),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('cancel'), quiet: true, sm: false,
                onTap: () => Navigator.of(context).pop()),
            const SizedBox(width: 8),
            Btn(tr('bk_erase_go'), solid: true, danger: true, sm: false,
                onTap: () => setState(() => _step = _Step.pin1)),
          ]),
        ],
      );

  /// Нынешний PIN резервного ТОКЕНА: без него записать на него нечего,
  /// а стирать токен целиком мы не вправе — на нём может лежать чужая
  /// ЭЦП. Заводской предлагаем кнопкой, но не подставляем молча:
  /// на уже настроенном токене это сожгло бы попытку впустую.
  Widget _curPinStep(Tk t) => Column(mainAxisSize: MainAxisSize.min, children: [
        Text(tr('bk_title'), style: lbl(t)),
        const SizedBox(height: 12),
        const SizedBox(height: 2),
        // Тот же ключ, что на воротах и в сцене касания: PIN везде в одной стилистике.
        Detector(found: true, size: 72, device: 'rutoken'),
        const SizedBox(height: 10),
        Text(tr('bk_curpin_t'), style: ui(t, 18, weight: 600)),
        const SizedBox(height: 7),
        SizedBox(
          width: 330,
          child: Text(tr('bk_curpin_s'),
              style: ui(t, 12.5, color: t.ink2), textAlign: TextAlign.center),
        ),
        if (_error != null) ...[
          const SizedBox(height: 8),
          Text(_error!, style: ui(t, 12.5, color: t.crit)),
        ],
        const SizedBox(height: 12),
        Btn(tr('bk_curpin_factory'), sm: false,
            onTap: () => _onPin([1, 2, 3, 4, 5, 6, 7, 8])),
        const SizedBox(height: 12),
        PinPad(
          key: const ValueKey('bk_curpin'),
          length: rtPinCurMax,
          minLength: rtPinMin,
          error: _error != null,
          onComplete: _onPin,
        ),
      ]);

  /// Свой PIN резервному ключу. В сейф не должен ложиться ключ с
  /// заводским PIN 123456: он несёт зеркало всего Vault.
  Widget _pinStep(Tk t) => Column(mainAxisSize: MainAxisSize.min, children: [
        Text(tr('bk_title'), style: lbl(t)),
        const SizedBox(height: 12),
        const SizedBox(height: 2),
        // Тот же ключ, что на воротах и в сцене касания: PIN везде в одной стилистике.
        Detector(found: true, size: 72, device: widget.model.status.device),
        const SizedBox(height: 10),
        Text(_step == _Step.pin1 ? tr('bk_pin_t') : tr('setup_pin2'),
            style: ui(t, 18, weight: 600)),
        const SizedBox(height: 7),
        SizedBox(
          width: 330,
          child: Text(_error ?? (_step == _Step.pin1 ? tr(_isToken ? 'bk_pin_s_rt' : 'bk_pin_s') : tr('setup_pin2_s')),
              style: ui(t, 12.5, color: _error != null ? t.crit : t.ink2),
              textAlign: TextAlign.center),
        ),
        const SizedBox(height: 18),
        // У токена новый PIN — 4–8 цифр (переменная длина), у ключа — шесть.
        PinPad(key: ValueKey(_step), length: _isToken ? rtPinNewMax : 6,
            minLength: _isToken ? rtPinMin : null, error: _error != null,
            onComplete: _onPin),
        const SizedBox(height: 14),
        Btn(tr('cancel'), quiet: true, onTap: () {
          _wipePins();
          Navigator.of(context).pop();
        }),
      ]);

  /// PUK резервного ключа — на бумагу, показывается один раз.
  /// PUK резервного ключа — с проверкой вводом обратно.
  ///
  /// Мастер и так живёт по правилу «непроверенный резерв резервом не
  /// считается» — следующим шагом он заставляет резервную железку открыть
  /// Vault самостоятельно. К бумажке с PUK то же правило не применялось:
  /// кнопка «Записал» верила на слово. А PUK — единственное, чем ключ
  /// оживляют после трёх ошибок PIN.
  Widget _pukStep(Tk t) => Column(mainAxisSize: MainAxisSize.min, children: [
        Text(tr('bk_puk_t'), style: ui(t, 18, weight: 600)),
        const SizedBox(height: 8),
        SizedBox(
          width: 340,
          child: Text(tr('bk_puk_s'),
              style: ui(t, 12.5, color: t.ink2), textAlign: TextAlign.center),
        ),
        const SizedBox(height: 16),
        SelectableText(_puk ?? '—', style: mono(t, 22, weight: FontWeight.w600)),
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
        const SizedBox(height: 18),
        Btn(tr('bk_puk_ok'), solid: true, sm: false,
            onTap: (_puk != null &&
                    _pukBack.text.replaceAll(' ', '') != _puk)
                ? null
                : () => setState(() => _step = _Step.verify)),
      ]);

  Widget _center(Tk t, String label) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 24),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          const KeyArt(calling: true, size: 90),
          const SizedBox(height: 18),
          Text(label, style: ui(t, 15, weight: 600)),
        ]),
      );

  Widget _scanStep(Tk t) => Column(mainAxisSize: MainAxisSize.min, children: [
        Text(tr('bk_title'), style: lbl(t)),
        const SizedBox(height: 12),
        const KeyArt(calling: true, size: 90),
        const SizedBox(height: 16),
        Text(tr('bk_wait_t'), style: ui(t, 18, weight: 600)),
        const SizedBox(height: 7),
        Text(tr('bk_wait_s'),
            style: ui(t, 12.5, color: t.ink2), textAlign: TextAlign.center),
        const SizedBox(height: 16),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('cancel'), quiet: true, sm: false,
              onTap: () => Navigator.of(context).pop()),
        ]),
      ]);

  Widget _planStep(Tk t) => Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(tr('bk_title'), style: lbl(t)),
          const SizedBox(height: 12),
          Row(children: [
            Ic('key', 18, t.acc),
            const SizedBox(width: 9),
            Text('${tr('bk_found')} $_serial',
                style: ui(t, 15, weight: 600)),
            const Spacer(),
            Text(_fw ?? '', style: mono(t, 10.5, color: t.ink3)),
          ]),
          if (_hasVault) ...[
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: t.warn.withValues(alpha: .1),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: t.warn.withValues(alpha: .45)),
              ),
              child: Text(tr('bk_has_vault'), style: ui(t, 12.5, color: t.warn)),
            ),
          ],
          const SizedBox(height: 14),
          Text(tr('bk_profile_t'), style: ui(t, 12.5, weight: 600)),
          const SizedBox(height: 8),
          _profile(t, true, tr('bk_mirror'), tr('bk_mirror_s')),
          const SizedBox(height: 7),
          _profile(t, false, tr('bk_wrap'), tr('bk_wrap_s')),
          const SizedBox(height: 12),
          Row(children: [
            Expanded(
                child: Text(_isToken ? tr('bk_touch_none') : tr('bk_touch'),
                    style: ui(t, 12.5, color: t.ink2))),
            // У Рутокена ЭЦП 2.0 кнопки нет вовсе — переключателю здесь
            // нечего включать, и притворяться нельзя.
            if (!_isToken) Sw(_touch, (v) => setState(() => _touch = v)),
          ]),
          if (_error != null) ...[
            const SizedBox(height: 8),
            Text(_error!, style: ui(t, 12.5, color: t.crit)),
          ],
          const SizedBox(height: 14),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('cancel'), quiet: true, sm: false,
                onTap: () => Navigator.of(context).pop()),
            const SizedBox(width: 8),
            Btn(tr('next'), solid: true, sm: false,
                onTap: () => setState(() {
                      _error = null;
                      // Токен не стирается: вместо предупреждения о
                      // стирании — его нынешний PIN, без которого на
                      // него нечего записать.
                      _step = _isToken ? _Step.curpin : _Step.erase;
                    })),
          ]),
        ],
      );

  Widget _profile(Tk t, bool mirror, String title, String sub) =>
      GestureDetector(
        onTap: () => setState(() => _mirror = mirror),
        child: Container(
          padding: const EdgeInsets.all(11),
          decoration: BoxDecoration(
            color: _mirror == mirror ? t.accWash : t.surf2.withValues(alpha: .6),
            borderRadius: BorderRadius.circular(11),
            border: Border.all(color: _mirror == mirror ? t.acc : t.lineSoft),
          ),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(title,
                style: ui(t, 12.5, weight: 600,
                    color: _mirror == mirror ? t.acc : t.ink)),
            const SizedBox(height: 2),
            Text(sub, style: ui(t, 11.5, color: t.ink3)),
          ]),
        ),
      );

  Widget _verifyStep(Tk t) => Column(mainAxisSize: MainAxisSize.min, children: [
        Text(tr('bk_title'), style: lbl(t)),
        const SizedBox(height: 12),
        const SizedBox(height: 2),
        // Тот же ключ, что на воротах и в сцене касания: PIN везде в одной стилистике.
        Detector(found: true, size: 72, device: widget.model.status.device),
        const SizedBox(height: 10),
        Text(tr('bk_verify_t'), style: ui(t, 18, weight: 600)),
        const SizedBox(height: 7),
        Text(tr('bk_verify_s'),
            style: ui(t, 12.5, color: t.ink2), textAlign: TextAlign.center),
        const SizedBox(height: 16),
        PinPad(error: _pinErr, onComplete: _verify),
        if (_error != null) ...[
          const SizedBox(height: 8),
          Text(_error!, style: ui(t, 12.5, color: t.crit)),
        ],
        const SizedBox(height: 12),
        Btn(tr('cancel'), quiet: true,
            onTap: () => Navigator.of(context).pop()),
      ]);
}
