// Мастер выдачи ключа: от «какое устройство» до готового к работе ключа.
//
// Порядок шагов продиктован железом, а не вкусом:
//   выбор устройства → ждём, пока вставят → СТИРАЕМ ПОЛНОСТЬЮ →
//   создаём Vault → меняем PIN, PUK и management → PUK на бумагу.
//
// Почему стираем, а не спрашиваем текущий PIN: ключ бывает чужой,
// забытый или доставшийся по наследству. Неверная догадка тратит одну
// попытку из трёх, три подряд запирают ключ насмерть — так на стенде и
// был потерян ключ, пока мастер молча подставлял заводской PIN. Сброс —
// единственная отправная точка, не зависящая от догадок, и при сотне
// пользователей это не роскошь, а условие работоспособности.
//
// Почему Vault создаётся ДО смены креды: provision опирается на
// заводские PIN и management. Поменяешь шаги местами — не пройдёт.
import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../errors.dart';
import '../i18n.dart';

import '../app_model.dart';
import '../daemon/client.dart';
import '../theme.dart';
import '../widgets/detector.dart';
import '../widgets/pin_pad.dart';
import '../widgets/tilt.dart';
import '../widgets/ui.dart';
import '../widgets/whoosh.dart';

enum _S { device, insert, found, warn, curpin, working, pin1, pin2, applying, puk }

/// Какое устройство настраиваем.
enum _Dev { yubikey, rutoken }

Future<bool?> openEnrollWizard(BuildContext context, AppModel model) {
  return showGeneralDialog<bool>(
    context: context,
    barrierDismissible: false,
    barrierLabel: 'enroll',
    barrierColor: Theme.of(context).extension<Tk>()!.deep.withValues(alpha: .93),
    transitionDuration: const Duration(milliseconds: 380),
    transitionBuilder: (context, a, _, page) => FadeTransition(
      opacity: a,
      child: ScaleTransition(
        scale: Tween(begin: .96, end: 1.0)
            .animate(CurvedAnimation(parent: a, curve: spring)),
        child: page,
      ),
    ),
    pageBuilder: (context, _, _) => _Enroll(model: model),
  );
}

class _Enroll extends StatefulWidget {
  final AppModel model;
  const _Enroll({required this.model});

  @override
  State<_Enroll> createState() => _EnrollState();
}

class _EnrollState extends State<_Enroll> {
  _S _s = _S.device;
  _Dev _dev = _Dev.yubikey;
  /// «Мой это ключ или чужой» спрашиваем В КОНЦЕ, когда ключ уже готов:
  /// так вопрос конкретен, а не требует решать наперёд. И теперь он
  /// прямой: «да» ВКЛЮЧАЕТ ключ основным, «нет» не делает ничего —
  /// операции выдачи адресуются серийником и настройку не трогают.
  Timer? _poll;
  /// Серийник найденного ключа — им же и стираем: адресно, а не «текущий».
  String? _serial;
  bool _hadVault = false;
  List<int> _first = [];
  /// Текущий PIN токена. У ключа его не спрашивают вовсе — ключ стирается
  /// целиком; у токена стирать целиком нельзя (на нём может лежать чужая
  /// ЭЦП), поэтому единственный путь внутрь — его нынешний PIN.
  List<int> _cur = [];
  String? _puk;
  /// PUK, введённый обратно с бумаги. Пока не сойдётся — «Готово» не
  /// нажимается.
  ///
  /// У резервной фразы такой шаг был с самого начала, и в её тексте
  /// прямо написано: «непроверенный бэкап бэкапом не считается». PUK —
  /// ровно такой же бумажный бэкап и единственный способ оживить ключ
  /// после трёх ошибок PIN, а уходил он по кнопке «Готово», ничего не
  /// спросив. Человек, не переписавший восемь цифр, узнавал об этом в
  /// худший из моментов — когда ключ уже заперт.
  final TextEditingController _pukBack = TextEditingController();
  String? _note;
  String? _error;
  String _busyWord = '';

  @override
  void dispose() {
    _poll?.cancel();
    for (var i = 0; i < _first.length; i++) {
      _first[i] = 0;
    }
    for (var i = 0; i < _cur.length; i++) {
      _cur[i] = 0;
    }
    // PUK человек вводит обратно с бумаги — в памяти его держать незачем
    // дольше самого мастера.
    _pukBack.clear();
    _pukBack.dispose();
    super.dispose();
  }

  // ── поиск ключа ──────────────────────────────────────────────────────

  void _startPolling() {
    _poll?.cancel();
    _poll = Timer.periodic(const Duration(milliseconds: 1200), (_) => _look());
    _look();
  }

  Future<void> _look() async {
    final r = await DaemonClient().ask({'action': 'backup_targets'});
    if (!mounted || _s != _S.insert) return;
    final token = _dev == _Dev.rutoken;
    final cards = (r[token ? 'tokens' : 'cards'] as List?) ?? const [];
    if (cards.isEmpty) return;
    // Берём тот, что вставили: если железок несколько, предпочитаем
    // ПУСТУЮ — выдаём новую, а не переписываем рабочую.
    Map<String, dynamic>? pick;
    for (final c in cards.cast<Map<String, dynamic>>()) {
      if (c['has_vault'] != true) {
        pick = c;
        break;
      }
    }
    pick ??= cards.first as Map<String, dynamic>;
    _poll?.cancel();
    setState(() {
      _serial = '${pick!['serial']}';
      _hadVault = pick['has_vault'] == true;
      _s = _S.found;
    });
  }

  // ── шаги, меняющие ключ ──────────────────────────────────────────────

  Future<void> _wipeAndPrepare() async {
    setState(() {
      _s = _S.working;
      _busyWord = tr('ew_busy_prep');
      _error = null;
    });
    // Настройку «основной ключ» НЕ трогаем: все операции адресуются
    // серийником. Раньше приходилось переключать её на выдаваемый ключ и
    // возвращать обратно — лишний механизм, который человеку приходилось
    // объяснять, и один из источников путаницы.
    setState(() => _busyWord = tr('ew_busy_wipe'));
    final wipe = await DaemonClient().ask(
      {'action': 'wipe_key', 'serial': _serial, 'confirm': true},
      patience: const Duration(seconds: 60),
    );
    if (!mounted) return;
    if (wipe['ok'] != true) {
      setState(() {
        _error = errOf(wipe);
        _s = _S.found;
      });
      return;
    }
    // Касание на этом шаге НЕ запрашивается: политика «касание» пишется
    // в слот, но сама запись Vault идёт под management-ключ, без пальца.
    // Проверено живым прогоном — подсказка «коснитесь» здесь была бы
    // ложью и заставляла бы человека ждать мигание, которого не будет.
    setState(() => _busyWord = tr('ew_busy_vault'));
    final prov = await DaemonClient().ask(
      // Касание ВКЛЮЧЕНО, как и в CLI по умолчанию. Без него критичная
      // запись выдаётся по одному PIN — а смысл критичного уровня именно
      // в том, что малварь не ткнёт пальцем в ключ. Приложение раньше
      // молча выдавало ключи без касания: регрессия против CLI.
      {'action': 'provision', 'force': true, 'touch': true, 'serial': _serial},
      // Ожидание пальца — человеческое время, не машинное: минуты
      // хватало не всем, и обрыв клиента бросал службу ждать касание
      // в одиночестве.
      patience: const Duration(seconds: 120),
    );
    if (!mounted) return;
    if (prov['ok'] != true) {
      setState(() {
        _error = errOf(prov);
        _s = _S.found;
      });
      return;
    }
    setState(() => _s = _S.pin1);
  }

  /// Завести Vault на токене его нынешним PIN. Стирания нет: на
  /// токене может лежать чужое, и трогать его мы не вправе.
  Future<void> _prepareToken(List<int> pin) async {
    setState(() {
      _s = _S.working;
      _busyWord = tr('ew_busy_vault');
      _error = null;
    });
    final prov = await DaemonClient().askDigits(
      action: 'provision',
      digits: pin,
      extra: {
        'device': 'rutoken',
        'serial': _serial,
        'force': true,
        'mirror': true,
      },
      patience: const Duration(seconds: 90),
    );
    if (!mounted) return;
    if (prov['ok'] != true) {
      setState(() {
        _error = errOf(prov);
        _s = _S.curpin;
      });
      return;
    }
    setState(() => _s = _S.pin1);
  }

  Future<void> _onPin(List<int> digits) async {
    // Нынешний PIN токена — запоминаем и идём заводить Vault.
    if (_s == _S.curpin) {
      if (digits.length < rtPinMin) {
        setState(() => _error = tr('ew_pin_short_rt'));
        return;
      }
      _cur = List<int>.from(digits);
      await _prepareToken(digits);
      return;
    }
    if (_s == _S.pin1) {
      if (digits.length < (_token ? rtPinMin : 6)) {
        setState(() => _error = tr(_token ? 'e_pin_len_rt' : 'e_pin_len'));
        return;
      }
      _first = digits;
      setState(() {
        _error = null;
        _s = _S.pin2;
      });
      return;
    }
    final same = digits.length == _first.length &&
        List.generate(digits.length, (i) => digits[i] == _first[i]).every((x) => x);
    if (!same) {
      for (var i = 0; i < _first.length; i++) {
        _first[i] = 0;
      }
      for (var i = 0; i < digits.length; i++) {
        digits[i] = 0;
      }
      setState(() {
        _error = tr('setup_mismatch');
        _s = _S.pin1;
      });
      return;
    }
    setState(() {
      _s = _S.applying;
      _busyWord = _token ? tr('ew_busy_pin_rt') : tr('ew_busy_creds');
    });
    // У токена меняется ОДИН код — других у него для нас и нет. Текущий
    // взят с прошлого шага: это тот PIN, которым мы только что открыли
    // токен, то есть заведомо верный.
    final res = _token
        ? await widget.model.changePin(_cur, digits,
            serial: _serial, device: 'rutoken')
        // Ключ только что стёрт, значит текущий PIN гарантированно
        // заводской — единственный случай, когда подставлять его честно.
        : await widget.model.firstRun([1, 2, 3, 4, 5, 6], digits, serial: _serial);
    for (var i = 0; i < _first.length; i++) {
      _first[i] = 0;
    }
    if (!mounted) return;
    if (res['ok'] == true) {
      for (var i = 0; i < _cur.length; i++) {
        _cur[i] = 0;
      }
      setState(() {
        _puk = res['puk'] as String?;
        _note = res['note'] as String?;
        _s = _S.puk;
      });
    } else {
      setState(() {
        _error = errOf(res);
        _s = _S.pin1;
      });
    }
  }

  // ── вид ──────────────────────────────────────────────────────────────

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final screen = MediaQuery.sizeOf(context);
    final w = screen.width - 28;
    final h = screen.height - 28;
    return Center(
      child: Material(
        color: Colors.transparent,
        child: Container(
          width: w < 520 ? w : 520,
          constraints: BoxConstraints(maxHeight: h < 660 ? h : 660),
          decoration: BoxDecoration(
            color: t.surf,
            borderRadius: BorderRadius.circular(18),
            border: Border.all(color: t.line),
            boxShadow: const [
              BoxShadow(color: Color(0x99000000), blurRadius: 80, offset: Offset(0, 30)),
            ],
          ),
          padding: const EdgeInsets.fromLTRB(20, 18, 20, 20),
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            _Progress(step: _s),
            const SizedBox(height: 16),
            Flexible(
              child: SingleChildScrollView(
                // Шаг уходит вперёд и вверх, новый влетает снизу с
                // разгоном и смазом: движение должно читаться как
                // продвижение, а не как перерисовка того же места.
                child: Whoosh(
                  child: KeyedSubtree(key: ValueKey(_s), child: _body(t)),
                ),
              ),
            ),
          ]),
        ),
      ),
    );
  }

  bool get _token => _dev == _Dev.rutoken;

  Widget _body(Tk t) => switch (_s) {
        _S.device => _deviceStep(t),
        _S.insert => _insertStep(t),
        _S.found => _foundStep(t),
        _S.warn => _token ? _tokenWarnStep(t) : _warnStep(t),
        _S.curpin => _curPinStep(t),
        _S.working || _S.applying => _busyStep(t),
        _S.pin1 || _S.pin2 => _pinStep(t),
        _S.puk => _pukStep(t),
      };

  Widget _title(Tk t, String big, String small) => Column(children: [
        Text(big, style: ui(t, 18, weight: 600), textAlign: TextAlign.center),
        const SizedBox(height: 6),
        SizedBox(
          width: 380,
          child: Text(small,
              style: ui(t, 12.5, color: t.ink2), textAlign: TextAlign.center),
        ),
      ]);

  Widget _deviceStep(Tk t) => Column(children: [
        _title(t, tr('ew_which_t'),
            tr('ew_which_s')),
        const SizedBox(height: 20),
        _DevCard(
          title: 'YubiKey',
          sub: tr('ew_yk_s'),
          ready: true,
          picked: _dev == _Dev.yubikey,
          onTap: () => setState(() => _dev = _Dev.yubikey),
        ),
        const SizedBox(height: 9),
        _DevCard(
          title: tr('ew_rt_t'),
          // Не притворяемся: разведка и замер сделаны, выдача — нет.
          sub: tr('ew_rt_s'),
          ready: true,
          picked: _dev == _Dev.rutoken,
          onTap: () => setState(() => _dev = _Dev.rutoken),
        ),
        const SizedBox(height: 20),
        Row(mainAxisAlignment: MainAxisAlignment.center, children: [
          Btn(tr('cancel'), quiet: true, onTap: () => Navigator.of(context).pop()),
          const SizedBox(width: 10),
          Btn(
            tr('next'),
            solid: true,
            sm: false,
            onTap: () {
              setState(() => _s = _S.insert);
              _startPolling();
            },
          ),
        ]),
      ]);

  Widget _insertStep(Tk t) => Column(children: [
        const Detector(found: false),
        const SizedBox(height: 14),
        _title(t, _token ? tr('ew_insert_rt') : tr('ew_insert_yk'),
            tr('ew_insert_s')),
        const SizedBox(height: 18),
        Btn(tr('back'), quiet: true, onTap: () {
          _poll?.cancel();
          setState(() => _s = _S.device);
        }),
      ]);

  Widget _foundStep(Tk t) => Column(children: [
        Detector(
          found: true,
          // Вспышка доиграла — только тогда пускаем дальше: рывок в
          // середине анимации читается как сбой.
          onSettled: () {
            // Пока висит ошибка — стоим: этот шаг единственный, где она
            // показана, а переход на warn молча съедал её, и человек
            // видел прежний экран без объяснения, что сорвалось.
            if (mounted && _s == _S.found && _error == null) {
              setState(() => _s = _S.warn);
            }
          },
        ),
        const SizedBox(height: 14),
        _title(t, _token ? tr('ew_found_rt') : tr('ew_found_yk'),
            _serial == null ? '' : '${tr('ew_serial_no')} $_serial'),
        if (_error != null) ...[
          const SizedBox(height: 14),
          _Alarm(text: _error!),
          const SizedBox(height: 12),
          Btn(tr('close'), quiet: true, onTap: () => Navigator.of(context).pop()),
        ],
      ]);

  Widget _warnStep(Tk t) => Column(children: [
        _title(t, tr('ew_wipe_t'),
            tr('ew_wipe_s')),
        const SizedBox(height: 16),
        Container(
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: t.crit.withValues(alpha: .1),
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: t.crit.withValues(alpha: .45)),
          ),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(trs('ew_wipe_from', _serial),
                style: ui(t, 12.5, weight: 600, color: t.crit)),
            const SizedBox(height: 7),
            for (final line in [
              tr('ew_wipe_ssh'),
              tr('ew_wipe_vault_key'),
              if (_hadVault) tr('ew_wipe_vault'),
            ])
              Padding(
                padding: const EdgeInsets.only(bottom: 3),
                child: Text('· $line', style: ui(t, 12.5, color: t.ink2)),
              ),
            const SizedBox(height: 8),
            Text(
              _hadVault
                  ? tr('ew_wipe_warn')
                  : tr('ew_wipe_none'),
              style: ui(t, 11.5, color: _hadVault ? t.crit : t.ink3),
            ),
          ]),
        ),
        const SizedBox(height: 18),
        Row(mainAxisAlignment: MainAxisAlignment.center, children: [
          Btn(tr('cancel'), quiet: true, onTap: () => Navigator.of(context).pop()),
          const SizedBox(width: 10),
          Btn(tr('ew_wipe_go'), danger: true, sm: false, onTap: _wipeAndPrepare),
        ]),
      ]);

  /// Токен НЕ стирается целиком — и это не поблажка, а обязанность: на
  /// нём может лежать ЭЦП, выпущенная удостоверяющим центром, к которой
  /// мы отношения не имеем. Поэтому вместо «сотрём всё» здесь честный
  /// список того, что появится и что исчезнет.
  Widget _tokenWarnStep(Tk t) => Column(children: [
        _title(t, tr('ew_rt_make_t'),
            tr('ew_rt_make_s')),
        const SizedBox(height: 16),
        Container(
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: t.surf2.withValues(alpha: .8),
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: t.lineSoft),
          ),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(trs('ew_rt_add', _serial),
                style: ui(t, 12.5, weight: 600)),
            const SizedBox(height: 7),
            for (final line in [
              tr('ew_rt_key'),
              tr('ew_rt_vault'),
            ])
              Padding(
                padding: const EdgeInsets.only(bottom: 3),
                child: Text('· $line', style: ui(t, 12.5, color: t.ink2)),
              ),
            if (_hadVault) ...[
              const SizedBox(height: 8),
              Text(
                tr('ew_rt_warn'),
                style: ui(t, 11.5, color: t.crit),
              ),
            ],
          ]),
        ),
        const SizedBox(height: 18),
        Row(mainAxisAlignment: MainAxisAlignment.center, children: [
          Btn(tr('cancel'), quiet: true, onTap: () => Navigator.of(context).pop()),
          const SizedBox(width: 10),
          Btn(tr('next'), solid: true, sm: false,
              onTap: () => setState(() => _s = _S.curpin)),
        ]),
      ]);

  /// Нынешний PIN токена. Спрашиваем, а не подставляем: подставленный
  /// заводской на уже настроенном токене сжёг бы попытку молча.
  Widget _curPinStep(Tk t) => Column(children: [
        _title(t, tr('bk_curpin_t'),
            tr('ew_rt_pin_s')),
        if (_error != null) ...[
          const SizedBox(height: 10),
          _Alarm(text: _error!),
        ],
        const SizedBox(height: 14),
        Btn(tr('bk_curpin_factory'), sm: false, onTap: () {
          _onPin([1, 2, 3, 4, 5, 6, 7, 8]);
        }),
        const SizedBox(height: 14),
        PinPad(
          key: const ValueKey('curpin'),
          // Длина чужого кода нам неизвестна: заводской у Рутокена
          // восьмизначный, заданный нами — шесть-восемь.
          length: rtPinCurMax,
          minLength: rtPinMin,
          error: _error != null,
          onComplete: _onPin,
        ),
        const SizedBox(height: 12),
        Btn(tr('cancel'), quiet: true,
            onTap: () => Navigator.of(context).pop()),
      ]);

  Widget _busyStep(Tk t) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 26),
        child: Column(children: [
          const Detector(found: false, size: 120),
          const SizedBox(height: 18),
          Text(_busyWord, style: ui(t, 15, weight: 600)),
          const SizedBox(height: 6),
          Text(tr('ew_working'), style: ui(t, 11.5, color: t.ink3)),
        ]),
      );

  Widget _pinStep(Tk t) {
    final first = _s == _S.pin1;
    return Column(children: [
      _title(
        t,
        first ? tr('ew_pin_new') : tr('ew_pin_again'),
        first
            ? tr(_token ? 'ew_pin_new_s_rt' : 'ew_pin_new_s')
            : tr('ew_pin_again_s'),
      ),
      if (_error != null) ...[
        const SizedBox(height: 10),
        _Alarm(text: _error!),
      ],
      const SizedBox(height: 18),
      // 6–8 цифр — как и обещает текст выше: жёсткая шестёрка не давала
      // задумать восьмизначный PIN (ревизия).
      PinPad(key: ValueKey(_s), length: 8, minLength: _token ? rtPinMin : 6,
          error: _error != null, onComplete: _onPin),
      const SizedBox(height: 12),
      // Уйти с шага ввода, ничего не сделав, безопасно — и это должно
      // быть видно кнопкой: раньше выхода не было вовсе (ревизия).
      Btn(tr('cancel'), quiet: true, onTap: () => Navigator.of(context).pop()),
    ]);
  }

  Widget _pukStep(Tk t) {
    final got = _puk != null && _puk!.isNotEmpty;
    return Column(children: [
      _title(
        t,
        got ? tr('setup_puk_t') : (_token ? tr('ew_done_rt') : tr('ew_done_yk')),
        got
            ? tr('ew_puk_s')
            : tr('ew_pin_ok'),
      ),
      const SizedBox(height: 18),
      if (got)
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 26, vertical: 18),
          decoration: BoxDecoration(
            color: t.surf2,
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: t.accDim),
          ),
          child: Text(
            _puk!.replaceAllMapped(RegExp(r'.{4}'), (m) => '${m[0]} ').trim(),
            style: mono(t, 26, weight: FontWeight.w600, color: t.acc, spacing: 4),
          ),
        ),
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
      ],
      if (!got && _note != null) _Alarm(text: _note!),
      const SizedBox(height: 18),
      // Ничего не спрашиваем. «Основной ключ» — всего лишь разрешение
      // спора между несколькими ключами: один агент берёт сам, а при
      // двух спросят ворота, когда это действительно понадобится.
      // Поэтому здесь просто говорим то, что верно в обоих случаях —
      // оставите ключ себе или отдадите человеку.
      Container(
        width: 380,
        padding: const EdgeInsets.all(13),
        decoration: BoxDecoration(
          color: t.surf2.withValues(alpha: .8),
          borderRadius: BorderRadius.circular(11),
          border: Border.all(color: t.lineSoft),
        ),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(_token ? tr('ew_know_rt')
                      : tr('ew_know_yk'),
              style: ui(t, 12.5, weight: 600)),
          const SizedBox(height: 7),
          for (final line in [
            tr('ew_know_pin'),
            if (got) tr('ew_know_puk'),
            // У Рутокена наш PUK не заводится вовсе: разблокировкой
            // ведает администратор токена, и молчать об этом нельзя —
            // человек ждёт бумажку, которой не будет.
            if (_token)
              tr('ew_know_nopuk'),
            if (_token)
              tr('ew_know_nossh'),
            tr('ew_know_empty'),
            tr('ew_know_any'),
          ])
            Padding(
              padding: const EdgeInsets.only(bottom: 4),
              child: Text('· $line', style: ui(t, 11.5, color: t.ink2)),
            ),
        ]),
      ),
      const SizedBox(height: 20),
      // «Готово» открывается, только когда PUK введён обратно. Там, где
      // PUK не выдавался (токен), проверять нечего.
      Btn(tr('ew_finish'), solid: true, sm: false,
          onTap: (got && _pukBack.text.replaceAll(' ', '') != _puk)
              ? null
              : () {
        Navigator.of(context).pop(true);
        toast(context, trs('ew_ready', '${tr(_token ? 'ew_step_hw_token' : 'ew_step_hw_key')} $_serial'));
      }),
    ]);
  }
}

// ── мелочи вида ────────────────────────────────────────────────────────

class _Alarm extends StatelessWidget {
  final String text;
  const _Alarm({required this.text});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Container(
      width: 380,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: t.warn.withValues(alpha: .12),
        borderRadius: BorderRadius.circular(11),
        border: Border.all(color: t.warn.withValues(alpha: .45)),
      ),
      child: Text(text, style: ui(t, 12.5, color: t.ink2)),
    );
  }
}

class _DevCard extends StatelessWidget {
  final String title, sub;
  final bool ready, picked;
  final VoidCallback onTap;
  const _DevCard({
    required this.title,
    required this.sub,
    required this.ready,
    required this.picked,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return GestureDetector(
      onTap: onTap,
      // Карточка лежит в объёме и отзывается на руку: наклоняется к
      // курсору и приподнимается под ним. Без этого выбор из двух
      // вариантов читался таблицей с переключателями.
      child: Tilt(
        child: AnimatedContainer(
        duration: const Duration(milliseconds: 220),
        curve: ease,
        padding: const EdgeInsets.all(13),
        decoration: BoxDecoration(
          color: picked ? t.accWash : t.surf2.withValues(alpha: .7),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: picked ? t.acc : t.lineSoft),
          boxShadow: picked
              ? [BoxShadow(color: t.acc.withValues(alpha: .18), blurRadius: 24)]
              : null,
        ),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          AnimatedContainer(
            duration: const Duration(milliseconds: 220),
            width: 18,
            height: 18,
            margin: const EdgeInsets.only(top: 1),
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              border: Border.all(color: picked ? t.acc : t.ink3, width: 2),
              color: picked ? t.acc : Colors.transparent,
            ),
            child: picked ? Icon(Icons.check, size: 12, color: t.onAcc) : null,
          ),
          const SizedBox(width: 11),
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Row(children: [
                Text(title, style: ui(t, 15, weight: 600)),
                const SizedBox(width: 8),
                if (!ready)
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
                    decoration: BoxDecoration(
                      color: t.warn.withValues(alpha: .16),
                      borderRadius: BorderRadius.circular(99),
                    ),
                    child: Text(tr('ew_in_use'), style: ui(t, 10.5, color: t.warn)),
                  ),
              ]),
              const SizedBox(height: 3),
              Text(sub, style: ui(t, 11.5, color: t.ink3)),
            ]),
          ),
        ]),
      ),
      ),
    );
  }
}

/// Полоска шагов: показывает, сколько пройдено и сколько осталось.
class _Progress extends StatelessWidget {
  final _S step;
  const _Progress({required this.step});

  // «Подготовка», а не «Сброс»: ключ мы стираем, а токен — нет, и одно
  // слово на оба шага соврало бы про один из них.
  // Не const: подписи берутся из словаря и меняются вместе с языком.
  List<String> get _stages =>
      [tr('ew_step_device'), tr('ew_step_hw'), tr('ew_step_prep'), 'PIN', tr('ew_finish')];

  int get _at => switch (step) {
        _S.device => 0,
        _S.insert || _S.found => 1,
        _S.warn || _S.curpin || _S.working => 2,
        _S.pin1 || _S.pin2 || _S.applying => 3,
        _S.puk => 4,
      };

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Row(children: [
      for (var i = 0; i < _stages.length; i++) ...[
        if (i > 0)
          Expanded(
            child: AnimatedContainer(
              duration: const Duration(milliseconds: 380),
              curve: ease,
              height: 2,
              margin: const EdgeInsets.symmetric(horizontal: 5),
              color: i <= _at ? t.acc : t.line,
            ),
          ),
        AnimatedContainer(
          duration: const Duration(milliseconds: 380),
          curve: spring,
          width: i == _at ? 9 : 7,
          height: i == _at ? 9 : 7,
          decoration: BoxDecoration(
            shape: BoxShape.circle,
            color: i <= _at ? t.acc : t.line,
          ),
        ),
      ],
    ]);
  }
}
