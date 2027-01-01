// Ворота прототипа: дышащий ключ, точки, нумпад. PIN — цифрами в буфере.
import 'dart:async';
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../bio.dart';
import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import '../platform.dart' as plat;
import '../theme.dart';
import '../widgets/detector.dart';
import '../widgets/pin_pad.dart';
import '../widgets/ui.dart';
import '../widgets/whoosh.dart';
import 'ai_connect.dart';
import 'enroll_wizard.dart';

class GateScreen extends StatefulWidget {
  final AppModel model;
  const GateScreen({super.key, required this.model});

  @override
  State<GateScreen> createState() => _GateScreenState();
}

class _GateScreenState extends State<GateScreen> {
  bool _error = false;

  bool? _fresh;
  bool _asked = false;
  /// Touch ID зовём сами один раз на эти ворота; дальше — кнопкой.
  bool _bioTried = false;
  /// Последний PIN пришёл из Touch ID: отказ карты — копию выбросить.
  bool _fromBio = false;

  Future<void> _bio() async {
    final digits = await Bio.unlock(tr('bio_reason_unlock'));
    if (!mounted || digits == null || widget.model.busy) return;
    _fromBio = true;
    await _submit(digits);
  }
  bool _dispute = false;
  /// Ключи С VAULT, воткнутые сейчас. Спор возникает только между
  /// ними: пустой ключ ничего не открывает, и выбирать там нечего.
  List<String> _withVault = const [];
  /// Сколько попыток PIN осталось у ключа, которому уйдёт PIN.
  ///
  /// Подсказка под нумпадом говорила «Три попытки на ключе» — всегда, в
  /// том числе после ошибки. Человеку, который уже промахнулся, это
  /// прямая неправда, и как раз в тот момент, когда число решает: три
  /// подряд запирают ключ. Служба остаток знает и сообщает, «Ключи» его
  /// показывают, а ворота — нет.
  int? _tries;

  String? _using;

  /// Играем встречу ключа. Появление ключа — событие, и человек должен
  /// его увидеть: раньше экран просто подменял содержимое, и вставленный
  /// ключ выглядел так же, как невставленный секунду назад.
  bool _hadKey = false;
  /// Сколько считывателей было в прошлый раз: сменилось — набор ключей
  /// другой, и всё, что мы про них знаем, устарело.
  int _hadReaders = -1;
  /// Оборот ключа доигран.
  bool _burstDone = false;
  /// Сколько ждём ответа «есть ли Vault», прежде чем показать нумпад.
  Timer? _patience;

  @override
  void initState() {
    super.initState();
    widget.model.addListener(_onModel);
    _hadKey = widget.model.status.gate != Gate.noKey &&
        widget.model.status.gate != Gate.daemonDown;
    _onModel();
  }

  @override
  void dispose() {
    widget.model.removeListener(_onModel);
    _patience?.cancel();
    _touchAsk?.cancel();
    super.dispose();
  }

  void _armPatience() {
    _patience?.cancel();
    _patience = Timer(const Duration(seconds: 4), () {
      if (mounted && _fresh == null) setState(() => _fresh = false);
    });
  }

  /// Просим ли прямо сейчас коснуться железки.
  ///
  /// Разблокировка разворачивает ключ Vault прямо на карте, а карта
  /// при включённой политике слота ждёт пальца — до пятнадцати секунд.
  /// Раньше окно всё это время писало «ключ думает», и человек честно
  /// ждал, пока думает железка. Она не думала: она ждала его.
  bool _askTouch = false;
  Timer? _touchAsk;

  void _onModel() {
    final g = widget.model.status.gate;
    final hasKey = g == Gate.locked || g == Gate.unlocked;

    final readers = widget.model.status.readers;
    if (readers != _hadReaders) {
      final first = _hadReaders < 0;
      _hadReaders = readers;
      _asked = false;
      _using = null;
      // Сбрасываем и «знаем ли про Vault»: пока проверка не ответит,
      // экран держится на промежуточном состоянии и меняется ОДИН раз.
      // Иначе выходило два перехода подряд — сперва гаснет серийник,
      // потом приходит ответ, — и это читалось дёрганьем.
      if (!first && _fresh != null) {
        _fresh = null;
        _armPatience();
      }
    }

    // Ключ ТОЛЬКО ЧТО появился — играем встречу.
    if (hasKey && !_hadKey) {
      _burstDone = false;
      // Ответа про Vault ждём, но не вечно: не пришёл — показываем
      // нумпад, то есть прежнее поведение. Держать человека на «Ключ
      // найден» из-за молчащей проверки нельзя.
      _armPatience();
    }
    _hadKey = hasKey;

    if (g == Gate.locked && !_asked) {
      _asked = true;
      if (_fresh == null) _armPatience();
      _probe();
    } else if (g == Gate.noKey || g == Gate.daemonDown) {
      // Ключ вынули — при следующем появлении спросим заново.
      _asked = false;
      _patience?.cancel();
      if (_fresh != null || _dispute || _burstDone) {
        setState(() {
          _fresh = null;
          _dispute = false;
          _burstDone = false;
        });
      }
    }
  }

  Future<void> _probe() async {
    // Смотрим ТОЛЬКО на железки рабочей породы. В портах может стоять и
    // ключ, и токен; принять чужую за свою значит показать серийник, на
    // который PIN не уйдёт.
    final m = widget.model;
    final cards = await m.devicesInPorts(m.status.device);
    if (!mounted) return;
    if (cards.isEmpty) {
      // Пусто — но статус говорит, что ключ есть: значит перечисление
      // не поспело (PC/SC занят, карта ещё поднимается). Раньше здесь
      // стоял простой return, флаг «уже спросили» оставался поднятым, и
      // переспросить было НЕКОМУ — ворота навсегда застревали на нумпаде,
      // даже у пустого ключа. Снимаем флаг: следующий опрос повторит.
      _asked = false;
      return;
    }
    final primary = m.status.isToken ? m.primaryToken : m.primaryKey;
    final here = cards.any((c) => c.serial == primary);
    setState(() {
      _withVault = [for (final c in cards) if (c.hasVault) c.serial];
      // Кого возьмёт агент — зеркало token::open: основной, если он
      // здесь; иначе единственный воткнутый; иначе единственный с Vault.
      _using = here
          ? primary
          : cards.length == 1
              ? cards.first.serial
              : _withVault.length == 1
                  ? _withVault.first
                  : null;
      _tries = _using == null
          ? null
          : cards
              .where((c) => c.serial == _using)
              .map((c) => c.pinRetries)
              .firstOrNull;
      _fresh = _using == null
          ? cards.every((c) => !c.hasVault)
          : !cards.any((c) => c.serial == _using && c.hasVault);
      // Спор есть, только когда ключей с Vault несколько И среди них
      // нет основного — выбран ли основной вообще, неважно: служба всё
      // равно не сможет решить, куда нести PIN.
      _dispute = !here && _withVault.length > 1;
    });
  }

  Future<void> _submit(List<int> digits) async {
    // Последняя попытка PIN: неверный запрёт ключ. Без явного согласия
    // служба PIN к карте не понесёт (card::guard) — спрашиваем здесь.
    final last = widget.model.pinLastTry || _tries == 1;
    if (last && !await confirmLastTry(context)) {
      digits.fillRange(0, digits.length, 0);
      _fromBio = false;
      return;
    }
    if (!mounted) return;
    setState(() {
      _error = false;
      _askTouch = false;
    });
    _touchAsk?.cancel();
    // Просим НЕ СРАЗУ и НЕ ВСЕГДА.
    //
    // Не сразу: у ключа с выключенной политикой касания разворот идёт
    // доли секунды, и просьба мелькнула бы зря, ничего не прося.
    // Не всегда: касаться нечего там, где кнопки нет вовсе, — у Рутокена
    // её не бывает, и разблокировка там держится на одном PIN. `touch`
    // говорит про ПОРОДУ железки и приходит даже на запертом Vault.
    _touchAsk = Timer(const Duration(milliseconds: 1200), () {
      if (mounted && widget.model.busy && widget.model.status.touch) {
        setState(() => _askTouch = true);
      }
    });
    // На Маке Touch ID включается сам: PIN, который карта сейчас примет,
    // запечатываем под отпечаток — в следующий раз ворота спросят палец.
    // Цифры уходят в службу и затираются, поэтому копию берём до отправки
    // и затираем её же сразу после.
    final keep = !_fromBio && Bio.wantAuto ? List<int>.of(digits) : null;
    final ok = await widget.model.unlockWithDigits(digits, lastTry: last);
    _touchAsk?.cancel();
    var bioOn = false;
    if (keep != null) {
      if (ok) bioOn = await Bio.enroll(keep);
      keep.fillRange(0, keep.length, 0);
    }
    if (!mounted) return;
    if (bioOn) toast(context, tr('bio_auto_on'));
    // «Выберите, каким ключом работать» — не ошибка PIN: до карты он не
    // дошёл, попытка цела. Красить точки красным и писать «PIN не принят»
    // значило бы врать. Такое случается гонкой: между нашей проверкой и
    // вводом воткнули второй ключ с Vault — переспрашиваем расклад, и
    // ворота покажут выбор.
    final code = widget.model.lastErrorCode;
    final quarrel = !ok && code == 'e_many_keys';
    // «Ключ вынимали» и «не дождались касания» — не отказ PIN: попытка
    // цела, и красный заголовок «PIN не принят» здесь врал (ревизия).
    // То же — падение помощника Рутокена и длина PIN вне границ токена:
    // до сверки PIN не дошло.
    final gentle = !ok &&
        (code == 'e_card_gone' || code == 'e_touch' ||
            code == 'e_rt_helper' || code == 'e_rt_pin_len');
    // Карта отвергла PIN из Touch ID — копия устарела (PIN сменили).
    // Выбрасываем сразу: следующая подстановка сожгла бы ещё попытку.
    final bioWasStale = !ok && !quarrel && !gentle && _fromBio;
    _fromBio = false;
    if (bioWasStale) await Bio.clear();
    if (!mounted) return;
    setState(() {
      _askTouch = false;
      if (!ok && !quarrel && !gentle) _error = true;
      // Остаток попыток честен только свежим: после промаха его надо
      // перечитать, иначе «Осталось 3» висит при настоящих двух.
      if (!ok) _asked = false;
    });
    if (gentle) {
      toast(context, errOf({'error': widget.model.lastError, 'code': code}));
    }
    if (bioWasStale && mounted) toast(context, tr('bio_stale'));
    _onModel();
  }

  /// Что предложить человеку в этом состоянии. Вынесено отдельно, чтобы
  /// весь блок целиком нырял в переходе, а не мигал по частям.
  Widget _actions(Tk t, AppModel m,
      {required Gate g, required bool fresh, required bool dense}) {
    // Демона нет — раньше здесь была глухая надпись «выполните в
    // терминале». На чистой машине это тупик: поставить некому, а из
    // приложения ничего не сделать.
    // Строгий режим отрезал нас самих: служба жива, но не отвечает
    // этой сборке. Единственный выход — файл списка; открываем его
    // кнопкой, а не отправляем искать по каталогам.
    if (g == Gate.rejected) {
      return Btn(tr('tr_escape_btn'), icon: 'shield', solid: true, sm: false,
          onTap: () {
            final path = plat.trustFile();
            // Файла может не быть вовсе — кнопка молчала (ревизия).
            if (!File(path).existsSync()) {
              toast(context, trs('tr_no_file', path));
              return;
            }
            plat.revealFile(path);
          });
    }
    // На воротах настройке рабочего места не место вовсе.
    //
    // Ворота — это замок: за ними человек ещё не доказал, что он хозяин.
    // Открывать отсюда мастер, который показывает и правит устройство
    // рабочего места, значит пускать к настройкам любого, кто подошёл к
    // чужому компьютеру.
    //
    // Служба не поднялась — предлагаем ровно одно нужное действие, а не
    // целый мастер: поднять её ещё раз. Само окно уже пробовало при
    // запуске, эта кнопка — второй заход по просьбе человека.
    if (g == Gate.daemonDown) {
      return Btn(tr('gate_daemon_retry'),
          icon: 'rotate', solid: true, sm: false,
          onTap: () => m.retryDaemon());
    }
    if (g == Gate.noKey) {
      if (m.status.otherDeviceInPort) {
        return Btn(tr(m.status.isToken ? 'gt_use_yk' : 'gt_use_rt'),
            icon: 'key', solid: true, sm: false,
            onTap: () async {
              await m.setPrimaryDevice(m.status.isToken ? 'yubikey' : 'rutoken');
              if (!mounted) return;
              setState(() {
                _asked = false;
                _fresh = null;
                _dispute = false;
              });
              _onModel();
            });
      }
      return const SizedBox.shrink();
    }
    // Ключ есть, но пустой — ведём в мастер выдачи, а не мучаем нумпадом:
    // PIN у такого ключа ничего не открывает, а неверный жжёт попытки.
    if (fresh) {
      return Btn(trs('gt_setup_this', tr(m.status.isToken ? 'gt_this_token' : 'gt_this_key')),
          icon: 'key', solid: true, sm: false,
          onTap: () async {
            final done = await openEnrollWizard(context, m);
            if (!mounted) return;
            setState(() {
              _asked = false;
              // Мастер доведён — на ключе теперь Vault: под закрывающийся
              // диалог сразу ставим конечный экран с нумпадом. Сброс в
              // «неизвестно» устраивал перелёт «Проверяем…» → нумпад
              // прямо во время ухода диалога — человек видел проход
              // через лишний экран. Отмена — как раньше, перепроверка.
              _fresh = done == true ? false : null;
              // Отмена оставляет «неизвестно» — со сторожем: без него
              // молчащая перепроверка держала «Проверяем…» вечно.
              if (done != true) _armPatience();
            });
            _onModel();
          });
    }
    if (g == Gate.locked) {
      if (_dispute) {
        return Wrap(
          spacing: 7,
          runSpacing: 7,
          alignment: WrapAlignment.center,
          children: [
            for (final sn in _withVault)
              Btn(sn, solid: true, onTap: () async {
                // Токену — свой выбор: setPrimaryKey писал поле YubiKey,
                // и для двух Рутокенов кнопка не делала НИЧЕГО (ревизия).
                final r = m.status.isToken
                    ? await m.setPrimaryToken(sn)
                    : await m.setPrimaryKey(sn);
                if (!mounted) return;
                if (r['ok'] != true) {
                  toast(context, errOf(r));
                  return;
                }
                setState(() {
                  _asked = false;
                  _fresh = null;
                  _dispute = false;
                });
                _onModel();
              }),
          ],
        );
      }
      // PIN уже введён и ушёл к карте — набирать больше нечего.
      //
      // Прежде нумпад оставался на экране (просто переставал нажиматься),
      // и человек, у которого карта ждала пальца, видел перед собой
      // клавиатуру для ввода PIN — то есть предложение сделать ровно то,
      // что он уже сделал. Убираем: на этом шаге от него нужен палец, а
      // не цифры, и говорит об этом заголовок.
      if (m.busy) return const SizedBox.shrink();
      // Touch ID — сам, когда ворота готовы принять PIN.
      // На последней попытке PIN — нет: устаревшая копия заперла бы ключ.
      if (Bio.enrolled.value && !_bioTried && !m.pinLastTry && _tries != 1) {
        _bioTried = true;
        WidgetsBinding.instance.addPostFrameCallback((_) => _bio());
      }
      return Column(mainAxisSize: MainAxisSize.min, children: [
        // Чей PIN спрашиваем — говорим ПРЯМО. Неверный тратит одну
        // попытку из трёх, и три подряд запирают ключ.
        if (_using != null) ...[
          Text('${m.status.noun} $_using', style: mono(t, 12.5, color: t.ink3)),
          SizedBox(height: dense ? 7 : 10),
        ],
        PinPad(
            error: _error,
            dense: dense,
            // У токена PIN бывает и 8 цифр (заводской 12345678) — жёсткая
            // шестёрка отправляла обрезанный PIN и жгла попытку (ревизия).
            length: m.status.isToken ? rtPinCurMax : 6,
            minLength: m.status.isToken ? rtPinMin : null,
            onComplete: (d) {
              _fromBio = false;
              _submit(d);
            }),
        if (Bio.enrolled.value) ...[
          SizedBox(height: dense ? 6 : 10),
          Btn(tr('bio_btn'), icon: 'touch', onTap: _bio),
        ],
        SizedBox(height: dense ? 10 : 16),
        Text.rich(
          TextSpan(children: [
            TextSpan(
                text: _tries == null
                    ? tr(m.status.touch ? 'gate_hint0' : 'gate_hint0_rt')
                    : trs(
                        m.status.touch
                            ? plural(_tries!, 'gate_tries_1', 'gate_tries_2',
                                'gate_tries_5')
                            : plural(_tries!, 'gate_tries_1_rt',
                                'gate_tries_2_rt', 'gate_tries_5_rt'),
                        '${_tries!}'),
                style: ui(t, 11.5,
                    color: (_tries != null && _tries! <= 1) ? t.crit : t.ink3)),
            if (m.status.touch)
              TextSpan(text: tr('gate_hint2'),
                  style: ui(t, 11.5, weight: 600, color: t.acc)),
          ]),
        ),
      ]);
    }
    return const SizedBox.shrink();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final m = widget.model;
    final g = m.status.gate;
    // Пустой ключ — отдельный случай, а не «заперто»: открывать нечего.
    final fresh = g == Gate.locked && _fresh == true;
    final hasKey = g == Gate.locked || g == Gate.unlocked;
    final greeting = hasKey && (!_burstDone || _fresh == null);
    final (title, sub) = switch (g) {
      // Первая вставка — «найден» (её и играет оборот ключа). Подмена
      // ключа при уже вставленном — «проверяем»: оборота там нет, и
      // говорить «найден» второй раз было бы странно.
      _ when greeting => (
          _burstDone ? trs('gt_checking', m.status.noun) : trs('gt_found', m.status.nounCap),
          ''
        ),
      // Служба ставится сама, и пока это идёт — говорим об этом. Молчащее
      // «служба не запущена» в тот момент, когда мы её как раз ставим,
      // читается как тупик, и человек уходит в терминал.
      Gate.daemonDown when m.installingDaemon =>
        (tr('gate_daemon_go'), tr('gate_daemon_go_s')),
      Gate.daemonDown => (tr('gate_daemon'), m.lastError ?? tr('gate_daemon_s')),
      // Отказ по обновлению и отказ вообще — разные новости. Первый
      // говорит «это ваша же программа», и это снимает испуг; второй
      // остаётся общим.
      Gate.rejected => (
          tr('gate_rejected'),
          m.status.updatedBuild
              ? tr('gate_rejected_upd')
              : tr('gate_rejected_s')
        ),
      Gate.noKey when m.status.otherDeviceInPort => (
          tr('gt_other_t'),
          trs('gt_other_s', m.status.isToken ? tr('noun_token') : tr('noun_key'))
        ),
      Gate.noKey => (
          m.status.isToken ? tr('ew_insert_rt') : tr('gate_nokey'),
          tr('gate_nokey_s')
        ),
      Gate.locked when m.busy && _askTouch => (tr('gate_touch'), tr('gate_touch_s')),
      Gate.locked when m.busy => (
          tr('gate_busy'),
          tr(m.status.isToken ? 'gate_busy_s_rt' : 'gate_busy_s')),
      // Спор о ключе — вопрос, а не ошибка: PIN ещё никуда не уходил.
      Gate.locked when _dispute => (
          tr(m.status.isToken ? 'gt_many_t_rt' : 'gt_many_t'), tr('gt_many_s')),
      Gate.locked when fresh => (
          trs('gt_not_set', m.status.nounCap),
          m.status.isToken
              // Токен НЕ стирается целиком: на нём может жить чужая ЭЦП.
              // Обещать «будет стёрт» здесь значило бы напугать зря.
              ? tr('gt_no_vault_rt')
              : tr('gt_no_vault_yk')
        ),
      Gate.locked when _error => (tr('gate_err'), m.lastError ?? tr('gate_err_s')),
      Gate.locked => (
          m.status.isToken ? tr('gt_rt_in') : tr('gate_locked'),
          tr('gate_locked_s')
        ),
      Gate.unlocked => (tr('gate_open'), ''),
    };

    // veil прототипа: радиальный акцентный отсвет над фоном.
    return Container(
      decoration: BoxDecoration(
        gradient: RadialGradient(
          center: const Alignment(0, -.25),
          radius: 1.1,
          colors: [t.accWash, t.ground.withValues(alpha: .0)],
          stops: const [0, .72],
        ),
      ),
      child: LayoutBuilder(builder: (context, box) {
        final dense = box.maxHeight < 540;
        return Center(
        child: SingleChildScrollView(
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            // Нет ключа — круги ищут, ключ дышит. Появился — круги
            // разлетаются, приходит галочка, и лишь ПО КОНЦУ вспышки
            // открывается то, что делать дальше: рывок в середине
            // анимации читается как сбой.
            Detector(
              // В узком окне сцена ужимается первой: это статус, а не
              // орган управления, и нумпад важнее её роста.
              size: dense ? 82 : 150,
              found: hasKey,
              // Ждём человека — сцена показывает это движением, а не
              // только словами. У ключа с площадкой это касание; у
              // Рутокена площадки нет, и ждать от него нечего — там
              // разблокировка держится на одном PIN и идёт мгновенно.
              awaiting: _askTouch ? 'touch' : null,
              // Рисунок железки — той, что в порту. Токену рисовали ключ
              // с площадкой касания, которой у него нет вовсе.
              device: m.status.device,
              onSettled: () {
                if (mounted && !_burstDone) setState(() => _burstDone = true);
              },
            ),
            SizedBox(height: dense ? 8 : 19),
            Whoosh(
              child: Column(
                key: ValueKey('$_error·$greeting·$g·$fresh·$_dispute·${m.busy}'),
                mainAxisSize: MainAxisSize.min,
                children: [
                  _Words(
                    text: title,
                    style: ui(t, 18, weight: 600,
                        color: _error ? t.crit : t.ink),
                    // Длинный заголовок переносится — по центру, как всё
                    // на этой сцене; без этого перенос прижимался влево.
                    align: TextAlign.center,
                  ),
                  if (sub.isNotEmpty) ...[
                    const SizedBox(height: 7),
                    SizedBox(
                      width: 280,
                      child: _Words(
                        text: sub,
                        style: ui(t, 12.5, color: t.ink2),
                        align: TextAlign.center,
                      ),
                    ),
                  ],
                  if (!greeting) ...[
                    SizedBox(height: dense ? 12 : 19),
                    _actions(t, m, g: g, fresh: fresh, dense: dense),
                  ],
                ],
              ),
            ),
            // Хранилища ещё нет — ИИ-агент может провести по настройке,
            // но сперва его надо подключить: отсюда, одной кнопкой.
            if (fresh || g == Gate.noKey) ...[
              SizedBox(height: dense ? 10 : 16),
              Btn(tr('gate_ai_btn'), icon: 'ai', quiet: true, onTap: () => connectAiAgent(context)),
            ],
          ]),
        ),
      );
      }),
    );
  }
}

/// Слова, которые меняются НА МЕСТЕ.
///
/// Заголовок и подпись на воротах правятся часто и по мелочи: «ключ
/// думает» → «коснитесь ключа», «Проверяем» → «Ключ вставлен». Раньше
/// любая такая правка входила в ключ перехода и запускала полёт всего
/// экрана — движение, рассчитанное на смену экрана, играло ради одного
/// слова. Здесь слова просто проступают: коротко, без сдвига, без
/// перерисовки соседей.
class _Words extends StatelessWidget {
  final String text;
  final TextStyle style;
  final TextAlign? align;
  const _Words({required this.text, required this.style, this.align});

  @override
  Widget build(BuildContext context) {
    return AnimatedSwitcher(
      duration: const Duration(milliseconds: 190),
      // Смена размера идёт снаружи (AnimatedSize у Whoosh), поэтому
      // здесь только проявление: два слоя друг на друге дали бы скачок
      // высоты на разной длине строки.
      layoutBuilder: (cur, prev) => cur ?? const SizedBox.shrink(),
      child: Text(text, key: ValueKey(text), style: style, textAlign: align),
    );
  }
}
