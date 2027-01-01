import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/scheduler.dart';

import '../app_model.dart';
import '../models.dart';
import '../i18n.dart';
import '../theme.dart';
import '../bio.dart';
import 'detector.dart';
import 'key_stage.dart';
import 'pin_pad.dart';
import 'ui.dart';

/// Пустой виджет-сторож: держит наложение в согласии с моделью.
class TouchLayer extends StatefulWidget {
  final AppModel model;
  const TouchLayer({super.key, required this.model});

  @override
  State<TouchLayer> createState() => _TouchLayerState();
}

class _TouchLayerState extends State<TouchLayer> {
  OverlayEntry? _entry;
  final _closing = ValueNotifier(false);

  @override
  void initState() {
    super.initState();
    widget.model.addListener(_sync);
    KeyStage.instance.addListener(_sync);
    KeyStage.instance.attached = true;
  }

  @override
  void dispose() {
    widget.model.removeListener(_sync);
    KeyStage.instance.removeListener(_sync);
    KeyStage.instance.attached = false;
    _entry?.remove();
    _entry = null;
    super.dispose();
  }

  void _sync() {
    if (!mounted) return;
    // Модель зовёт слушателей и во время кадра тоже; трогать наложение в
    // это время нельзя — переносим на конец кадра.
    if (WidgetsBinding.instance.schedulerPhase ==
        SchedulerPhase.persistentCallbacks) {
      WidgetsBinding.instance.addPostFrameCallback((_) => _sync());
      return;
    }
    final stage = KeyStage.instance;
    final touch = touchWanted(widget.model);
    // Касание началось — пауза «проверяю PIN» своё отработала.
    if (touch) stage.endLinger();
    final want = stage.current != null || touch || stage.lingering;
    if (want) {
      _closing.value = false;
      if (_entry == null) {
        final entry = OverlayEntry(
            builder: (_) => TouchScene(model: widget.model, closing: _closing));
        _entry = entry;
        Overlay.of(context, rootOverlay: true).insert(entry);
      }
    } else if (_entry != null && !_closing.value) {
      // Уходим плавно: сцена гаснет, потом снимается.
      _closing.value = true;
      Timer(const Duration(milliseconds: 240), () {
        if (_closing.value && _entry != null) {
          _entry!.remove();
          _entry = null;
        }
      });
    }
  }

  @override
  Widget build(BuildContext context) => const SizedBox.shrink();
}

bool touchWanted(AppModel m) =>
    (m.awaitingTouch || m.serverTouching) &&
    !m.touchHidden &&
    m.promptPending == null &&
    KeyStage.instance.current == null &&
    m.status.gate == Gate.unlocked;

/// Сама сцена ключа: фаза PIN, пауза «проверяю», фаза касания — на одном
/// месте. Ключ сверху общий: в фазе PIN он меньше, при переходе к касанию
/// вырастает, а нумпад под ним уступает место отсчёту.
class TouchScene extends StatefulWidget {
  final AppModel model;
  final ValueListenable<bool>? closing;
  const TouchScene({super.key, required this.model, this.closing});

  @override
  State<TouchScene> createState() => _TouchSceneState();
}

class _TouchSceneState extends State<TouchScene> {
  Timer? _tick;
  /// Для какого запроса PIN уже звали Touch ID — один раз сами, дальше
  /// только по кнопке.
  PinAsk? _bioAsked;

  Future<void> _bio(PinAsk ask) async {
    final digits = await Bio.unlock(tr('bio_reason_pin'));
    if (!mounted || digits == null) return;
    if (KeyStage.instance.current == ask) {
      widget.model.bioStale = false;
      KeyStage.instance.answer(digits);
    }
  }

  @override
  void initState() {
    super.initState();
    // Отсчёт идёт секундами: четырёх кадров в секунду хватает, чтобы
    // кольцо не дёргалось, и не хватает, чтобы греть процессор.
    _tick = Timer.periodic(const Duration(milliseconds: 250), (_) {
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _tick?.cancel();
    super.dispose();
  }

  /// Чего сцена ждёт ОТ ЧЕЛОВЕКА — словарём службы.
  ///
  /// `null` — ничего: железка просто работает. Так у Рутокена, у
  /// которого нет ни площадки, ни настроенного второго фактора: звать
  /// его пальцем значило бы обещать то, чего он не умеет.
  String? _awaiting(DaemonStatus st) => switch (st.proof) {
        'touch' => 'touch',
        'channel' => 'channel',
        'totp' => 'code',
        _ => st.touch ? 'touch' : null,
      };

  /// Заголовок сцены — по тому, чего ждут, а не по породе железки.
  String _title(String? wait, DaemonStatus st) => switch (wait) {
        'touch' => tr('gate_touch'),
        'code' => tr('pin_totp'),
        'channel' => tr('confirm_now_chip'),
        _ => tr(st.isToken ? 'work_rt' : 'work_yk'),
      };

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final stage = KeyStage.instance;
    final closing = widget.closing ?? ValueNotifier(false);
    return AnimatedBuilder(
      animation: Listenable.merge([widget.model, stage, closing]),
      builder: (context, _) {
        final m = widget.model;
        final ask = stage.current;
        final phase = ask != null
            ? 'pin'
            : touchWanted(m)
                ? 'touch'
                : 'check';
        final wait = phase == 'touch' ? _awaiting(m.status) : null;
        // Touch ID — сам, один раз на запрос: человек видит системное окно
        // отпечатка поверх нашего пада; закрыл — остаются цифры и кнопка.
        if (ask != null && ask.autoBio && !m.pinLastTry && Bio.enrolled.value && _bioAsked != ask) {
          _bioAsked = ask;
          WidgetsBinding.instance.addPostFrameCallback((_) => _bio(ask));
        }
        final until = m.touchUntil;
        final left = until == null
            ? 0
            : until.difference(DateTime.now()).inSeconds.clamp(0, 9999);
        final total = m.touchSeconds <= 0 ? 1 : m.touchSeconds;

        final Widget below = switch (phase) {
          'pin' => Column(key: ValueKey('pin${ask.hashCode}'),
              mainAxisSize: MainAxisSize.min, children: [
            Text(ask!.title, style: ui(t, 18, weight: 600), textAlign: TextAlign.center),
            const SizedBox(height: 7),
            ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 320),
              child: Text(ask.sub, textAlign: TextAlign.center,
                  style: ui(t, 12.5, color: t.ink2)),
            ),
            const SizedBox(height: 16),
            if (m.bioStale) ...[
              ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 320),
                child: Text(tr('bio_stale'), textAlign: TextAlign.center,
                    style: ui(t, 11.5, color: t.warn)),
              ),
              const SizedBox(height: 10),
            ],
            PinPad(
                dense: MediaQuery.of(context).size.height < 640,
                length: ask.token ? rtPinCurMax : 6,
                minLength: ask.token ? rtPinMin : null,
                onComplete: (d) {
                  m.bioStale = false;
                  stage.answer(d);
                }),
            const SizedBox(height: 10),
            Row(mainAxisSize: MainAxisSize.min, children: [
              if (Bio.enrolled.value) ...[
                Btn(tr('bio_btn'), icon: 'touch', onTap: () => _bio(ask)),
                const SizedBox(width: 8),
              ],
              Btn(tr('cancel'), quiet: true, onTap: () => stage.answer(null)),
            ]),
          ]),
          'touch' => Column(key: const ValueKey('touch'),
              mainAxisSize: MainAxisSize.min, children: [
            Text(_title(wait, m.status), style: ui(t, 18, weight: 600)),
            const SizedBox(height: 7),
            // ЗАЧЕМ ждём: касание для того и заведено, чтобы человек
            // подтверждал именно это.
            Text(m.touchWhy, style: ui(t, 12.5, color: t.ink2)),
            if (m.touchWhat.isNotEmpty) ...[
              const SizedBox(height: 3),
              ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 320),
                child: Text(m.touchWhat,
                    textAlign: TextAlign.center, maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: mono(t, 12.5, color: t.acc)),
              ),
            ],
            const SizedBox(height: 16),
            Countdown(left: left, total: total),
            const SizedBox(height: 18),
            // Свернуть — не отменить: запрос уже ушёл и оборвётся сам.
            Btn(tr('touch_hide'), onTap: m.hideTouch),
            const SizedBox(height: 8),
            Text(tr('touch_hide_s'), style: ui(t, 11.5, color: t.ink3)),
          ]),
          _ => Column(key: const ValueKey('check'),
              mainAxisSize: MainAxisSize.min, children: [
            Text(tr('pin_checking'), style: ui(t, 18, weight: 600)),
            const SizedBox(height: 7),
            Text(tr(m.status.isToken ? 'work_rt' : 'work_yk'),
                style: ui(t, 12.5, color: t.ink2)),
          ]),
        };

        // Нажатия глушим: под сценой лежит шторка, в которую человек только
        // что жал «Сохранить»; второй запрос ушёл бы поверх первого.
        return TweenAnimationBuilder<double>(
          tween: Tween(begin: 0, end: closing.value ? 0 : 1),
          duration: const Duration(milliseconds: 220),
          curve: ease,
          builder: (context, o, child) => Opacity(opacity: o, child: child),
          child: GestureDetector(
            behavior: HitTestBehavior.opaque,
            onTap: () {},
            child: Material(
              color: t.deep.withValues(alpha: .94),
              child: Center(
                child: SingleChildScrollView(
                  child: Column(mainAxisSize: MainAxisSize.min, children: [
                    // Ключ общий для всех фаз: растёт к касанию.
                    AnimatedContainer(
                      duration: const Duration(milliseconds: 460),
                      curve: spring,
                      width: phase == 'pin' ? 96 : 150,
                      height: phase == 'pin' ? 96 : 150,
                      child: FittedBox(
                        child: Detector(
                            found: true, size: 150,
                            awaiting: wait, device: m.status.device),
                      ),
                    ),
                    SizedBox(height: phase == 'pin' ? 12 : 16),
                    AnimatedSize(
                      duration: const Duration(milliseconds: 420),
                      curve: spring,
                      child: AnimatedSwitcher(
                        duration: const Duration(milliseconds: 380),
                        switchInCurve: ease,
                        switchOutCurve: ease,
                        transitionBuilder: (child, a) => FadeTransition(
                          opacity: a,
                          child: SlideTransition(
                            position: Tween(
                                    begin: const Offset(0, .06), end: Offset.zero)
                                .animate(a),
                            child: ScaleTransition(
                                scale: Tween(begin: .96, end: 1.0).animate(a),
                                child: child),
                          ),
                        ),
                        child: below,
                      ),
                    ),
                  ]),
                ),
              ),
            ),
          ),
        );
      },
    );
  }
}

class PromptLayer extends StatefulWidget {
  final AppModel model;
  const PromptLayer({super.key, required this.model});

  @override
  State<PromptLayer> createState() => _PromptLayerState();
}

class _PromptLayerState extends State<PromptLayer> {
  int? _showingId;

  @override
  void initState() {
    super.initState();
    widget.model.addListener(_sync);
  }

  @override
  void dispose() {
    widget.model.removeListener(_sync);
    super.dispose();
  }

  void _sync() {
    if (!mounted) return;
    if (WidgetsBinding.instance.schedulerPhase ==
        SchedulerPhase.persistentCallbacks) {
      WidgetsBinding.instance.addPostFrameCallback((_) => _sync());
      return;
    }
    final p = widget.model.promptPending;
    final id = p?['id'] as int?;
    // Новый запрос и мы его ещё не показываем — открываем пин-пад.
    if (p != null && id != null && id != _showingId) {
      _showingId = id;
      _ask(id, (p['reason'] as String?) ?? '', (p['from'] as String?) ?? '');
    }
  }

  Future<void> _ask(int id, String reason, String from) async {
    // Токен? — у него PIN длиннее и переменной длины. Берём из статуса.
    final token = widget.model.status.isToken;
    final mine = from != 'agent' && from != 'other';
    final sub = mine ? reason : '${tr(from == 'agent' ? 'pin_from_ai' : 'pin_from_other')}\n$reason';
    // Последняя попытка PIN: Touch ID само не зовём (устаревшая копия
    // заперла бы ключ) и перед отправкой спрашиваем согласие.
    final last = widget.model.pinLastTry;
    var digits = await askPin(
        context, tr('crit_rec'), sub,
        token: token, autoBio: mine && !last);
    var lastTry = false;
    if (digits != null && last && mounted) {
      lastTry = await confirmLastTry(context);
      if (!lastTry) {
        digits.fillRange(0, digits.length, 0);
        digits = null;
      }
    }
    await widget.model.answerPrompt(id, digits, lastTry: lastTry);
    // Показали и ответили: следующий запрос с ЭТИМ же id уже не наш.
    // Сброс через кадр — служба снимет запрос из статуса сама.
    if (mounted && widget.model.promptPending?['id'] == id) {
      widget.model.promptPending = null;
    }
  }

  @override
  Widget build(BuildContext context) => const SizedBox.shrink();
}

/// Сторож окна «куда сохранить пасскей». Как PromptLayer, но вместо
/// пин-пада — выбор карточки сайта (и уровень для новой). Демон ждёт
/// ответа синхронно, держа WebAuthn-регистрацию.
class PlacementLayer extends StatefulWidget {
  final AppModel model;
  const PlacementLayer({super.key, required this.model});

  @override
  State<PlacementLayer> createState() => _PlacementLayerState();
}

class _PlacementLayerState extends State<PlacementLayer> {
  int? _showingId;

  @override
  void initState() {
    super.initState();
    widget.model.addListener(_sync);
  }

  @override
  void dispose() {
    widget.model.removeListener(_sync);
    super.dispose();
  }

  void _sync() {
    if (!mounted) return;
    if (WidgetsBinding.instance.schedulerPhase ==
        SchedulerPhase.persistentCallbacks) {
      WidgetsBinding.instance.addPostFrameCallback((_) => _sync());
      return;
    }
    final p = widget.model.placementPending;
    final id = p?['id'] as int?;
    if (p != null && id != null && id != _showingId) {
      _showingId = id;
      _ask(id, (p['req'] as Map<String, dynamic>?) ?? const {});
    }
  }

  Future<void> _ask(int id, Map<String, dynamic> req) async {
    final res = await showPlacementSheet(context, req);
    // Ничего не выбрал (закрыл) — отмена: регистрацию не пишем.
    if (res == null) {
      await widget.model.answerPlacement(id, cancel: true);
    } else if (res.choice != null) {
      await widget.model.answerPlacement(id, choice: res.choice);
    } else {
      await widget.model
          .answerPlacement(id, newName: res.newName, tier: res.tier);
    }
    if (mounted && widget.model.placementPending?['id'] == id) {
      widget.model.placementPending = null;
    }
  }

  @override
  Widget build(BuildContext context) => const SizedBox.shrink();
}

/// Выбор человека в окне размещения: либо существующая карточка, либо
/// новая (имя + уровень).
class PlacementChoice {
  final String? choice; // имя существующей карточки; null — новая
  final String? newName;
  final String? tier;
  const PlacementChoice.existing(this.choice)
      : newName = null, tier = null;
  const PlacementChoice.fresh(this.newName, this.tier) : choice = null;
}

/// Окно «куда сохранить пасскей»: карточки сайта + новая (имя, уровень).
Future<PlacementChoice?> showPlacementSheet(
    BuildContext context, Map<String, dynamic> req) {
  final t = Theme.of(context).extension<Tk>()!;
  final cards = (req['cards'] as List?) ?? const [];
  final rpid = (req['rpid'] as String?) ?? '';
  var newName = (req['default_name'] as String?) ?? rpid;
  var tier = 'crit'; // безопасно по умолчанию
  var mode = cards.isEmpty ? 1 : 0; // 0 — в карточку, 1 — новая
  String? pickedCard =
      cards.isNotEmpty ? (cards.first as Map)['name'] as String? : null;

  InputDecoration deco(String hint) => InputDecoration(
        hintText: hint,
        hintStyle: ui(t, 12.5, color: t.ink3),
        isDense: true,
        contentPadding:
            const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
        filled: true,
        fillColor: t.surf,
        enabledBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(9),
            borderSide: BorderSide(color: t.line)),
        focusedBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(9),
            borderSide: BorderSide(color: t.acc)),
      );

  return sheet<PlacementChoice>(
    context,
    StatefulBuilder(builder: (ctx, setSt) {
      Widget levelPicker() => Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(tr('pk_place_level'), style: ui(t, 11.5, color: t.ink3)),
              const SizedBox(height: 6),
              Row(children: [
                for (final (v, label, icon) in [
                  ('crit', tr('tier_crit'), 'touch'),
                  ('norm', tr('tier_norm'), 'unlock'),
                ])
                  Padding(
                    padding: const EdgeInsets.only(right: 8),
                    child: Btn(label, icon: icon, sm: true,
                        solid: tier == v,
                        onTap: () => setSt(() => tier = v)),
                  ),
              ]),
              const SizedBox(height: 6),
              Text(tr('pk_place_lvl_hint'),
                  style: ui(t, 10.5, color: t.ink3)),
            ],
          );

      return Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(tr('pk_place_title'), style: ui(t, 15, weight: 600)),
          const SizedBox(height: 4),
          Text('${tr('pk_place_sub')} $rpid',
              style: mono(t, 12.5, color: t.ink3)),
          const SizedBox(height: 14),
          // Существующие карточки сайта — если есть.
          if (cards.isNotEmpty) ...[
            for (final c in cards)
              () {
                final m = c as Map;
                final name = m['name'] as String? ?? '';
                final crit = m['tier'] == 'crit';
                final has = m['has_passkey'] == true;
                final on = mode == 0 && pickedCard == name;
                return Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: InkWell(
                    onTap: () => setSt(() { mode = 0; pickedCard = name; }),
                    borderRadius: BorderRadius.circular(10),
                    child: Container(
                      padding: const EdgeInsets.symmetric(
                          horizontal: 12, vertical: 10),
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(
                            color: on ? t.acc : t.lineSoft,
                            width: on ? 1.5 : 1),
                        color: on ? t.acc.withValues(alpha: .08) : null,
                      ),
                      child: Row(children: [
                        Ic(crit ? 'touch' : 'unlock', 15,
                            crit ? t.ok : t.ink3),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(name,
                                  style: ui(t, 12.5, weight: 600),
                                  overflow: TextOverflow.ellipsis),
                              Text(
                                  crit ? tr('tier_crit') : tr('tier_norm'),
                                  style: ui(t, 10.5, color: t.ink3)),
                            ],
                          ),
                        ),
                        if (has)
                          Text(tr('pk_place_has'),
                              style: ui(t, 10.5, color: t.warn)),
                      ]),
                    ),
                  ),
                );
              }(),
            const SizedBox(height: 4),
          ],
          // Новая карточка.
          InkWell(
            onTap: () => setSt(() => mode = 1),
            borderRadius: BorderRadius.circular(10),
            child: Container(
              padding:
                  const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(10),
                border: Border.all(
                    color: mode == 1 ? t.acc : t.lineSoft,
                    width: mode == 1 ? 1.5 : 1),
                color: mode == 1 ? t.acc.withValues(alpha: .08) : null,
              ),
              child: Row(children: [
                Ic('plus', 15, t.ink2),
                const SizedBox(width: 10),
                Text(tr('pk_place_new'), style: ui(t, 12.5, weight: 600)),
              ]),
            ),
          ),
          // Поля новой карточки — только когда она выбрана.
          if (mode == 1) ...[
            const SizedBox(height: 10),
            TextField(
              controller: TextEditingController(text: newName)
                ..selection =
                    TextSelection.collapsed(offset: newName.length),
              style: ui(t, 12.5),
              cursorColor: t.acc,
              decoration: deco(tr('pk_place_new_name')),
              onChanged: (v) => newName = v,
            ),
            const SizedBox(height: 12),
            levelPicker(),
          ],
          const SizedBox(height: 16),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('cancel'), quiet: true, sm: false,
                onTap: () => Navigator.of(ctx).pop()),
            const SizedBox(width: 8),
            Btn(tr('pk_place_save'), solid: true, sm: false, onTap: () {
              if (mode == 0 && pickedCard != null) {
                Navigator.of(ctx).pop(PlacementChoice.existing(pickedCard));
              } else {
                Navigator.of(ctx)
                    .pop(PlacementChoice.fresh(newName.trim(), tier));
              }
            }),
          ]),
        ],
      );
    }),
  );
}
