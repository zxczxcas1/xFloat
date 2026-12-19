// Настройки — полный набор прототипа. Правило прежнее: переключатель
// живой только там, где за ним стоит настоящая политика; остальные
// видимы, но выключены и честно говорят, чего ждут.
import 'dart:math' as math;

import 'dart:io';

import 'package:material_ui/material_ui.dart' hide Step;

import '../app_model.dart';
import '../bio.dart';
import '../daemon/agent_bin.dart';
import '../errors.dart';
import 'audit_sheet.dart';
import '../i18n.dart';
import '../models.dart';
import '../tabs.dart';
import '../platform.dart' as plat;
import '../theme.dart';
import '../version.dart';
import '../widgets/qr.dart';
import '../widgets/pin_pad.dart';
import '../widgets/ui.dart';
import 'bot_wizard.dart';
import 'look_pane.dart';
import 'setup_pane.dart';

class SetPane extends StatefulWidget {
  final AppModel model;
  final AppSettings settings;
  final bool compact;
  const SetPane(
      {super.key, required this.model, required this.settings, required this.compact});

  @override
  State<SetPane> createState() => _SetPaneState();
}

/// Страницы Настроек: ключ словаря заголовка и значок.
const _setPages = [
  ('sp_ready', 'shield'),
  ('sp_login', 'lock'),
  ('sp_proof', 'touch'),
  ('sp_key', 'key'),
  ('sp_here', 'monitor'),
  ('sp_browsers', 'globe'),
  ('sp_svc', 'gear'),
];

/// Открытая страница Настроек. Помнится на время жизни окна: вернулся
/// в Настройки — там же, где был. Снаружи её ставят переходы «открой
/// Настройки на нужном месте».
final setPanePage = ValueNotifier<int>(0);

class _SetPaneState extends State<SetPane> {
  int get _page => setPanePage.value;
  set _page(int v) => setPanePage.value = v;

  @override
  void initState() {
    super.initState();
    setPanePage.addListener(_redraw);
  }

  @override
  void dispose() {
    setPanePage.removeListener(_redraw);
    super.dispose();
  }

  void _redraw() {
    if (mounted) setState(() {});
  }

  AppModel get model => widget.model;
  AppSettings get settings => widget.settings;
  bool get compact => widget.compact;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final top = <Widget>[
        // Настройки не легли на диск — сказать об этом надо ЗДЕСЬ и
        // сразу. Иначе человек настраивает, перезапускает и находит всё
        // как было, не понимая, что произошло.
        if (settings.saveError != null) ...[
          Container(
            padding: const EdgeInsets.all(11),
            decoration: BoxDecoration(
              color: t.crit.withValues(alpha: .12),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: t.crit.withValues(alpha: .45)),
            ),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(tr('set_nosave_t'),
                  style: ui(t, 12.5, weight: 600, color: t.ink)),
              const SizedBox(height: 3),
              Text(tr('set_nosave_s'), style: ui(t, 11.5, color: t.ink2)),
              const SizedBox(height: 5),
              Text(settings.saveError!, style: mono(t, 10.5, color: t.ink3)),
            ]),
          ),
          const SizedBox(height: 12),
        ],
        Row(crossAxisAlignment: CrossAxisAlignment.end, children: [
          Text(tr('tab_set'), style: ui(t, compact ? 15 : 18, weight: 600)),
          if (!compact) ...[
            const SizedBox(width: 11),
            Flexible(
                child: Padding(
                  padding: const EdgeInsets.only(bottom: 2),
                  child: Text(tr('set_sub'), style: ui(t, 12.5, color: t.ink3),
                      overflow: TextOverflow.ellipsis),
                ),
              ),
          ],
        ]),
        const SizedBox(height: 14),

    ];
    final pages = <List<Widget>>[
      // Готовность — тот же список, что в мастере: без лишнего шага
      // «Открыть».
      [_ReadinessCard(model: model)],
      [SetGroup(tr('sp_login'), [
          // Срок простоя был прибит числом (десять минут), а он про образ
          // жизни: дома у монитора десять минут раздражают, в дороге они
          // же слишком много. Выбор — под строкой, и только когда замок
          // включён: у выключенного он ничего не значит. Срок в заголовке
          // — тоже только при включённом.
          SetRow(
              model.autolock == true
                  ? '${tr('autolock_t')} · ${model.idleMinutes < 60
                      ? '${model.idleMinutes} ${tr('minutes_short')}'
                      : '${model.idleMinutes ~/ 60} ${tr('hours_short')}'}'
                  : (model.autolock == false
                      ? '${tr('autolock_t')} · ${tr('autolock_off_w')}'
                      : tr('autolock_t')),
              tr('autolock_s'),
              flat: true,
              trailing: model.autolock == null
                  ? _asking(t)
                  : Sw(model.autolock!, (v) async {
                      await model.setAutolock(v);
                      if (context.mounted) {
                        toast(context, tr(v ? 'autolock_on' : 'autolock_off'));
                      }
                    }),
              below: model.autolock != true
                  ? null
                  : Wrap(spacing: 7, runSpacing: 7, children: [
                      for (final m in const [1, 5, 10, 30, 60, 240])
                        GestureDetector(
                          onTap: () => model.setIdleMinutes(m),
                          child: Container(
                            padding: const EdgeInsets.symmetric(
                                horizontal: 11, vertical: 6),
                            decoration: BoxDecoration(
                              color: model.idleMinutes == m
                                  ? t.accWash
                                  : t.surf3.withValues(alpha: .55),
                              borderRadius: BorderRadius.circular(999),
                              border: Border.all(color: model.idleMinutes == m
                                  ? t.accDim
                                  : t.lineSoft),
                            ),
                            child: Text(m < 60
                                ? '$m ${tr('minutes_short')}'
                                : '${m ~/ 60} ${tr('hours_short')}',
                                style: ui(t, 11.5,
                                    color: model.idleMinutes == m
                                        ? t.acc
                                        : t.ink2)),
                          ),
                        ),
                    ])),
          // Зеркало автолока: замок защёлкивается, как только ключ вынут.
          SetRow(
              tr('lockrm_t'),
              tr('lockrm_s'),
              flat: true,
              trailing: model.lockOnRemoval == null
                  ? _asking(t)
                  : Sw(model.lockOnRemoval!, (v) async {
                      await model.setLockOnRemoval(v);
                      if (context.mounted) {
                        toast(context, tr(v ? 'lockrm_on' : 'lockrm_off'));
                      }
                    })),
          // Касание — НЕ настройка, а свойство ключа: политика слота
          // задаётся при подготовке и потом не меняется. Показываем то,
          // что есть, теми же словами, что и готовность.
          if (Platform.isMacOS)
            ValueListenableBuilder<bool>(
              valueListenable: Bio.enrolled,
              builder: (context, on, _) => SetRow(
                tr('bio_t'),
                !Bio.available ? tr('bio_s_na') : on ? tr('bio_s_on') : tr('bio_s_off'),
                trailing: Bio.available
                    ? Sw(on, (v) async {
                        if (!v) {
                          await Bio.clear();
                          Bio.setOptOut(true);
                          return;
                        }
                        Bio.setOptOut(false);
                        final digits = await askPin(context, tr('bio_enroll_t'),
                            tr('bio_enroll_s'), token: model.status.isToken);
                        if (digits == null) return;
                        final r = await model.pinCheck(digits);
                        final ok = r['ok'] == true && await Bio.enroll(digits);
                        for (var i = 0; i < digits.length; i++) {
                          digits[i] = 0;
                        }
                        if (!context.mounted) return;
                        toast(context, ok ? tr('bio_on_ok') : errOf(r));
                      })
                    : null,
              ),
            ),
          // Код присутствия: второй фактор, который работает офлайн и без
          // касания. Состояние берём у службы, а не помним у себя.

      ])],
      [SetGroup(tr('sp_proof'), [
          SetRow(tr('touch_t'),
              switch ((model.status.touch, model.status.touchOn)) {
                (false, _) => tr('touch_none_s'),
                (_, true) => tr('touch_on_s'),
                (_, false) => tr('touch_off_s'),
                _ => tr('touch_unknown_s'),
              },
              flat: true),
          // Touch ID вместо ввода PIN (macOS). PIN запечатан в Secure
          // Enclave и открывается отпечатком; касание ключа остаётся.
          SetRow(
              tr('totp_t'),
              '${tr('totp_s')} · '
                  '${model.status.totp ? tr('totp_on') : tr('totp_off')}',
              flat: true,
              trailing: Btn(
                  model.status.totp ? tr('totp_again') : tr('totp_new'),
                  onTap: () => _totpSheet(context))),
          SetRow(tr('tg_t'), tr('tg_s'),
              flat: true,
              // IntrinsicWidth: колонка в trailing без него просит
              // безграничную ширину и роняет строку; заодно обе кнопки
              // выходят одной ширины — по большей подписи.
              trailing: IntrinsicWidth(
                  child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                    Btn(tr('tg_setup'), onTap: () => _telegramSheet(context)),
                    const SizedBox(height: 6),
                    Btn(tr('bw_open'),
                        onTap: () => openBotWizard(context, model)),
                  ]))),
      ])],
      [SetGroup(tr('grp_key'), [
          // Строка появляется, только когда выбор есть НА САМОМ ДЕЛЕ: в
          // портах обе породы либо рабочий ключ не тот, что воткнут.
          // Иначе это настройка ни о чём — а такие только шумят.
          Builder(builder: (context) {
            final st = model.status;
            final both = st.yubikeys > 0 && st.rutokens > 0;
            final wrong = st.isToken ? st.rutokens == 0 && st.yubikeys > 0
                                     : st.yubikeys == 0 && st.rutokens > 0;
            if (!both && !wrong) return const SizedBox.shrink();
            return SetRow(
              tr('sp_dev_t'),
              tr('sp_dev_s'),
              flat: true,
              below: _grid(compact, [
                _OptBtn('YubiKey', !st.isToken,
                    () => _switchDevice(context, 'yubikey')),
                _OptBtn(tr('sp_dev_rt_t'), st.isToken,
                    () => _switchDevice(context, 'rutoken')),
              ]),
            );
          }),
          // Какой ключ рабочий, когда их несколько. Строка нужна ровно в
          // двух случаях: их в портах больше одного либо выбор УСТАРЕЛ —
          // записан один, а в порту другой. Второе важно: именно оно
          // даёт «PIN не принят» на ровном месте.
          FutureBuilder<Map<String, dynamic>>(
            future: model.backupTargets(),
            builder: (context, snap) {
              final token = model.status.isToken;
              final cards =
                  (snap.data?[token ? 'tokens' : 'cards'] as List? ?? const [])
                      .cast<Map<String, dynamic>>();
              final want = token ? model.primaryToken : model.primaryKey;
              final stale = want.isNotEmpty &&
                  !cards.any((c) => '${c['serial']}' == want);
              if (cards.length < 2 && !stale) {
                return const SizedBox.shrink();
              }
              // Устаревший выбор назван словами: раньше строка молчала о
              // нём, хотя именно он даёт отказ PIN на ровном месте.
              return SetRow(
                tr('pk_key_t'),
                stale ? tr('pk_key_stale') : tr('pk_key_s'),
                flat: true,
                below: _grid(compact, [
                  for (final c in cards)
                    _OptBtn(
                      '${c['serial'] ?? '?'}',
                      want == '${c['serial']}',
                      () async {
                        final sn = '${c['serial'] ?? ''}';
                        final r = token
                            ? await model.setPrimaryToken(sn)
                            : await model.setPrimaryKey(sn);
                        if (!context.mounted) return;
                        toast(context, r['ok'] == true
                            ? tr('pk_key_switched')
                            : errOf(r));
                      },
                    ),
                ]),
              );
            },
          ),
          SetRow(
            tr('sp_open_t'),
            switch (model.openOnInsert) {
              true => tr('sp_open_s'),
              false => tr('sp_open_off'),
              null => tr('asking'),
            },
            flat: true,
            trailing: model.openOnInsert == null
                ? _asking(t)
                : Sw(model.openOnInsert!, model.setOpenOnInsert),
          ),
      ])],
      [SetGroup(tr('grp_here'), [
          SetRow(tr('reg_t'), tr('reg_s'),
              flat: true,
              trailing: Btn(tr('open'), onTap: () => _openRegistry(context))),
          // «Оформление» приехало сюда с рельса: тема, акцент, фон,
          // масштаб и движение — свойства этого компьютера.
          SetRow(tr('tab_look'), tr('look_sub'),
              flat: true,
              trailing: Btn(tr('open'),
                  onTap: () => openLookSheet(context, settings, compact))),
          SetRow(tr('tab_comm'), tr('cm_set_s'),
              flat: true,
              trailing: Btn(tr('open'), onTap: () => model.openTab(Tabs.comm))),
          // Уведомления включены по умолчанию: молчаливая система, не
          // сказавшая про отсутствующий резерв, хуже надоедливой. Но
          // выход должен быть, иначе от напоминаний отмахнутся.
          SetRow(
            tr('sp_rem_t'),
            switch (model.notify) {
              true => tr('sp_rem_s'),
              false => tr('sp_rem_off'),
              null => tr('asking'),
            },
            flat: true,
            trailing: model.notify == null
                ? _asking(t)
                : Sw(model.notify!, model.setNotify),
          ),
          // Что отодвинуто: сам виджет решает, показываться ли ему —
          // отложенного может не быть вовсе.
          _HiddenReminders(model: model),
      ]), const SizedBox(height: 12), _ShowWhat(settings: settings)],
      [_BrowsersPage(model: model)],
      [SetGroup(tr('grp_svc'), [
          SetRow(tr('up_t'), tr('up_s'),
              flat: true,
              trailing: Btn(tr('open'), onTap: () => _updateSheet(context))),
          SetRow(tr('au_t'), tr('au_s'),
              flat: true,
              trailing: Btn(tr('open'), onTap: () => _auditSheet(context))),
          // Обслуживание: поставить службу и расширение можно было
          // кнопкой, а снять — только из терминала.
          SetRow(tr('mnt_t'), tr('mnt_s'),
              flat: true,
              trailing: Btn(tr('open'),
                  onTap: () => _maintenanceSheet(context))),
          // Белый список клиентов сокета — механизм реальный
          // (cdhash/TeamID), не заглушка. На Linux это НЕ проверка
          // подписи, а журнал подключений: служба там по списку не
          // отказывает (см. daemon.rs::serve).
          SetRow(
              Platform.isLinux ? tr('seen_t') : tr('codesign_t'),
              Platform.isLinux ? tr('seen_s') : tr('codesign_s2'),
              flat: true,
              trailing: Btn(tr('open'), onTap: () => _trustSheet(context))),
      ]), const SizedBox(height: 16), _pending(context, tr('autofill_t'), tr('autofill_s'))],
    ];
    final page = _page.clamp(0, pages.length - 1);
    Widget nav(int i) {
      final on = i == page;
      return GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: () => setState(() => _page = i),
        child: MouseRegion(
          cursor: SystemMouseCursors.click,
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 160),
            margin: EdgeInsets.only(bottom: compact ? 0 : 4, right: compact ? 6 : 0),
            padding: EdgeInsets.symmetric(horizontal: 11, vertical: compact ? 6 : 8),
            decoration: BoxDecoration(
              color: on ? t.accWash : Colors.transparent,
              borderRadius: BorderRadius.circular(9),
              border: Border.all(color: on ? t.accDim : Colors.transparent),
            ),
            child: Text(tr(_setPages[i].$1),
                style: ui(t, 12.5, weight: on ? 600 : 400, color: on ? t.acc : t.ink2)),
          ),
        ),
      );
    }
    final content = ListView(
      padding: EdgeInsets.fromLTRB(compact ? 13 : 0, 0, compact ? 13 : 18, 26),
      children: pages[page],
    );
    return Padding(
      padding: EdgeInsets.fromLTRB(compact ? 0 : 18, 18, 0, 0),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Padding(
          padding: EdgeInsets.symmetric(horizontal: compact ? 13 : 0),
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: top),
        ),
        if (compact) ...[
          // Все страницы на виду, в две строки, — а не лентой с прокруткой,
          // где половина страниц пряталась за краем.
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 13),
            child: Wrap(runSpacing: 6, children: [for (var i = 0; i < pages.length; i++) nav(i)]),
          ),
          const SizedBox(height: 12),
          Expanded(child: content),
        ] else
          Expanded(
            child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
              SizedBox(
                width: 170,
                child: Column(crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [for (var i = 0; i < pages.length; i++) nav(i)]),
              ),
              const SizedBox(width: 16),
              Expanded(child: content),
            ]),
          ),
      ]),
    );
  }


  /// Кружок ожидания на месте переключателя: службу спросили, ответа ещё
  /// нет. Один вид для всех политик — они приезжают одним ответом.
  Widget _asking(Tk t) => SizedBox(
        width: 14, height: 14,
        child: CircularProgressIndicator(strokeWidth: 2, color: t.acc),
      );

  Widget _grid(bool compact, List<Widget> children) => GridView.count(
        crossAxisCount: compact ? 2 : 4,
        shrinkWrap: true,
        physics: const NeverScrollableScrollPhysics(),
        mainAxisSpacing: 7, crossAxisSpacing: 7,
        childAspectRatio: 2.6,
        children: children,
      );

  /// Переключатель, за которым пока нет механизма: виден, но выключен,
  /// и по клику объясняет, чего ждёт. Молча «включённый» был бы враньём.
  /// Строка про то, чего ЕЩЁ НЕТ.
  ///
  /// Переключатель отсюда убран. Он не переключался, а по нажатию
  /// показывал всплывашку с той же подписью, что уже написана рядом, —
  /// то есть выглядел работающим, им не был и на вопрос не отвечал.
  /// Блёклая строка без органа управления честнее: рассказывает, что
  /// будет, и не обещает, что этим можно воспользоваться сейчас.
  Widget _pending(BuildContext context, String title, String sub) {
    return Opacity(opacity: .55, child: SetRow(title, sub));
  }

  Future<void> _switchDevice(BuildContext context, String device) async {
    if ((model.status.isToken ? 'rutoken' : 'yubikey') == device) return;
    final t = Theme.of(context).extension<Tk>()!;
    final name = device == 'rutoken' ? tr('sp_dev_rt_t') : 'YubiKey';
    final go = await sheet<bool>(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(trs('sp_dev_ask_t', name), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 8),
      Text(tr('sp_dev_ask_s'), style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), onTap: () => Navigator.of(context).pop(false)),
        const SizedBox(width: 8),
        Btn(trs('sp_dev_go', name), solid: true,
            onTap: () => Navigator.of(context).pop(true)),
      ]),
    ]));
    if (go != true || !context.mounted) return;
    await model.setPrimaryDevice(device);
    if (context.mounted) {
      toast(context, tr(device == 'rutoken' ? 'sp_dev_rt' : 'sp_dev_yk'));
    }
  }

  /// Завести код присутствия. Два шага в одной шторке: служба выдаёт
  /// секрет, мы рисуем его картинкой, человек вводит код с телефона — и
  /// только тогда секрет ложится на борт.
  ///
  /// Секрет наружу выходит РОВНО ОДИН раз, поэтому шторка не закрывается
  /// по случайному промаху мимо неё: закрыл на середине — заводи заново.
  /// Прочитать секрет обратно нельзя ничем, в этом и смысл.
  Future<void> _totpSheet(BuildContext context) async {
    final t = Theme.of(context).extension<Tk>()!;
    // Перевыпуск поверх существующего служба спросит доказательством
    // присутствия: касанием, телефоном или старым кодом. Значит ждать
    // ответа приходится столько же, сколько человек ищет ключ.
    final made = await model.presenceTotpNew();
    if (!context.mounted) return;
    if (made['ok'] != true) {
      // «заблокировано» — верный ответ службы, но человеку он не
      // объясняет, при чём тут замок. Секрет живёт в Vault, значит
      // и завести его можно только в открытом.
      toast(context, made['state'] == 'locked'
          ? tr('totp_locked')
          : errOf(made));
      return;
    }
    final secret = made['secret'] as String? ?? '';
    final uri = made['uri'] as String? ?? '';
    final code = TextEditingController();
    await sheet(context, StatefulBuilder(builder: (context, setSheet) {
      // Картинку меряем ПО ОКНУ, а не числом. В самом узком из
      // разрешённых видов (380×460) шторке достаётся 404 точки высоты, и
      // QR в 150 уводил «Сохранить» под нижний край — кнопку, ради
      // которой всё окно и открывали. Прокрутка тут не ответ: она прячет
      // действие ровно так же. Режем картинку — она читается и меньшей,
      // это проверено чужим декодером на 150 физических пикселях.
      final sheetH = math.min(760.0, MediaQuery.of(context).size.height - 56);
      final qrSize = (sheetH - 32 - 246).clamp(100.0, 150.0);
      return Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('totp_t'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 5),
        Text(tr('totp_hint'), style: ui(t, 11.5, color: t.ink2, height: 1.35)),
        const SizedBox(height: 10),
        Center(child: Qr(uri, size: qrSize)),
        const SizedBox(height: 9),
        Text(tr('totp_secret').toUpperCase(), style: lbl(t)),
        const SizedBox(height: 4),
        // Секрет строкой — для аутентификаторов, которые не умеют читать
        // с экрана (а на одной машине с ним их большинство). Выделяемый:
        // копировать через службу нечего, секрет уже здесь.
        SelectableText(secret, style: mono(t, 12.5, spacing: .6)),
        const SizedBox(height: 8),
        Text(tr('totp_entry').toUpperCase(), style: lbl(t)),
        const SizedBox(height: 4),
        TextField(
          controller: code,
          style: mono(t, 15, spacing: 2),
          cursorColor: t.acc,
          keyboardType: TextInputType.number,
          autofocus: true,
          decoration: InputDecoration(
            hintText: '000000', hintStyle: mono(t, 15, color: t.ink3, spacing: 2),
            isDense: true,
            contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
            filled: true, fillColor: t.surf,
            enabledBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(9),
                borderSide: BorderSide(color: t.line)),
            focusedBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(9),
                borderSide: BorderSide(color: t.acc)),
          ),
        ),
        const SizedBox(height: 8),
        Text(tr('totp_warn'), style: ui(t, 11.5, color: t.ink3, height: 1.3)),
        const SizedBox(height: 10),
        Row(children: [
          const Spacer(),
          Btn(tr('cancel'), quiet: true, sm: false,
              onTap: () => Navigator.of(context).pop()),
          const SizedBox(width: 8),
          Btn(tr('save'), solid: true, sm: false, onTap: () async {
            final entered = code.text.trim();
            if (entered.isEmpty) {
              toast(context, tr('totp_need_code'));
              return;
            }
            final r = await model.presenceTotpSave(secret, entered);
            if (!context.mounted) return;
            if (r['ok'] != true) {
              // Не сошёлся — шторку НЕ закрываем: секрет показан один
              // раз, и закрыть её значит отправить человека заводить
              // всё сначала из-за опечатки в шести цифрах.
              toast(context, errOf(r));
              return;
            }
            Navigator.of(context).pop();
            toast(context, tr('totp_saved'));
          }),
        ]),
      ]);
    }));
  }

  /// Настройка второго канала: chat_id + запись с токеном + режим
  /// уведомлений + подтверждение критичных. Токен бота через приложение
  /// не ходит — только имя записи Vault.
  Future<void> _telegramSheet(BuildContext context) async {
    final t = Theme.of(context).extension<Tk>()!;
    final cur = await model.telegramConfig();
    if (!context.mounted) return;
    final chat = TextEditingController(text: cur['chat_id'] as String? ?? '');
    final rec = TextEditingController(text: cur['token_record'] as String? ?? '');
    var notify = (cur['notify'] as String?) ?? 'min';
    if (notify.isEmpty) notify = 'min';
    final families = <String>{
      for (final f in (cur['families'] as List<dynamic>? ?? const []))
        f as String
    };
    var confirm = cur['confirm_crit'] == true;
    InputDecoration deco(String h) => InputDecoration(
          hintText: h, hintStyle: ui(t, 12.5, color: t.ink3), isDense: true,
          contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
          filled: true, fillColor: t.surf,
          enabledBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.line)),
          focusedBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.acc)),
        );
    await sheet(context, StatefulBuilder(builder: (context, setSheet) {
      return Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('tg_t'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 6),
        Text(tr('tg_hint'), style: ui(t, 12.5, color: t.ink2)),
        const SizedBox(height: 12),
        Text('CHAT ID', style: lbl(t)),
        const SizedBox(height: 5),
        TextField(controller: chat, style: mono(t, 12.5), cursorColor: t.acc,
            decoration: deco('123456789')),
        const SizedBox(height: 10),
        Text(tr('tg_rec').toUpperCase(), style: lbl(t)),
        const SizedBox(height: 5),
        TextField(controller: rec, style: ui(t, 12.5), cursorColor: t.acc,
            decoration: deco('telegram-bot')),
        const SizedBox(height: 10),
        Text(tr('tg_notify').toUpperCase(), style: lbl(t)),
        const SizedBox(height: 6),
        Wrap(spacing: 7, children: [
          for (final (v, k) in const [('off', 'tg_off'), ('min', 'tg_min'), ('crit', 'tg_crit'), ('all', 'tg_all'), ('custom', 'tg_own')])
            GestureDetector(
              onTap: () => setSheet(() => notify = v),
              child: Container(
                padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 6),
                decoration: BoxDecoration(
                  color: notify == v ? t.accWash : t.surf3.withValues(alpha: .55),
                  borderRadius: BorderRadius.circular(999),
                  border: Border.all(color: notify == v ? t.accDim : t.lineSoft),
                ),
                child: Text(tr(k), style: ui(t, 11.5, color: notify == v ? t.acc : t.ink2)),
              ),
            ),
        ]),
        // Свой набор — только когда его выбрали: полтора десятка галочек
        // в глаза тому, кто их не просил, лезть не должны.
        if (notify == 'custom') ...[
          const SizedBox(height: 10),
          Text(tr('tg_fam_s'), style: ui(t, 11.5, color: t.ink3)),
          const SizedBox(height: 6),
          Wrap(spacing: 7, runSpacing: 7, children: [
            for (final f in const ['vault', 'issue', 'edit', 'tier', 'p12',
                                   'sync', 'hw', 'presence', 'servers',
                                   'playbook', 'tokens', 'trust', 'mail'])
              GestureDetector(
                onTap: () => setSheet(() =>
                    families.contains(f) ? families.remove(f) : families.add(f)),
                child: Container(
                  padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 6),
                  decoration: BoxDecoration(
                    color: families.contains(f)
                        ? t.accWash
                        : t.surf3.withValues(alpha: .55),
                    borderRadius: BorderRadius.circular(999),
                    border: Border.all(color:
                        families.contains(f) ? t.accDim : t.lineSoft),
                  ),
                  child: Text(tr('fam_$f'), style: ui(t, 11.5,
                      color: families.contains(f) ? t.acc : t.ink2)),
                ),
              ),
          ]),
        ],
        const SizedBox(height: 12),
        Row(children: [
          Expanded(child: Text(tr('tg_confirm'), style: ui(t, 12.5, color: t.ink2))),
          Sw(confirm, (v) => setSheet(() => confirm = v)),
        ]),
        const SizedBox(height: 14),
        Row(children: [
          Btn(tr('tg_test'), onTap: () async {
            // Сначала сохранить введённое: человек правит chat_id, жмёт
            // «Послать тест» — и проверялось СТАРОЕ (та же грабля уже
            // поймана в Обновлениях, см. check()).
            final saved = await model.telegramConfig(
                chatId: chat.text.trim(), tokenRecord: rec.text.trim(),
                notify: notify, families: families.toList(), confirm: confirm);
            if (!context.mounted) return;
            if (saved['ok'] != true) {
              toast(context, errOf(saved));
              return;
            }
            final r = await model.telegramTest();
            if (context.mounted) {
              toast(context, r['ok'] == true
                  ? tr('tg_sent')
                  : (errOf(r)));
            }
          }),
          const Spacer(),
          Btn(tr('cancel'), quiet: true, sm: false,
              onTap: () => Navigator.of(context).pop()),
          const SizedBox(width: 8),
          Btn(tr('save'), solid: true, sm: false, onTap: () async {
            final r = await model.telegramConfig(
                chatId: chat.text.trim(), tokenRecord: rec.text.trim(),
                notify: notify, families: families.toList(), confirm: confirm);
            if (!context.mounted) return;
            // Отказ НЕ закрывает шторку: введённое пропадало вместе с
            // ней, а ошибка всплывала над пустым местом (ревизия).
            if (r['ok'] != true) {
              toast(context, errOf(r));
              return;
            }
            Navigator.of(context).pop();
            toast(context, tr('gs_saved'));
          }),
        ]),
      ]);
    }));
  }

  /// Отпечаток коротко: целиком он в шестьдесят четыре знака и в строку
  /// не встаёт, а узнают его по первым.
  String _short(Object? h) {
    final s = h?.toString() ?? '';
    return s.length > 12 ? '${s.substring(0, 12)}…' : s;
  }

  /// Белый список клиентов сокета. Показывает режим, КОГО именно
  /// доверяем (с крестиком у каждого) и кто стучится сейчас. Строгий
  /// режим с пустым списком демон включить не даёт, последнего
  /// доверенного при включённом строгом убрать не даёт тоже — обе
  /// дороги вели в самоблокировку.
  Future<void> _trustSheet(BuildContext context) async {
    final t = Theme.of(context).extension<Tk>()!;
    // Какую строку сейчас переспрашиваем перед удалением. Подтверждение
    // живёт ВНУТРИ листа: второй лист поверх первого закрыл бы оба.
    String? askForget;
    await sheet(context, StatefulBuilder(builder: (context, setSheet) {
      return FutureBuilder<Map<String, dynamic>>(
        future: model.trust('list'),
        builder: (context, snap) {
          final d = snap.data;
          final enforce = d?['enforce'] == true;
          final allow = (d?['allow'] as Map?) ?? const {};
          final seen = (d?['seen'] as Map?) ?? const {};
          final me = (d?['me'] as Map?)?.cast<String, dynamic>();
          final myTeam = me?['team'] as String?;
          final renewed = [
            for (final x in (snap.data?['renewed'] as List? ?? const []))
              (x as Map).cast<String, dynamic>()
          ];
          final file = d?['file'] as String? ?? '';
          Future<void> act(Future<Map<String, dynamic>> call) async {
            final r = await call;
            if (context.mounted && r['ok'] != true) {
              toast(context, errOf(r));
            }
            setSheet(() {});
          }

          return Column(mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text(Platform.isLinux ? tr('seen_t') : tr('codesign_t'),
                style: ui(t, 15, weight: 600)),
            const SizedBox(height: 6),
            Text(Platform.isLinux ? tr('seen_hint') : tr('tr_hint'),
                style: ui(t, 11.5, color: t.ink2)),
            const SizedBox(height: 12),
            if (snap.connectionState != ConnectionState.done)
              Center(child: Padding(padding: const EdgeInsets.all(16),
                  child: SizedBox(width: 16, height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2, color: t.acc))))
            else ...[
              Row(children: [
                Ic(enforce ? 'lock' : 'unlock', 15, enforce ? t.ok : t.ink3),
                const SizedBox(width: 8),
                Expanded(child: Text(
                    // На Linux строгого режима нет вовсе (см. seen_hint) —
                    // «выключен» намекал, что можно включить (ревизия).
                    Platform.isLinux
                        ? tr('tr_linux')
                        : (enforce ? tr('tr_on') : tr('tr_off')),
                    style: ui(t, 12.5, color: enforce ? t.ok : t.ink2))),
              ]),
              const SizedBox(height: 12),
              // Кто в списке — поимённо. Раньше была только цифра, и
              // убрать клиента из приложения было нечем вовсе.
              Text(tr('tr_list').toUpperCase(), style: lbl(t)),
              const SizedBox(height: 6),
              if (allow.isEmpty)
                Text(tr('tr_none'), style: ui(t, 11.5, color: t.ink3))
              else
                for (final e in allow.entries)
                  _trustRow(t, e.key as String, e.value as String? ?? '',
                      asking: askForget == e.key,
                      onX: () => setSheet(() => askForget = e.key as String),
                      onCancel: () => setSheet(() => askForget = null),
                      onYes: () async {
                        askForget = null;
                        await act(model.trust('forget', cdhash: e.key as String));
                      }),
              const SizedBox(height: 10),
              // Кто стучался, но ещё не впущен — поимённо, с кнопкой на
              // каждого. Прежняя единственная кнопка «Доверять виденным»
              // впускала ВСЕХ разом: посторонний клиент, постучавшийся
              // ради пробы, попадал в список вместе со своими.
              Text(tr('tr_seen').toUpperCase(), style: lbl(t)),
              const SizedBox(height: 6),
              if (seen.keys.where((k) => !allow.containsKey(k)).isEmpty)
                Text(tr('tr_seen_none'), style: ui(t, 11.5, color: t.ink3))
              else
                for (final e in seen.entries.where(
                    (e) => !allow.containsKey(e.key)))
                  Padding(
                    padding: const EdgeInsets.only(bottom: 6),
                    child: Row(children: [
                      Expanded(
                        child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                          Text(
                              _clientTitle(
                                  e.key as String, e.value as String? ?? ''),
                              style: ui(t, 12.5,
                                  color: _clientTitle(e.key as String,
                                              e.value as String? ?? '') ==
                                          tr('cl_unknown')
                                      ? t.warn
                                      : null)),
                          Text(
                              _clientDetail(
                                  e.key as String, e.value as String? ?? ''),
                              style: mono(t, 10.5, color: t.ink3)),
                          // Незнакомую называем незнакомой и говорим, что
                          // с этим делать: соглашаться не глядя тут нельзя.
                          if (_clientTitle(e.key as String,
                                  e.value as String? ?? '') ==
                              tr('cl_unknown'))
                            Text(tr('cl_unknown_s'),
                                style: ui(t, 10.5, color: t.warn)),
                        ]),
                      ),
                      // Впускать НЕКУДА на Linux: строгого режима там нет,
                      // и служба этот список не применяет. Кнопка писала бы
                      // в файл, который никто не читает, — то есть обещала
                      // бы защиту одним нажатием и не давала её.
                      if (!Platform.isLinux) ...[
                        const SizedBox(width: 8),
                        Btn(tr('tr_seen_btn'),
                            onTap: () => act(model.trust('allow',
                                cdhash: e.key as String))),
                      ],
                    ]),
                  ),
              // Кто спрашивает прямо сейчас — это и есть приложение.
              if (me != null && me['cdhash'] != null)
                _tr2(t, tr('tr_me'),
                    '${(me['cdhash'] as String).substring(0, 12)}…'),
              const SizedBox(height: 12),
              if (!Platform.isLinux && renewed.isNotEmpty) ...[
                Container(
                  padding: const EdgeInsets.all(11),
                  decoration: BoxDecoration(
                    color: t.warn.withValues(alpha: .12),
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: t.warn.withValues(alpha: .45)),
                  ),
                  child: Column(crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                    Text(tr('tr_renew_t'), style: ui(t, 12.5, weight: 600)),
                    const SizedBox(height: 5),
                    Text(tr('tr_renew_s'), style: ui(t, 11.5, color: t.ink2)),
                    for (final r in renewed) ...[
                      const SizedBox(height: 9),
                      Text(r['label'] as String? ?? '',
                          style: mono(t, 10.5, color: t.ink2)),
                      const SizedBox(height: 2),
                      Text('${_short(r['old'])} → ${_short(r['new'])}',
                          style: mono(t, 10.5, color: t.ink3)),
                      const SizedBox(height: 6),
                      Btn(tr('tr_renew_btn'),
                          onTap: () => act(model.trust('renew',
                              oldHash: r['old'] as String?,
                              newHash: r['new'] as String?))),
                    ],
                  ]),
                ),
                const SizedBox(height: 12),
              ],
              // Доверие по подписи разработчика переживает пересборку.
              // TeamID берём у спрашивающего — искать его человеку негде.
              //
              // На Linux подписи нет вовсе (codesign::of отдаёт
              // valid: false), и запись team: не срабатывает никогда —
              // предлагать её значило бы предлагать пустое действие.
              if (!Platform.isLinux && myTeam != null && myTeam.isNotEmpty) ...[
                Text(tr('tr_team_why'), style: ui(t, 11.5, color: t.ink2)),
                const SizedBox(height: 7),
                Btn('${tr('tr_team_btn')} · $myTeam',
                    onTap: () => act(model.trust('team',
                        team: myTeam, label: tr('tr_team_row')))),
                const SizedBox(height: 12),
              ] else ...[
                // Причина у отсутствия подписи разная: на маке сборку
                // сделали здесь же (ad-hoc), а в Linux подписи кода нет
                // в самой системе. Один текст на оба случая врал бы про
                // один из них.
                Text(Platform.isLinux ? tr('tr_adhoc_linux') : tr('tr_adhoc'),
                    style: ui(t, 11.5, color: t.warn)),
                const SizedBox(height: 12),
              ],
              if (!Platform.isLinux)
                Row(children: [
                  if (enforce)
                    Btn(tr('tr_disable'), danger: true,
                        onTap: () => act(model.trust('off')))
                  else
                    Btn(tr('tr_enable'), solid: true,
                        onTap: () => act(model.trust('enforce'))),
                ]),
              // Аварийный выход: если строгий режим отрезал всех, файл
              // удаляется руками. Кнопка открывает его в Finder — не
              // отправляем искать по каталогам.
              if (enforce && file.isNotEmpty) ...[
                const SizedBox(height: 12),
                Text(tr('tr_escape'), style: ui(t, 11.5, color: t.ink3)),
                const SizedBox(height: 6),
                Align(
                  alignment: Alignment.centerLeft,
                  child: Btn(tr('tr_escape_btn'),
                      onTap: () => plat.revealFile(file)),
                ),
              ],
            ],
            const SizedBox(height: 12),
            Row(mainAxisAlignment: MainAxisAlignment.end, children: [
              Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
            ]),
          ]);
        },
      );
    }));
  }

  /// Человеческое имя клиента.
  ///
  /// В списке стояли служебные обозначения — `com.code-nox.secretsYubikey`,
  /// `agent-0000000000000000` — и хеш. Человеку по ним не понять ни что
  /// это за программа, ни впускать ли её. Свои называем прямо, чужие
  /// честно называем незнакомыми: это и есть повод не впускать.
  static String _clientTitle(String key, String label) {
    if (key.startsWith('team:')) return tr('tr_team_row');
    if (label.startsWith('agent-')) return tr('cl_agent');
    // Помощник (мост браузера и сервер ИИ) подписан своим именем
    // com.code-nox.xfloat.agent — это не окно, и называть его окном
    // значило путать человека, кого он впускает.
    if (label.contains('xfloat.agent')) return tr('cl_helper');
    if (label.contains('secretsYubikey') || label.contains('xfloat')) {
      return tr('cl_app');
    }
    if (label.contains('nmhost') || label.contains('bridge')) {
      return tr('cl_bridge');
    }
    return tr('cl_unknown');
  }

  /// Вторая строка: чем программа представилась и её отпечаток. Нужна
  /// тому, кто хочет проверить, а не просто прочитать.
  static String _clientDetail(String key, String label) {
    if (key.startsWith('team:')) return key.substring(5);
    final short = '${key.substring(0, key.length.clamp(0, 16))}…';
    return label.isEmpty ? short : '$label · $short';
  }

  Widget _trustRow(Tk t, String key, String label,
      {required bool asking,
      required VoidCallback onX,
      required VoidCallback onCancel,
      required VoidCallback onYes}) {
    final team = key.startsWith('team:');
    return Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: Row(children: [
        Ic(team ? 'shield' : 'check', 13, team ? t.acc : t.ink3),
        const SizedBox(width: 8),
        Expanded(
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(asking ? tr('tr_forget') : _clientTitle(key, label),
                style: ui(t, 12.5, color: asking ? t.warn : null)),
            Text(_clientDetail(key, label),
                style: mono(t, 10.5, color: t.ink3)),
          ]),
        ),
        if (asking) ...[
          Btn(tr('cancel'), quiet: true, onTap: onCancel),
          const SizedBox(width: 6),
          Btn(tr('delete'), danger: true, onTap: onYes),
        ] else
          GestureDetector(
            onTap: onX,
            child: Padding(padding: const EdgeInsets.all(5), child: Ic('x', 12, t.ink3)),
          ),
      ]),
    );
  }

  Widget _tr2(Tk t, String k, String v) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 3),
        child: Row(children: [
          Text(k, style: ui(t, 12.5, color: t.ink3)),
          const Spacer(),
          Text(v, style: mono(t, 12.5)),
        ]),
      );

  /// Журнал аудита: последние события — что, когда, какому клиенту.
  /// Обновления: что стоит, что вышло, что изменилось.
  ///
  /// Молча подменить работающее приложение мы не можем — обновление
  /// меняет подпись кода, и свежая сборка вылетит из белого списка. Тут
  /// поэтому не «Обновить», а «Что нового»: решение за человеком.
  Future<void> _updateSheet(BuildContext context) async {
    final t = Theme.of(context).extension<Tk>()!;
    final first = await model.updateState();
    if (!context.mounted) return;
    var u = (first['update'] as Map?)?.cast<String, dynamic>() ?? {};
    final repo = TextEditingController(text: u['repo'] as String? ?? '');
    final rec = TextEditingController(text: u['token_record'] as String? ?? '');
    var busy = false;
    // Пусто — не ставим прямо сейчас. Иначе тут подпись текущего шага:
    // скачивание и установка идут минутами, и молчащая кнопка за это
    // время успевает напугать.
    var stage = '';
    String? err;
    InputDecoration deco(String h) => InputDecoration(
          hintText: h, hintStyle: ui(t, 12.5, color: t.ink3), isDense: true,
          contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
          filled: true, fillColor: t.surf,
          enabledBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.line)),
          focusedBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.acc)),
        );
    var tokenBusy = false;
    await sheet(context, StatefulBuilder(builder: (context, setSheet) {
      // Спросить сервер: адрес и запись с токеном сперва сохраняем, иначе
      // человек правит поля, жмёт «Проверить» и не понимает, почему
      // проверилось старым.
      Future<void> check() async {
        setSheet(() { busy = true; err = null; });
        await model.updateConfig(
            repo: repo.text.trim(), tokenRecord: rec.text.trim());
        final r = await model.updateCheck();
        setSheet(() {
          busy = false;
          if (r['ok'] == true) {
            u = (r['update'] as Map?)?.cast<String, dynamic>() ?? u;
          } else {
            err = errOf(r);
          }
        });
      }

      // Скачать и поставить. Роли разведены нарочно: качает служба —
      // токен к приватному репозиторию есть только у неё, — а ставит
      // система по своему запросу пароля. Наше дело тут маленькое:
      // провести человека по шагам и честно сказать, где встали.
      Future<void> install() async {
        setSheet(() { stage = tr('up_getting'); err = null; });
        final d = await model.updateDownload();
        if (!context.mounted) return;
        if (d['ok'] != true) {
          setSheet(() { stage = ''; err = errOf(d); });
          return;
        }
        setSheet(() => stage = tr('up_inst'));
        final why = await plat.installPackage(
            d['path'] as String? ?? '', d['fmt'] as String? ?? '');
        if (!context.mounted) return;
        if (why != null) {
          setSheet(() { stage = ''; err = why; });
          return;
        }
        // Поставилось. Перечитываем состояние, и оно само покажет
        // главное: пакет на диске новее запущенной службы, нужен
        // перезапуск. Объявлять успех и молчать про это нельзя —
        // работал бы прежний код.
        final fresh = await model.updateState();
        if (!context.mounted) return;
        setSheet(() {
          stage = '';
          u = (fresh['update'] as Map?)?.cast<String, dynamic>() ?? u;
        });
        toast(context, tr('up_ok'));
      }

      Future<void> tweak({bool? auto, bool skip = false}) async {
        final r = await model.updateConfig(auto: auto, skip: skip);
        setSheet(() {
          if (r['ok'] == true) {
            u = (r['update'] as Map?)?.cast<String, dynamic>() ?? u;
          }
        });
      }

      final cur = u['current'] as String? ?? '—';
      final tag = (u['tag'] as String?)?.replaceFirst(RegExp('^v'), '');
      final notes = u['notes'] as String? ?? '';
      final url = u['url'] as String? ?? '';
      final asset = u['asset'] as String?;
      final pkgV = u['pkg_version'] as String? ?? '';
      final extV = u['ext'] as String? ?? '';
      // Пакет на диске разошёлся с запущенной службой — значит поставили
      // и не перезапустили. Показать это важнее, чем спрятать: иначе
      // человек уверен, что обновился, а в памяти прежний код.
      final stale = pkgV.isNotEmpty && pkgV != cur;
      final winOld = cur != '—' && appVersion != cur;

      return Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('up_t'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 10),
        // Три версии врозь, а не одна общая: они РАСХОДЯТСЯ. Служба
        // переживает перезапуск окна, а расширение обновляет браузер
        // сам — и расхождение тут говорит больше, чем любая из цифр.
        Text(tr('up_vers'), style: lbl(t)),
        const SizedBox(height: 4),
        _tr2(t, tr('up_v_app'), appVersion),
        _tr2(t, tr('up_v_agent'), cur),
        _tr2(t, tr('up_v_ext'), extV.isEmpty ? tr('up_ext_none') : extV),
        // Про старое окно говорим ПЕРВЫМ и цветом тревоги: пока оно не
        // перезапущено, всему остальному в этом окне верить нельзя.
        if (winOld) ...[
          const SizedBox(height: 8),
          Text(tr('up_win_old'), style: ui(t, 11.5, color: t.warn)),
          const SizedBox(height: 7),
          Align(
            alignment: Alignment.centerLeft,
            child: Btn(tr('up_restart'), icon: 'rotate', solid: true,
                onTap: plat.restartAfterUpdate),
          ),
        ],
        if (stale) ...[
          _tr2(t, tr('up_v_pkg'), pkgV),
          const SizedBox(height: 6),
          Text(tr('up_need_restart'), style: ui(t, 11.5, color: t.warn)),
          const SizedBox(height: 7),
          Align(
            alignment: Alignment.centerLeft,
            child: Btn(tr('up_restart'), icon: 'rotate', solid: true,
                onTap: plat.restartAfterUpdate),
          ),
        ],
        const Divider(height: 22),
        if (tag != null)
          _tr2(t, tr('up_new'), tag)
        else if (u['checked'] == 0)
          Text(tr('up_never'), style: ui(t, 12.5, color: t.ink3))
        else
          Row(children: [
            Ic('check', 14, t.ok),
            const SizedBox(width: 8),
            Text(tr('up_latest'), style: ui(t, 12.5, color: t.ok)),
          ]),
        if (err != null) ...[
          const SizedBox(height: 8),
          Text(err!, style: ui(t, 11.5, color: t.crit)),
        ],
        if (notes.isNotEmpty) ...[
          const SizedBox(height: 12),
          Text(tr('up_notes'), style: lbl(t)),
          const SizedBox(height: 6),
          ConstrainedBox(
            constraints: const BoxConstraints(maxHeight: 190),
            child: SingleChildScrollView(
              child: Container(
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: t.surf,
                  borderRadius: BorderRadius.circular(9),
                  border: Border.all(color: t.line),
                ),
                child: Text(notes, style: ui(t, 11.5, color: t.ink2)),
              ),
            ),
          ),
          const SizedBox(height: 8),
          // Причина, по которой не обновляем сами, на платформах РАЗНАЯ.
          // Про подпись — маковая правда; на Linux подписи нет, зато есть
          // менеджер пакетов, и настоящая причина в нём.
          Text(Platform.isLinux ? tr('up_manual_linux')
                  : Platform.isWindows ? tr('up_manual_win') : tr('up_manual'),
              style: ui(t, 11.5, color: t.ink3)),
        ],
        const SizedBox(height: 12),
        Wrap(spacing: 7, runSpacing: 7, children: [
          Btn(busy ? tr('up_checking') : tr('rc_go'),
              onTap: busy || stage.isNotEmpty ? null : check),
          // Кнопки нет, когда в релизе нет файла ровно под наш пакет:
          // обещать установку, которой не будет, хуже, чем не обещать.
          if (asset != null)
            Btn(stage.isEmpty ? tr('up_get') : stage,
                icon: 'cloud', solid: true,
                onTap: stage.isEmpty ? install : null),
          if (url.isNotEmpty)
            Btn(tr('up_page'), onTap: () => plat.openUrl(url)),
          if (tag != null)
            Btn(tr('up_skip'), quiet: true, onTap: () => tweak(skip: true)),
        ]),
        const SizedBox(height: 12),
        Text(tr('up_repo'), style: lbl(t)),
        const SizedBox(height: 5),
        TextField(controller: repo, style: mono(t, 12.5), cursorColor: t.acc,
            decoration: deco('https://git.example.com/you/xFloat')),
        const SizedBox(height: 10),
        Text(tr('up_tok'), style: lbl(t)),
        const SizedBox(height: 5),
        TextField(controller: rec, style: ui(t, 12.5), cursorColor: t.acc,
            decoration: deco('update-token')),
        const SizedBox(height: 7),
        // Токен спрашивает служба своим окном и сама кладёт в Vault.
        // Заводить запись руками посреди настройки — лишний поход в
        // другой раздел, да ещё и с секретом в поле окна.
        //
        // И она же проверяет его ПО ЖИВОМУ серверу. У токенов Gitea есть
        // области, и токен, которым отлично ходит git, к API может не
        // иметь доступа вовсе — сервер тогда отвечает «нет такого
        // репозитория», и человек ищет опечатку в адресе вместо прав.
        Align(
          alignment: Alignment.centerLeft,
          child: Btn(tokenBusy ? tr('gs_tok_wait') : tr('gs_tok_enter'),
              icon: 'key',
              onTap: tokenBusy ? null : () async {
                setSheet(() { tokenBusy = true; err = null; });
                final r = await model.updateToken(repo.text.trim(),
                    rec.text.trim().isEmpty ? 'update-bot' : rec.text.trim());
                if (!context.mounted) return;
                setSheet(() {
                  tokenBusy = false;
                  if (r['ok'] == true) {
                    rec.text = r['record'] as String? ?? rec.text;
                  } else {
                    err = errOf(r);
                  }
                });
                if (r['ok'] == true && context.mounted) {
                  toast(context, tr('gs_tok_ok'));
                }
              }),
        ),
        const SizedBox(height: 12),
        // Выключатель отдельно от кнопки «не предлагать эту версию»:
        // «не проверять вовсе» — совсем другое решение.
        Row(children: [
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(tr('up_auto'), style: ui(t, 12.5, weight: 600)),
              const SizedBox(height: 2),
              Text(tr('up_auto_s'), style: ui(t, 11.5, color: t.ink3)),
            ]),
          ),
          const SizedBox(width: 10),
          Sw(u['auto'] == true, (v) => tweak(auto: v)),
        ]),
        const SizedBox(height: 12),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
        ]),
      ]);
    }));
    repo.dispose();
    rec.dispose();
  }

  /// Обслуживание: проверки и снятие поставленного.
  Future<void> _maintenanceSheet(BuildContext context) async {
    final t = Theme.of(context).extension<Tk>()!;
    var out = '';
    var busy = false;
    String? confirm; // какое снятие переспрашиваем прямо сейчас
    await sheet(context, StatefulBuilder(builder: (context, setSheet) {
      Future<void> run(List<String> argv) async {
        setSheet(() {
          busy = true;
          out = '';
          confirm = null;
        });
        final r = await AgentBin.run(argv, patience: const Duration(seconds: 90));
        setSheet(() {
          busy = false;
          out = r.out.trim().isEmpty ? r.problem : r.out.trim();
        });
      }

      Widget removal(String key, String labelKey, List<String> argv) =>
          confirm == key
              ? Row(mainAxisSize: MainAxisSize.min, children: [
                  Text(tr('mnt_sure'), style: ui(t, 12.5, color: t.warn)),
                  const SizedBox(width: 8),
                  Btn(tr('cancel'), quiet: true,
                      onTap: () => setSheet(() => confirm = null)),
                  const SizedBox(width: 6),
                  Btn(tr('mnt_yes'), danger: true, onTap: () => run(argv)),
                ])
              : Btn(tr(labelKey), onTap: () => setSheet(() => confirm = key));

      return Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('mnt_t'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 6),
        Text(tr('mnt_hint'), style: ui(t, 11.5, color: t.ink2)),
        const SizedBox(height: 12),
        Wrap(spacing: 7, runSpacing: 7, children: [
          Btn(tr('mnt_selftest'), onTap: busy ? null : () => run(['selftest'])),
          Btn(tr('mnt_doctor'), onTap: busy ? null : () => run(['doctor'])),
          Btn(tr('mnt_probe'), onTap: busy ? null : () => run(['probe'])),
        ]),
        const SizedBox(height: 12),
        Text(tr('mnt_remove').toUpperCase(), style: lbl(t)),
        const SizedBox(height: 6),
        Wrap(spacing: 7, runSpacing: 7, children: [
          removal('daemon', 'mnt_undaemon', ['uninstall-daemon']),
          removal('browser', 'mnt_unbrowser', ['uninstall-browser']),
        ]),
        if (Platform.isLinux) ...[
          const SizedBox(height: 10),
          Text(tr('mnt_unpkg_h'), style: ui(t, 12.5, color: t.ink2)),
          const SizedBox(height: 6),
          Row(children: [
            Expanded(
              child: Container(
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
                decoration: BoxDecoration(
                  color: t.surf2,
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: t.lineSoft),
                ),
                child: Text(_pkgRemoveCmd(), style: mono(t, 11.5, color: t.ink)),
              ),
            ),
            const SizedBox(width: 7),
            Btn(tr('copy'), sm: true, onTap: () async {
              final ok = await plat.copyText(_pkgRemoveCmd());
              if (context.mounted) {
                toast(context, ok ? tr('copied') : tr('login_copy_fail'));
              }
            }),
          ]),
        ],
        if (busy || out.isNotEmpty) ...[
          const SizedBox(height: 12),
          ConstrainedBox(
            constraints: const BoxConstraints(maxHeight: 190),
            child: SingleChildScrollView(
              child: Container(
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: t.surf,
                  borderRadius: BorderRadius.circular(9),
                  border: Border.all(color: t.line),
                ),
                child: Text(busy ? tr('mnt_busy') : out,
                    style: mono(t, 10.5, color: t.ink2)),
              ),
            ),
          ),
        ],
        const SizedBox(height: 12),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
        ]),
      ]);
    }));
  }

  Future<void> _auditSheet(BuildContext context) => auditSheet(context, model);

  /// Команда, которой пакет снимается на этой системе.
  ///
  /// Определяем по менеджеру, а не по названию дистрибутива: производных
  /// у каждого по десятку, и угадывать их — заведомо проигранная игра.
  String _pkgRemoveCmd() {
    if (File('/usr/bin/dnf').existsSync()) return 'sudo dnf remove xfloat';
    if (File('/usr/bin/apt').existsSync()) return 'sudo apt remove xfloat';
    if (File('/usr/bin/zypper').existsSync()) return 'sudo zypper rm xfloat';
    if (File('/usr/bin/pacman').existsSync()) return 'sudo pacman -R xfloat';
    return 'sudo rpm -e xfloat';
  }

  // ── реестр «чем открывать»: выбор кликом, скрытие строк ──
  // Установленность — настоящая проверка по диску (models.regInstalled).
  // Выбор и выключенные строки живут в настройках; лаунчер их уважает.

  Future<void> _openRegistry(BuildContext context) async {
    final t = Theme.of(context).extension<Tk>()!;
    // В каком терминале пойдут плейбуки — спрашиваем ДО открытия листа:
    // проверка лезет на диск, а внутри build это делать нечем.
    final pbTerm = await plat.playbookTerminal();
    if (!context.mounted) return;
    await sheet(
      context,
      StatefulBuilder(builder: (context, refresh) {
        return SingleChildScrollView(
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch,
              mainAxisSize: MainAxisSize.min,
              children: [
            Text(tr('reg_t'), style: ui(t, 15, weight: 600)),
            const SizedBox(height: 7),
            Text(tr('reg_hint'), style: ui(t, 12.5, color: t.ink2)),
            const SizedBox(height: 12),
            for (final (icon, nameKey, _) in regRows)
              _regRow(context, t, refresh, icon, nameKey, pbTerm),
            const SizedBox(height: 12),
            Row(mainAxisAlignment: MainAxisAlignment.end, children: [
              Btn(tr('close'), sm: false,
                  onTap: () => Navigator.of(context).pop()),
            ]),
          ]),
        );
      }),
    );
  }

  Widget _regRow(BuildContext context, Tk t, StateSetter refresh,
      String icon, String nameKey, String? pbTerm) {
    // Подписи документов лаунчер пока не умеет — строка честно ждёт,
    // а не притворяется настройкой.
    final waiting = icon == 'doc';
    final off = regOff.contains(icon);
    final effective = regEffective(icon);
    final apps = regChain(icon);
    final extra = regExtra[icon] ?? const [];
    return Opacity(
      opacity: waiting ? .55 : 1,
      child: Container(
        padding: const EdgeInsets.symmetric(vertical: 8),
        decoration:
            BoxDecoration(border: Border(top: BorderSide(color: t.lineSoft))),
        child: Row(children: [
          Container(
            width: 28, height: 28,
            decoration: BoxDecoration(
              color: t.accWash,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: t.accDim),
            ),
            child: Center(child: Ic(icon, 17, t.acc)),
          ),
          const SizedBox(width: 9),
          SizedBox(width: 96, child: Text(tr(nameKey), style: ui(t, 12.5))),
          const SizedBox(width: 5),
          Expanded(
            child: Opacity(
              opacity: off ? .45 : 1,
              child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Wrap(spacing: 5, runSpacing: 5, children: [
                      for (final app in apps)
                        _regChip(context, t, refresh, icon, app,
                            active: !off && app == effective, waiting: waiting,
                            custom: extra.contains(app)),
                      if (!waiting) _regAddChip(context, t, refresh, icon),
                    ]),
                    // Честная сноска про плейбуки: им нужно ВЫПОЛНИТЬ
                    // команду, а флаг для этого у каждого терминала свой,
                    // и незнакомому мы её передать не сможем. Раньше это
                    // знание жило только в коде — человек выбирал терминал
                    // и не понимал, почему плейбуки перестали открываться.
                    if (icon == 'term' && !off && pbTerm != null) ...[
                      const SizedBox(height: 5),
                      Text(trs('reg_pb_term', pbTerm),
                          style: ui(t, 10.5, color: t.ink3)),
                    ],
                  ]),
            ),
          ),
          if (!waiting) ...[
            const SizedBox(width: 7),
            Tooltip(
              message: tr('reg_show'),
              child: Sw(!off, (v) {
                if (v) {
                  regOff.remove(icon);
                } else {
                  regOff.add(icon);
                }
                settings.save();
                refresh(() {});
              }),
            ),
          ],
        ]),
      ),
    );
  }

  Widget _regChip(BuildContext context, Tk t, StateSetter refresh,
      String row, String app,
      {required bool active, required bool waiting, bool custom = false}) {
    final installed = regInstalled(app);
    return GestureDetector(
      onTap: waiting
          ? null
          : () {
              if (!installed) {
                toast(context, '$app — ${tr('reg_missing')}');
                return;
              }
              regChoice[row] = app;
              regOff.remove(row);
              settings.save();
              refresh(() {});
            },
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
        decoration: BoxDecoration(
          color: active ? t.accWash : t.surf3.withValues(alpha: .6),
          borderRadius: BorderRadius.circular(6),
          border: Border.all(color: active ? t.acc : t.lineSoft),
        ),
        child: Row(mainAxisSize: MainAxisSize.min, children: [
          Text(app,
              style: ui(t, 11.5,
                      weight: active ? 600 : 400,
                      color: active ? t.acc : (installed ? t.ink2 : t.ink3))
                  .copyWith(
                decoration: installed ? null : TextDecoration.lineThrough,
              )),
          // Добавленное вручную удаляется тут же; встроенный набор — нет.
          if (custom) ...[
            const SizedBox(width: 5),
            GestureDetector(
              onTap: () {
                regExtra[row]?.remove(app);
                if (regChoice[row] == app) regChoice.remove(row);
                settings.save();
                refresh(() {});
              },
              child: Ic('x', 9, t.ink3),
            ),
          ],
        ]),
      ),
    );
  }

  Widget _regAddChip(
      BuildContext context, Tk t, StateSetter refresh, String row) {
    return GestureDetector(
      onTap: () async {
        final ctrl = TextEditingController();
        final all = plat.installedApps()
            .where((a) => !regChain(row).contains(a))
            .toList();
        final name = await sheet<String>(
          context,
          StatefulBuilder(builder: (context, setSheet) {
            final q = ctrl.text.trim().toLowerCase();
            final shown = q.isEmpty
                ? all
                : [for (final a in all) if (a.toLowerCase().contains(q)) a];
            return Column(mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
              Text(tr('reg_add_t'), style: ui(t, 15, weight: 600)),
              const SizedBox(height: 7),
              Text(tr('reg_add_s'), style: ui(t, 12.5, color: t.ink2)),
              const SizedBox(height: 12),
              TextField(
                controller: ctrl, autofocus: true,
                style: ui(t, 12.5), cursorColor: t.acc,
                onChanged: (_) => setSheet(() {}),
                // Enter добавляет впечатанное — запасной ход для того,
                // чего в списке нет (ещё не установлено).
                onSubmitted: (v) => Navigator.of(context).pop(v),
                decoration: InputDecoration(
                  hintText: tr('reg_add_hint'),
                  hintStyle: ui(t, 12.5, color: t.ink3),
                  isDense: true, filled: true, fillColor: t.surf,
                  contentPadding:
                      const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
                  enabledBorder: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(9),
                      borderSide: BorderSide(color: t.line)),
                  focusedBorder: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(9),
                      borderSide: BorderSide(color: t.acc)),
                ),
              ),
              const SizedBox(height: 8),
              // Список ограничен по высоте: приложений бывают сотни, а
              // шторка не должна выталкивать кнопки за экран.
              ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 260),
                child: shown.isEmpty
                    ? Padding(
                        padding: const EdgeInsets.all(12),
                        child: Text(tr('reg_add_none'),
                            style: ui(t, 12.5, color: t.ink3)))
                    : ListView.builder(
                        shrinkWrap: true,
                        itemCount: shown.length,
                        itemBuilder: (context, i) => InkWell(
                          onTap: () => Navigator.of(context).pop(shown[i]),
                          borderRadius: BorderRadius.circular(7),
                          child: Padding(
                            padding: const EdgeInsets.symmetric(
                                horizontal: 8, vertical: 7),
                            child: Text(shown[i], style: ui(t, 12.5)),
                          ),
                        ),
                      ),
              ),
              const SizedBox(height: 12),
              Row(mainAxisAlignment: MainAxisAlignment.end, children: [
                Btn(tr('cancel'), quiet: true, sm: false,
                    onTap: () => Navigator.of(context).pop()),
                if (ctrl.text.trim().isNotEmpty &&
                    !shown.contains(ctrl.text.trim())) ...[
                  const SizedBox(width: 8),
                  Btn(trs('reg_add_typed', ctrl.text.trim()), solid: true,
                      sm: false,
                      onTap: () => Navigator.of(context).pop(ctrl.text)),
                ],
              ]),
            ]);
          }),
        );
        final app = name?.trim() ?? '';
        if (app.isEmpty) return;
        if (regChain(row).contains(app)) return;
        (regExtra[row] ??= []).add(app);
        // Выбранное из списка сразу делаем рабочим: за этим и добавляли.
        if (regInstalled(app)) regChoice[row] = app;
        settings.save();
        refresh(() {});
      },
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(6),
          border: Border.all(color: t.lineSoft),
        ),
        child: Ic('plus', 11, t.ink3),
      ),
    );
  }
}

/// Готовность рабочего места в Настройках: коротко — сколько осталось,
/// и кнопка в тот же мастер. Считается при открытии вкладки, потому что
/// состояние меняется снаружи (браузер закрыли, ключ вынули).
/// Страница «Браузеры»: строки готовности `browser_*` — ВСЕ, и готовые
/// тоже: здесь смотрят, что где стоит, а не только что сломано. Строка та
/// же, что в «Готовности», с теми же кнопками («Подключить», «Поставить»,
/// «Обновить расширение») и «Не использую».
class _BrowsersPage extends StatefulWidget {
  final AppModel model;
  const _BrowsersPage({required this.model});

  @override
  State<_BrowsersPage> createState() => _BrowsersPageState();
}

class _BrowsersPageState extends State<_BrowsersPage> {
  final _setup = SetupModel();

  @override
  void initState() {
    super.initState();
    _setup.refresh();
  }

  @override
  void dispose() {
    _setup.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return ListenableBuilder(
      listenable: _setup,
      builder: (context, _) {
        final head = Padding(
          padding: const EdgeInsets.only(bottom: 10),
          child: Text(tr('br_sub'), style: ui(t, 11.5, color: t.ink3)),
        );
        if (_setup.loading || _setup.failure != null) {
          return Column(crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [head, ReadinessList(_setup, widget.model)]);
        }
        final all = [for (final s in _setup.steps) if (s.id.startsWith('browser')) s];
        // Сперва то, с чем есть дело, потом работающие, скрытые — в конце.
        int rank(Step s) => _setup.isOff(s) ? 2 : s.done ? 1 : 0;
        final list = [...all]..sort((a, b) => rank(a).compareTo(rank(b)));
        return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          head,
          Container(
            decoration: BoxDecoration(
              color: t.surf2.withValues(alpha: .55),
              borderRadius: BorderRadius.circular(11),
              border: Border.all(color: t.lineSoft),
            ),
            child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              for (var i = 0; i < list.length; i++) ...[
                if (i > 0) Container(height: 1, color: t.lineSoft),
                StepCard(list[i], _setup, widget.model, key: ValueKey(list[i].id)),
              ],
            ]),
          ),
          const SizedBox(height: 12),
          Row(mainAxisAlignment: MainAxisAlignment.center, children: [
            Btn(tr('rd_recheck2'), icon: 'rotate', onTap: _setup.refresh),
          ]),
        ]);
      },
    );
  }
}

class _ReadinessCard extends StatefulWidget {
  final AppModel model;
  const _ReadinessCard({required this.model});

  @override
  State<_ReadinessCard> createState() => _ReadinessCardState();
}

class _ReadinessCardState extends State<_ReadinessCard> {
  final _setup = SetupModel();

  @override
  void initState() {
    super.initState();
    _setup.refresh();
  }

  @override
  void dispose() {
    _setup.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return ListenableBuilder(
      listenable: _setup,
      builder: (context, _) {
        // Страница «Готовность»: сам список, а не карточка с кнопкой
        // «Открыть» — лишний шаг до того же списка (п. 18а).
        final card = ReadinessList(_setup, widget.model);
        final warn = _onlyPhone(widget.model.status);
        if (!warn) return card;
        return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          card,
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Container(
              padding: const EdgeInsets.fromLTRB(12, 10, 12, 11),
              decoration: BoxDecoration(
                color: t.crit.withValues(alpha: .12),
                borderRadius: BorderRadius.circular(11),
                border: Border.all(color: t.crit.withValues(alpha: .5)),
              ),
              child: Column(crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                Text(tr('pres_one_t'),
                    style: ui(t, 12.5, weight: 600, color: t.crit)),
                const SizedBox(height: 4),
                Text(tr('pres_one_s'), style: ui(t, 11.5, color: t.ink2)),
              ]),
            ),
          ),
        ]);
      },
    );
  }

  bool _onlyPhone(DaemonStatus st) {
    if (st.proof.isEmpty || _setup.loading) return false;
    final phoneOnly = (st.secondChannel || st.totp) && !(st.touch && st.touchOn == true);
    if (!phoneOnly) return false;
    final backup = _setup.steps.where((s) => s.id == 'backup');
    return backup.isEmpty || !backup.first.done;
  }
}

class _OptBtn extends StatelessWidget {
  final String label;
  final bool active;
  final VoidCallback onTap;
  const _OptBtn(this.label, this.active, this.onTap);

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return GestureDetector(
      onTap: onTap,
      child: AnimatedContainer(
        duration: const Duration(milliseconds: 180),
        alignment: Alignment.center,
        decoration: BoxDecoration(
          color: active ? t.accWash : t.surf2.withValues(alpha: .7),
          borderRadius: BorderRadius.circular(11),
          border: Border.all(color: active ? t.acc : t.lineSoft),
        ),
        child: Text(label,
            style: ui(t, 12.5, weight: 600, color: active ? t.acc : t.ink2)),
      ),
    );
  }
}

/// Отложенные и убранные напоминания: список с датой возврата и кнопкой
/// «показать сейчас» у каждого. Плюс «вернуть все» — когда передумал
/// разом. Пусто — строка не занимает места.
class _HiddenReminders extends StatefulWidget {
  final AppModel model;
  const _HiddenReminders({required this.model});

  @override
  State<_HiddenReminders> createState() => _HiddenRemindersState();
}

class _HiddenRemindersState extends State<_HiddenReminders> {
  List<Map<String, dynamic>>? _items;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final list = await widget.model.hiddenReminders();
    if (mounted) setState(() => _items = list);
  }

  String _when(Map<String, dynamic> it) {
    final until = (it['until'] as num?)?.toInt();
    if (until == null) return tr('rm_hidden_off');
    final days = ((until * 1000 -
                DateTime.now().millisecondsSinceEpoch) /
            86400000)
        .ceil();
    return '${tr('rm_hidden_until')} ${days <= 1 ? tr('rm_hidden_tomorrow') : '$days ${pluralKey(days, 'day')}'}';
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final items = _items;
    if (items == null || items.isEmpty) return const SizedBox.shrink();
    return Column(children: [
      SetRow(tr('rm_hidden_t'), tr('rm_hidden_s'),
          flat: true,
          trailing: Btn(tr('rm_hidden_all'), onTap: () async {
            await widget.model.resetReminders();
            await _load();
          })),
      const SizedBox(height: 6),
      for (final it in items)
        Padding(
          padding: const EdgeInsets.only(bottom: 6),
          child: Row(children: [
            Ic('clock', 13, t.ink3),
            const SizedBox(width: 8),
            Expanded(
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text(it['title'] as String? ?? '', style: ui(t, 12.5)),
                Text(_when(it), style: ui(t, 10.5, color: t.ink3)),
              ]),
            ),
            Btn(tr('rm_hidden_now'), onTap: () async {
              // Вернуть один: «отложить на ноль дней» и есть «показать».
              await widget.model.snoozeReminder(it['id'] as String? ?? '', 0);
              await _load();
            }),
          ]),
        ),
      const SizedBox(height: 8),
    ]);
  }
}

const showWhatTabs = [
  ('comm', 'tab_comm'),
  ('access', 'tab_ai'),
  ('web', 'tab_web'),
  ('srv', 'tab_srv'),
  ('rdp', 'tab_rdp'),
  ('smb', 'tab_smb'),
  ('api', 'tab_api'),
  ('people', 'tab_people'),
  ('work', 'tab_work'),
  ('rot', 'tab_rot'),
];

class _ShowWhat extends StatelessWidget {
  final AppSettings settings;
  const _ShowWhat({required this.settings});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return ListenableBuilder(
      listenable: settings,
      builder: (context, _) => SetGroup(tr('sw_t'), [
        Padding(
          padding: const EdgeInsets.fromLTRB(13, 10, 13, 12),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(tr('sw_s'), style: ui(t, 11.5, color: t.ink3)),
            const SizedBox(height: 10),
            Wrap(spacing: 7, runSpacing: 7, children: [
              for (final (key, label) in showWhatTabs)
                _ShowChip(
                  label: tr(label),
                  on: !settings.hiddenTabs.contains(key),
                  onTap: () {
                    final on = !settings.hiddenTabs.contains(key);
                    settings.setHiddenTabs(on
                        ? [...settings.hiddenTabs, key]
                        : [for (final x in settings.hiddenTabs) if (x != key) x]);
                  },
                ),
            ]),
          ]),
        ),
      ]),
    );
  }
}

class _ShowChip extends StatelessWidget {
  final String label;
  final bool on;
  final VoidCallback onTap;
  const _ShowChip({required this.label, required this.on, required this.onTap});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return MouseRegion(
      cursor: SystemMouseCursors.click,
      child: GestureDetector(
        onTap: onTap,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 160),
          padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 6),
          decoration: BoxDecoration(
            color: on ? t.accWash : t.surf3.withValues(alpha: .4),
            borderRadius: BorderRadius.circular(999),
            border: Border.all(color: on ? t.accDim : t.lineSoft),
          ),
          child: Row(mainAxisSize: MainAxisSize.min, children: [
            Icon(on ? Icons.check_rounded : Icons.remove_rounded, size: 14, color: on ? t.acc : t.ink3),
            const SizedBox(width: 6),
            Text(label, style: ui(t, 11.5, color: on ? t.acc : t.ink3)),
          ]),
        ),
      ),
    );
  }
}
