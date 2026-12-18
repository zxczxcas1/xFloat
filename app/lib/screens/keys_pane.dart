// Ключи: карточка вставленного устройства — только настоящие данные.
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../app_model.dart';
import '../models.dart';
import '../platform.dart' as plat;
import '../errors.dart';
import '../i18n.dart';
import '../theme.dart';
import '../widgets/pin_pad.dart';
import '../widgets/ui.dart';
import 'backup_wizard.dart';
import 'enroll_wizard.dart';
import 'lost_key_wizard.dart';
import 'migrate_wizard.dart';
import 'pin_change.dart';
import 'recovery_wizard.dart';
import 'servers_pane.dart' show syncServersFromRecords;
import 'sync_wizard.dart';
import 'work_pane.dart';

class KeysPane extends StatelessWidget {
  final AppModel model;
  final AppSettings settings;
  final bool compact;
  const KeysPane(
      {super.key, required this.model, required this.settings, required this.compact});

  /// Карточка «значок · текст · действия».
  ///
  /// В узком виде действия уезжают на свою строку. В одной строке кнопки
  /// с длинными подписями съедали всю ширину, и заголовок сжимался в
  /// колонку по букве — на «Синхронизации через ваш git» это выглядело
  /// так, что читать было нечего.
  Widget _card(Tk t, String icon, Widget text, List<Widget> actions,
      {bool warn = false, Color? tint}) {
    final head = Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Padding(
        padding: const EdgeInsets.only(top: 1),
        child: Ic(icon, 17, warn ? t.warn : (tint ?? t.ink3)),
      ),
      const SizedBox(width: 10),
      Expanded(child: text),
    ]);
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: warn ? t.warn.withValues(alpha: .1) : null,
        borderRadius: BorderRadius.circular(15),
        border: Border.all(
            color: warn ? t.warn.withValues(alpha: .45) : t.lineSoft),
      ),
      child: compact
          ? Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              head,
              if (actions.isNotEmpty) ...[
                const SizedBox(height: 11),
                Wrap(spacing: 7, runSpacing: 7, children: actions),
              ],
            ])
          : Row(children: [
              Expanded(child: head),
              for (final a in actions) ...[const SizedBox(width: 7), a],
            ]),
    );
  }

  /// Заголовок карточки и пояснение под ним.
  Widget _cardText(Tk t, String title, [String? sub]) =>
      Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text(title, style: ui(t, 12.5, weight: 600)),
        if (sub != null) ...[
          const SizedBox(height: 2),
          Text(sub, style: ui(t, 11.5, color: t.ink3)),
        ],
      ]);

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final st = model.status;
    return ListView(
      padding: EdgeInsets.fromLTRB(compact ? 13 : 18, 18, compact ? 13 : 18, 26),
      children: [
        Row(crossAxisAlignment: CrossAxisAlignment.end, children: [
          Text(tr('tab_keys'), style: ui(t, compact ? 15 : 18, weight: 600)),
          if (!compact) ...[
            const SizedBox(width: 11),
            Flexible(
                child: Padding(
                  padding: const EdgeInsets.only(bottom: 2),
                  child: Text(tr('keys_sub'), style: ui(t, 12.5, color: t.ink3),
                      overflow: TextOverflow.ellipsis),
                ),
              ),
          ],
        ]),
        const SizedBox(height: 14),

        // Карточка на КАЖДЫЙ токен в порту, а не одна на «рабочий».
        // Раздел называется «Ключи» и обязан показывать ключи: второй
        // YubiKey раньше был виден строчкой «резерв сведён», а Рутокены
        // не были видны вовсе — человек считал железки в портах и в
        // программе и получал разные числа.
        FutureBuilder<List<CardInPort>>(
          future: model.cardsInPorts(),
          builder: (context, snap) {
            final cards = snap.data;
            if (cards == null) {
              return Padding(
                padding: const EdgeInsets.only(bottom: 11),
                child: Text(tr('tok_reading'), style: ui(t, 12.5, color: t.ink3)),
              );
            }
            // Порядок — не тот, в котором PC/SC перечислил считыватели:
            // сперва ключ, которым работаем, потом несущие Vault,
            // потом пустые. Человек ищет глазами свой, а не первый
            // попавшийся.
            final sorted = [...cards]..sort((a, b) {
              int rank(CardInPort c) =>
                  c.current ? 0 : (c.hasVault ? 1 : 2);
              final d = rank(a) - rank(b);
              return d != 0 ? d : a.serial.compareTo(b.serial);
            });
            return Column(children: [
              for (final c in sorted) ...[
                _token(context, t, c),
                const SizedBox(height: 11),
              ],
            ]);
          },
        ),
        // Железки, с которыми мы работать НЕ умеем. Рутокены сюда
        // больше не попадают — они полноценные устройства и стоят выше,
        // в общем списке. Остаётся честная строка про чужой считыватель:
        // человек видит железку в порту, и молчать о ней нельзя.
        FutureBuilder<List<String>>(
          future: model.otherReaders(),
          builder: (context, s2) {
            final names = s2.data ?? const <String>[];
            if (names.isEmpty) return const SizedBox.shrink();
            return Column(children: [
              for (final name in names) ...[
                InfoCard(
                  icon: 'db', compact: compact,
                  title: tr('tok_other'),
                  sub: tr('tok_other_nolib'),
                  body: KvRow(tr('tok_seen_as'), name),
                ),
                const SizedBox(height: 11),
              ],
            ]);
          },
        ),

        // Дальше — сценарии в порядке убывания частоты: то, что делают
        // каждый день, вверху; то, чего не случится никогда, — в самом
        // низу. Все карточки одного вида: значок, название, строка
        // пояснения, действия. Сплошной кнопкой помечено только то, что
        // ждёт действия ПРЯМО СЕЙЧАС, — иначе выделено всё и не выделено
        // ничего.

        // Свежесть резервов. Показываем и когда ключа нет в порту — иначе
        // предупреждение бесполезно: резерв обычно лежит не в машине.
        // Свежесть резервов, которых НЕТ в порту. У воткнутого ключа та
        // же строка стоит внутри его карточки — вторая карточка о том же
        // была бы дублем. Смысл этого блока ровно обратный: сказать про
        // резерв, который лежит в сейфе и отстал.
        FutureBuilder<List<BackupFreshness>>(
          future: () async {
            final known = await model.backupFreshness();
            final here = (await model.cardsInPorts()).map((c) => c.serial).toSet();
            return known.where((b) => !here.contains(b.serial)).toList();
          }(),
          builder: (context, snap) {
            final all = snap.data ?? const <BackupFreshness>[];
            if (all.isEmpty) return const SizedBox.shrink();
            return Column(children: [
              for (final b in all)
                Padding(
                  padding: const EdgeInsets.only(top: 11),
                  child: _card(
                    t,
                    b.stale ? 'diff' : 'shield',
                    _cardText(t, '${tr('bk_title')} ${b.serial}',
                        b.stale
                            ? tr('fr_stale')
                            : (b.synced == 0
                                ? tr('fr_never')
                                : '${tr('fr_fresh')} · ${_when(b.synced)}')),
                    const [],
                    warn: b.stale,
                    tint: t.ok,
                  ),
                ),
            ]);
          },
        ),
        // Завести резерв. Сплошной кнопка становится, только когда
        // резерва ещё нет: тогда это и правда следующий шаг.
        const SizedBox(height: 11),
        FutureBuilder<List<BackupFreshness>>(
          future: model.backupFreshness(),
          builder: (context, snap) {
            final none = (snap.data ?? const <BackupFreshness>[]).isEmpty;
            return _card(t, 'plus',
                _cardText(t, tr('second_key'), tr('second_key_s')), [
              Btn(tr('bk_add'), solid: none,
                  onTap: () => openBackupWizard(context, model)),
            ]);
          },
        ),
        // Переезд на железку другой породы: ходил с Рутокенами, купил
        // YubiKey — или наоборот. Своей механики у мастера нет, он ведёт
        // по трём существующим шагам; ценность в том, что человек не
        // обязан знать, что переезд собран из трёх кнопок в трёх местах.
        const SizedBox(height: 11),
        _card(t, 'diff', _cardText(t, tr('mig_t'), tr('mig_card_s')), [
          Btn(tr('mig_go'), onTap: () => openMigrateWizard(context, model)),
        ]),
        // Выдача НОВОГО ключа — отдельно от резервного: там мы копируем
        // Vault на второй ключ, здесь готовим ключ с нуля, стерев его.
        const SizedBox(height: 11),
        _card(t, 'key', _cardText(t, tr('enr_card'), tr('enr_card_s')), [
          Btn(tr('enr_go'), onTap: () => openEnrollWizard(context, model)),
        ]),
        // Слияние двух ключей: у каждого свой Vault, если правили на
        // разных машинах. Не перезатирает — доливает недостающее в обе
        // стороны, спорное отдаёт в резолвер.
        const SizedBox(height: 11),
        _card(t, 'diff', _cardText(t, tr('sk_card'), tr('sk_card_s')), [
          Btn(tr('sk_run'), onTap: () async {
            // Мастер вернёт true, если после слияния остались конфликты
            // и человек захотел разобрать их сразу. Разбор живёт в
            // «Рабочем месте» — там же, где и сам обмен состоянием.
            final toResolve = await openSyncWizard(context, model);
            if (toResolve == true && context.mounted) {
              await resolveConflicts(context, model);
            }
          }),
        ]),
        // Резервный код: заводят один раз, потом только проверяют.
        const SizedBox(height: 11),
        _card(
          t,
          st.recovery ? 'shield' : 'doc',
          _cardText(t, tr('rec_t'), st.recovery ? tr('rec_on') : tr('rec_off')),
          [
            if (!st.recovery)
              Btn(tr('rec_setup'), solid: true,
                  onTap: () => openRecoveryWizard(context, model))
            else
              // Код заведён — дать проверить его, ничего не меняя:
              // непроверенный код восстановлением не считается.
              Btn(tr('rec_check'), onTap: () => _checkPhrase(context, t)),
          ],
          warn: !st.recovery,
          tint: t.ok,
        ),
        // Passkey на ключе: сводка FIDO2-части (без PIN). Полный
        // инвентарь — CLI, GUI-список появится после настройки PIN FIDO2.
        const SizedBox(height: 11),
        FutureBuilder<Map<String, dynamic>>(
          future: model.passkeysInfo(),
          builder: (context, snap) {
            final d = snap.data;
            final String sub;
            if (d == null) {
              // Пока читаем ключ — так и говорим. Мёртвое «…» человек
              // читает как «сломано»: ни данных, ни кнопки, ни причины.
              sub = tr('pk_reading');
            } else if (d['ok'] != true) {
              sub = errOf(d);
            } else if (d['rk'] != true) {
              sub = tr('pk_no_rk');
            } else if (d['pin_set'] == false) {
              sub = tr('pk_none_pin');
            } else {
              sub = tr('pk_ready');
            }
            // Карточка называла состояние («FIDO-устройство не найдено»),
            // но не говорила, О ЧЁМ она вообще: название «Passkey» ничего
            // не объясняет тому, кто не читал про WebAuthn. Поэтому
            // сперва что это, потом состояние.
            // На Рутокене FIDO2 нет — карточка про касание там врала
            // (ревизия): честная строка вместо обещания.
            if (model.status.isToken) {
              return _card(
                t,
                'touch',
                _cardText(t, tr('pk_t'), tr('pk_rt_none')),
                const [],
              );
            }
            return _card(
              t,
              'touch',
              Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text(tr('pk_t'), style: ui(t, 12.5, weight: 600)),
                const SizedBox(height: 2),
                Text(tr('pk_what'), style: ui(t, 11.5, color: t.ink3)),
                const SizedBox(height: 4),
                Text(sub, style: ui(t, 11.5, color: t.ink2)),
              ]),
              const [],
            );
          },
        ),
        // Вход в ОС только по карте. macOS — профиль .mobileconfig
        // (мастер ниже); Linux — плейбук pam_pkcs11 на вкладке Плейбуки.
        if (Platform.isMacOS) ...[
          const SizedBox(height: 11),
          _card(t, 'lock', _cardText(t, tr('oc_card'), tr('oc_card_s')), [
            Btn(tr('oc_setup'), onTap: () => _onlyCardWizard(context, t)),
          ]),
        ],
        // Потеря ключа — в самом низу: этого не случается никогда, а
        // красная кнопка посреди списка читается как приглашение.
        const SizedBox(height: 11),
        _card(t, 'lock', _cardText(t, tr('lk_card'), tr('lk_card_s')), [
          Btn(tr('lk_run'), danger: true,
              onTap: () => openLostKeyWizard(context, model)),
        ]),
      ],
    );
  }

  /// Карточка одной железки: состояние строками, действия — только над
  /// ней самой. Секретов здесь нет: чем пользоваться — в «Ресурсах».
  Widget _token(BuildContext context, Tk t, CardInPort c) {
    final mine = c.current;
    final factoryCodes = c.factory == true;
    final token = c.isToken;
    // У токена код один (PIN) — «свои»/«заводские» множественным
    // числом читались ломано (ревизия).
    String codesOne() {
      if (factoryCodes) return tr('tok_code_factory1');
      return mine ? tr('tok_code_own1') : tr('tok_not_asked');
    }

    String codes() {
      if (c.factory == null) return tr('tok_unknown');
      return factoryCodes ? tr('tok_codes_factory') : tr('tok_codes_own');
    }

    return InfoCard(
      // У токена свой значок: две железки в одном списке человек должен
      // различать взглядом, а не вчитываясь в серийник.
      icon: token ? 'db' : 'key',
      compact: compact,
      warn: factoryCodes,
      tint: mine ? t.acc : t.ok,
      title: token
          ? '${c.model.isEmpty ? tr('brand_rt') : c.model} ${c.serial}'
          : 'YubiKey ${c.serial}',
      sub: mine
          ? tr('tok_sub_current')
          : (c.hasVault
              ? (c.synced > 0 ? tr('tok_sub_backup') : tr('tok_sub_own'))
              : tr('tok_sub_empty')),
      trailing: StChip(
          mine
              ? tr('primary')
              : (c.hasVault
                  ? (c.synced > 0 ? tr('fr_card') : tr('tok_own_chip'))
                  : tr('tok_blank')),
          mine ? t.acc : (c.hasVault ? t.ok : t.ink3)),
      body: Column(children: [
        if (c.fw.isNotEmpty) KvRow(tr('fw'), c.fw),
        // У Рутокена нет ни PUK нашего распоряжения, ни кода управления:
        // право записи — сам PIN. Строка про «три кода» здесь была бы
        // выдумкой, поэтому у токена она про один.
        KvRow(token ? tr('tok_pin_only') : tr('tok_codes'),
            token ? codesOne() : codes(),
            hot: factoryCodes),
        // Счётчик попыток PIN токен без входа не отдаёт, а входить ради
        // показа карточки нельзя — это стоило бы попытки.
        // Тройка — ЗАВОДСКОЕ умолчание PIV, а не измеренная величина:
        // служба отдаёт остаток (get_pin_retries), предела крейт не
        // сообщает. Наша выдача счётчик не меняет, поэтому для своих
        // ключей это верно; на ключе, настроенном где-то ещё с другим
        // пределом, знаменатель окажется не тем.
        if (!token)
          // Знаменатель «/ 3» был выдуман: служба отдаёт лишь остаток, а
          // предел настраивается (ревизия).
          KvRow(tr('tok_tries'),
              c.pinRetries == null ? tr('tok_not_asked') : '${c.pinRetries}',
              hot: c.pinRetries != null && c.pinRetries! < 3),
        KvRow(
            tr('rec_count'),
            c.hasVault
                ? (mine
                    ? '${model.status.records}'
                    : (c.synced > 0 ? tr('tok_mirror') : tr('tok_own_n')))
                : tr('tok_none')),
        // Чем закрыт ключ Vault на этой железке. Строка важная: она
        // единственная говорит человеку, чем ДЕЙСТВИТЕЛЬНО защищены его
        // секреты, если железку унесут, а PIN не узнают.
        if (c.curve != null)
          KvRow(tr('tok_wrap'), '${c.curve} · ${c.bits} ${tr('tok_bits')}',
              hot: !c.atCeiling),
        if (!token) ...[
          KvRow(tr('slot9d'), _slot(c.slotVault, tr('slot9d_v'))),
          // Пустой 9A у резерва — не мелочь: таким ключом никуда не войти.
          // Алгоритм не называем: служба отдаёт лишь «есть/нет», а
          // «RSA-2048» на чужом ключе с ECDSA было бы неправдой.
          KvRow(tr('slot9a'), _slot(c.slotSsh, tr('slot9a_v')),
              hot: c.slotSsh == false),
        ] else
          // Слотов PIV у токена нет; вместо них — чем разворачивается
          // ключ Vault. Разные механизмы, одно и то же назначение.
          KvRow(tr('tok_wrapkey'),
              c.hasVault ? tr('tok_have') : tr('tok_none')),
        // Присутствие на критичной записи — на ЛЮБОЙ рабочей железке, а
        // не только на токене: у ключа с выключенной политикой касания
        // дыра ровно та же, и прятать её за словом «YubiKey» значит
        // обещать защиту, которой нет. Чем именно доказано, считает
        // служба (presence.rs) — здесь только показываем.
        if (mine)
          KvRow(
              tr('tok_presence'),
              switch (model.status.proof) {
                'touch' => tr('tok_presence_touch'),
                'channel' => tr('tok_presence_ch'),
                // Код из аутентификатора — полноценный способ. Его здесь
                // не было: с заведённым кодом строка падала в «ничем не
                // подтверждается», и «Ключи» били ложную тревогу.
                'totp' => tr('tok_presence_totp'),
                _ => token ? tr('tok_presence_none') : tr('tok_presence_off'),
              },
              hot: model.status.presenceDegraded),
        if (token && c.memTotal > 0)
          KvRow(tr('tok_mem'),
              '${c.memFree ~/ 1024} / ${c.memTotal ~/ 1024} ${tr('tok_kb')}'),
        if (!mine && c.synced > 0)
          KvRow(tr('fr_card'),
              c.stale ? tr('fr_stale') : '${tr('fr_fresh')} · ${_when(c.synced)}',
              hot: c.stale),
      ]),
      actions: [
        if (!mine)
          Btn(tr('tok_make_current'),
              onTap: () => _makeCurrent(context, c)),
        // Резерв отстал — Vault менялся после последнего слияния. Кнопка
        // прямо на карточке: искать мастер «Слить ключи» ниже человек не
        // обязан, а отставший резерв — ровно то, что подводит в аварию.
        if (!mine && c.synced > 0 && c.stale)
          Btn(tr('fr_update'), solid: true, icon: 'rotate',
              onTap: () => _refreshBackup(context, t, c)),
        // Ключ SSH резерва: закрытая часть основного с карты не выходит,
        // скопировать её нельзя — у резерва свой ключ, и его надо
        // разнести туда же, куда пускает основной.
        if (!mine && !token && c.hasVault && c.slotSsh == false)
          Btn(tr('ssb_init'), solid: true, icon: 'term',
              onTap: () => _sshInitBackup(context, t, c)),
        if (!mine && !token && c.hasVault && c.slotSsh == true)
          Btn(tr('ssb_spread'), icon: 'server',
              onTap: () => _sshSpread(context, t, c)),
        if (!mine && c.hasVault)
          Btn(tr('tok_verify'), onTap: () => _verifyBackup(context, t, c)),
        // Усилить можно только ту железку, на которой открыт Vault: для
        // перехода нужны ключи Vault, а их даёт только открытая сессия.
        // Порода значения не имеет — у каждой свой потолок.
        if (mine && !c.atCeiling)
          Btn(tr('wrap_up_btn'), solid: true,
              onTap: () => _upgradeWrap(context, c)),
        if (mine) Btn(tr('pinc_btn'), onTap: () => openPinChange(context, model)),
        if (!mine)
          Btn(token ? tr('tok_wipe_ours') : tr('tok_wipe'), danger: true,
              onTap: () => _wipe(context, t, c)),
      ],
    );
  }

  /// Усилить обёртку ключа Vault. Ключи Vault не меняются — значит
  /// резервы и резервный код продолжают работать, и об этом надо
  /// сказать заранее: иначе человек побоится нажать.
  Future<void> _upgradeWrap(BuildContext context, CardInPort c) async {
    final say = Toaster.of(context);
    final d = await askPin(context, tr('wrap_up_t'), tr('wrap_up_s'));
    if (d == null) return;
    final r = await model.upgradeWrap(d);
    say.show(r['ok'] == true
        ? '${tr('wrap_up_ok')} ${r['was']} → ${r['now']}'
        : errOf(r));
  }

  /// Сделать этот ключ рабочим. Смена ЗАПИРАЕТ Vault: у другого ключа
  /// свой PIN и свой Vault, держать открытой прежнюю сессию значило
  /// бы врать о том, что открыто.
  Future<void> _makeCurrent(BuildContext context, CardInPort c) async {
    final say = Toaster.of(context);
    // Сменить надо ОБА: и породу железки, и экземпляр внутри неё. Одна
    // без другой оставляла бы демон работать прежним устройством —
    // человек нажал «сделать рабочим», а PIN ушёл бы не туда.
    if (c.device != model.primaryDevice) {
      final r = await model.setPrimaryDevice(c.device);
      if (r['ok'] != true) {
        // Отказ службы выглядел ровно как удача (ревизия).
        say.show(errOf(r));
        return;
      }
    }
    final r = c.isToken
        ? await model.setPrimaryToken(c.serial)
        : await model.setPrimaryKey(c.serial);
    say.show(r['ok'] == true ? tr('pk_key_switched') : errOf(r));
  }

  /// Обновить отставший резерв: то же слияние, что в мастере, — PIN
  /// резервного, касание основного; спорное (если вдруг правили на
  /// резервном отдельно) уходит в разбор.
  Future<void> _refreshBackup(BuildContext context, Tk t, CardInPort c) async {
    final say = Toaster.of(context);
    final d = await askPin(context, tr('fr_update'), trs('fr_update_s', c.serial), token: true);
    if (d == null) return;
    final r = await model.syncKey(c.serial, d, device: c.device);
    await model.backupTargets(fresh: true);
    model.refresh();
    if (r['ok'] != true) {
      say.show(errOf(r));
      return;
    }
    final conflicts = (r['conflicts'] as List? ?? const []);
    if (conflicts.isNotEmpty && context.mounted) {
      say.show(trs('fr_update_conf', '${conflicts.length}'));
      await resolveConflicts(context, model);
      return;
    }
    say.show(trs('fr_update_ok', '${(r['records'] as num?)?.toInt() ?? model.status.records}'));
  }

  /// Завести ключ SSH на резервном ключе его PIN — и сразу предложить
  /// разнести на серверы.
  Future<void> _sshInitBackup(BuildContext context, Tk t, CardInPort c) async {
    final say = Toaster.of(context);
    final d = await askPin(context, tr('ssb_init'), trs('ssb_init_s', c.serial), token: true);
    if (d == null) return;
    final r = await model.sshInitBackup(c.serial, d);
    await model.backupTargets(fresh: true);
    model.refresh();
    if (r['ok'] != true) {
      say.show(errOf(r));
      return;
    }
    say.show(tr('ssb_init_ok'));
    if (context.mounted) await _sshSpread(context, t, c);
  }

  /// Разнести ключ резерва по серверам из раздела «Серверы»: вход ключом
  /// основного, итог — по каждому серверу честно, плюс строка ключа для
  /// мест, куда мы сами не ходим (Forgejo, GitHub).
  Future<void> _sshSpread(BuildContext context, Tk t, CardInPort c) async {
    final pubs = await model.sshPubs();
    final line = pubs[c.serial];
    syncServersFromRecords(model, settings);
    final targets = [
      for (final x in settings.servers)
        if (x['hidden'] != true && (x['host'] as String?)?.isNotEmpty == true)
          {'host': x['host'], 'user': x['user'] ?? 'root', 'port': (x['port'] as num?)?.toInt() ?? 22},
    ];
    if (!context.mounted) return;
    final results = ValueNotifier<List<Map<String, dynamic>>?>(null);
    final err = ValueNotifier<String?>(null);
    if (targets.isNotEmpty && line != null) {
      model.sshSpread(targets).then((r) {
        if (r['ok'] == true) {
          results.value = [for (final x in (r['results'] as List? ?? const [])) (x as Map).cast<String, dynamic>()];
        } else {
          err.value = errOf(r);
        }
      });
    }
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(trs('ssb_spread_t', c.serial), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 6),
      Text(line == null ? tr('ssb_no_pub') : (targets.isEmpty ? tr('ssb_none') : tr('ssb_spread_s')),
          style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 12),
      if (line != null && targets.isNotEmpty)
        ValueListenableBuilder<String?>(
          valueListenable: err,
          builder: (context, e, _) => e != null
              ? Text(e, style: ui(t, 12.5, color: t.crit))
              : ValueListenableBuilder<List<Map<String, dynamic>>?>(
                  valueListenable: results,
                  builder: (context, rs, _) => rs == null
                      ? Row(children: [
                          SizedBox(width: 14, height: 14,
                              child: CircularProgressIndicator(strokeWidth: 2, color: t.acc)),
                          const SizedBox(width: 10),
                          Text(trs('ssb_running', '${targets.length} ${plural(targets.length, tr('ssb_srv_1'), tr('ssb_srv_2'), tr('ssb_srv_5'))}'),
                              style: ui(t, 12.5, color: t.ink2)),
                        ])
                      : Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
                          // Сводка первой строкой: сколько встало из скольких.
                          Text(trs('ssb_sum', '${rs.where((x) => x['ok'] == true).length}')
                                  .replaceFirst('%n', '${rs.length}'),
                              style: ui(t, 12.5, weight: 600,
                                  color: rs.every((x) => x['ok'] == true) ? t.ok : t.ink)),
                          const SizedBox(height: 8),
                          // Строка на сервер — одна: значок, адрес, причина.
                          // Двенадцать строк влезают без прокрутки: прежде
                          // восемь из двенадцати прятались под ней.
                          for (final x in rs)
                            Padding(
                              padding: const EdgeInsets.symmetric(vertical: 2),
                              child: Tooltip(
                                message: x['ok'] == true ? '' : '${x['error'] ?? ''}',
                                child: Row(children: [
                                  Ic(x['ok'] == true ? 'check' : 'x', 12, x['ok'] == true ? t.ok : t.crit),
                                  const SizedBox(width: 8),
                                  Expanded(
                                    child: Text.rich(TextSpan(children: [
                                      TextSpan(text: '${x['user']}@${x['host']}', style: mono(t, 11.5, color: t.ink)),
                                      TextSpan(text: '  ·  ${x['ok'] == true ? tr('ssb_ok') : _spreadWhy('${x['error'] ?? ''}')}',
                                          style: ui(t, 11.5, color: x['ok'] == true ? t.ink3 : t.crit)),
                                    ]), maxLines: 1, overflow: TextOverflow.ellipsis),
                                  ),
                                ]),
                              ),
                            ),
                          if (rs.any((x) => x['ok'] != true)) ...[
                            const SizedBox(height: 8),
                            Text(tr('ssb_after'), style: ui(t, 11.5, color: t.ink3)),
                          ],
                        ]),
                ),
        ),
      if (line != null) ...[
        const SizedBox(height: 14),
        Text(tr('ssb_other'), style: ui(t, 11.5, color: t.ink3)),
        const SizedBox(height: 6),
        Container(
          padding: const EdgeInsets.all(9),
          decoration: BoxDecoration(color: t.surf.withValues(alpha: .6), borderRadius: BorderRadius.circular(8)),
          child: Text(line, maxLines: 2, overflow: TextOverflow.ellipsis, style: mono(t, 10.5, color: t.ink2)),
        ),
      ],
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        if (line != null) ...[
          Btn(tr('ssb_copy'), icon: 'copy', sm: false, onTap: () {
            Clipboard.setData(ClipboardData(text: line));
            toast(context, tr('ssb_copied'));
          }),
          const SizedBox(width: 8),
        ],
        Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
      ]),
    ]));
    results.dispose();
    err.dispose();
  }

  /// Почему ключ резервного не встал: по тексту ошибки ssh — адрес,
  /// связь или отказ основному ключу. Прежде всё подряд называлось
  /// «основной ключ не пускает», а на деле не находилось имя хоста.
  String _spreadWhy(String e) {
    final l = e.toLowerCase();
    if (l.contains('could not resolve') || l.contains('name or service') || l.contains('nodename')) {
      return tr('ssb_fail_addr');
    }
    if (l.contains('timed out') || l.contains('refused') || l.contains('no route') || l.contains('unreachable')) {
      return tr('ssb_fail_link');
    }
    if (l.contains('permission denied') || l.contains('publickey')) return tr('ssb_fail');
    return tr('ssb_fail_other');
  }

  /// Проверка резерва ЕГО собственным PIN: основная сессия не участвует —
  /// это и есть доказательство, что резерв самодостаточен.
  Future<void> _verifyBackup(BuildContext context, Tk t, CardInPort c) async {
    final say = Toaster.of(context);
    final d = await askPin(context, tr('tok_verify'), tr('tok_verify_s'),
        token: true);
    if (d == null) return;
    final r = await model.verifyBackup(c.serial, d, device: c.device);
    say.show(r['ok'] == true
        ? '${tr('tok_verify_ok')} · ${r['records']}'
        : errOf(r));
  }

  /// Полное стирание ключа. Необратимо, поэтому спрашиваем и называем,
  /// что именно пропадёт — а если на ключе есть Vault, говорим это
  /// отдельно и громко.
  Future<void> _wipe(BuildContext context, Tk t, CardInPort card) async {
    final serial = card.serial;
    final say = Toaster.of(context);
    final cards = await model.cardsInPorts();
    if (!context.mounted) return;
    final hasVault = cards.any((c) => c.serial == serial && c.hasVault);
    var yes = false;
    final title = card.isToken ? tr('tok_wipe_ours') : tr('tok_wipe');
    // «$title $serial?» с токеном давал фразу без падежа, а итог «Ключ
    // стёрт» называл не то действие и не ту железку (ревизия).
    final doneWord = card.isToken ? tr('tok_wiped_rt') : tr('tok_wiped');
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(trs(card.isToken ? 'tok_wipe_q_rt' : 'tok_wipe_q', serial),
          style: ui(t, 15, weight: 600)),
      const SizedBox(height: 6),
      // У токена стирается ТОЛЬКО наше: сбросить Рутокен целиком значит
      // снести и чужую ЭЦП, к которой мы отношения не имеем.
      Text(card.isToken ? tr('tok_wipe_ours_s') : tr('tok_wipe_s'),
          style: ui(t, 12.5, color: t.ink2)),
      if (hasVault) ...[
        const SizedBox(height: 10),
        Container(
          padding: const EdgeInsets.all(11),
          decoration: BoxDecoration(
            color: t.crit.withValues(alpha: .12),
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: t.crit.withValues(alpha: .45)),
          ),
          child: Text(tr('tok_wipe_vault'), style: ui(t, 11.5, color: t.ink)),
        ),
      ],
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false,
            onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn(title, danger: true, sm: false, onTap: () {
          yes = true;
          Navigator.of(context).pop();
        }),
      ]),
    ]));
    if (!yes) return;
    if (card.isToken) {
      // Токен чистится СВОИМ PIN: кода управления, которым обходятся у
      // PIV, здесь нет — право записи это он и есть.
      if (!context.mounted) return;
      final d = await askPin(context, tr('tok_wipe_ours'), tr('tok_wipe_pin_s'),
          token: true);
      if (d == null) return;
      final r = await model.wipeToken(serial, d);
      say.show(r['ok'] == true ? doneWord : errOf(r));
      return;
    }
    final r = await model.wipeKey(serial);
    say.show(r['ok'] == true ? doneWord : errOf(r));
  }

  /// Состояние слота словами: «есть», «пусто» или «не спрашивали».
  String _slot(bool? has, String what) => switch (has) {
        true => '$what · ${tr('tok_present')}',
        false => tr('tok_empty'),
        null => tr('tok_not_asked'),
      };

  /// Когда резерв сводили: «сегодня 14:03» точнее «3 дня назад» ровно
  /// настолько, насколько нужно, чтобы понять — свежий он или лежит с
  /// прошлого месяца. Отметки нет — так и пишем, не выдумываем.
  static String _when(int ts) {
    if (ts == 0) return tr('fr_never');
    final d = DateTime.fromMillisecondsSinceEpoch(ts * 1000);
    String p(int v) => v.toString().padLeft(2, '0');
    return '${p(d.day)}.${p(d.month)} ${p(d.hour)}:${p(d.minute)}';
  }

  /// Проверить бумажную фразу, ничего не меняя: демон разворачивает ею
  /// DEK и открывает копию Vault вне ключа. Непроверенная фраза —
  /// не восстановление, а надежда; проверка должна быть под рукой.
  Future<void> _checkPhrase(BuildContext context, Tk t) async {
    final ctrl = TextEditingController();
    // Состояние живёт СНАРУЖИ builder'а: объявленное внутри сбрасывалось бы
    // на каждой перерисовке, и результат проверки не задерживался бы.
    String? result;
    var ok = false, busy = false;
    await sheet(context, StatefulBuilder(builder: (context, setInner) {
        return Column(mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Text(tr('rc_title'), style: ui(t, 15, weight: 600)),
          const SizedBox(height: 4),
          Text(tr('rc_hint'), style: ui(t, 11.5, color: t.ink3)),
          const SizedBox(height: 10),
          TextField(
            controller: ctrl,
            maxLines: 3,
            style: mono(t, 12.5, color: t.ink),
            decoration: InputDecoration(
              hintText: tr('rc_ph'),
              hintStyle: ui(t, 12.5, color: t.ink3),
              isDense: true,
              contentPadding: const EdgeInsets.all(10),
              filled: true, fillColor: t.surf,
              enabledBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(10),
                borderSide: BorderSide(color: t.lineSoft),
              ),
              focusedBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(10),
                borderSide: BorderSide(color: t.acc),
              ),
            ),
          ),
          if (result != null) ...[
            const SizedBox(height: 10),
            Text(result!, style: ui(t, 12.5, color: ok ? t.ok : t.crit)),
          ],
          const SizedBox(height: 12),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
            const SizedBox(width: 8),
            Btn(busy ? tr('rc_busy') : tr('rc_go'), solid: true, sm: false,
                onTap: busy
                    ? null
                    : () async {
                        setInner(() => busy = true);
                        final r = await model.verifyRecovery(ctrl.text.trim());
                        if (!context.mounted) return;
                        setInner(() {
                          busy = false;
                          ok = r['ok'] == true;
                          result = ok
                              ? '${tr('rc_ok')} · ${r['records']}'
                              : (errOf(r));
                        });
                      }),
          ]),
        ]);
    }));
    // Фраза — ключ от Vault: не оставляем её в контроллере после шторки.
    ctrl.clear();
    ctrl.dispose();
  }

  Future<void> _onlyCardWizard(BuildContext context, Tk t) async {
    await sheet(context, SingleChildScrollView(
      child: Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('oc_title'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 8),
        Text(tr('oc_intro'), style: ui(t, 12.5, color: t.ink2)),
        const SizedBox(height: 12),
        Text(tr('oc_checklist').toUpperCase(), style: lbl(t)),
        const SizedBox(height: 6),
        for (final k in const ['oc_c1', 'oc_c2', 'oc_c3', 'oc_c4'])
          Padding(
            padding: const EdgeInsets.only(bottom: 4),
            child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Ic('check', 12, t.ok),
              const SizedBox(width: 7),
              Expanded(child: Text(tr(k), style: ui(t, 11.5, color: t.ink2))),
            ]),
          ),
        const SizedBox(height: 14),
        // Мягкий: карта + пароль, извлечение запирает экран.
        Btn(tr('oc_soft'), sm: false, onTap: () async {
          final r = await model.osProfile('soft');
          if (!context.mounted) return;
          if (r['ok'] == true) {
            // «Открыто» говорили ВСЕГДА, даже когда открыть не вышло, —
            // и человек шёл искать окно, которого нет. Не вышло —
            // называем путь: файл существует, открыть можно и руками.
            final path = r['path'] as String;
            final ok = await plat.openUrl(path);
            if (context.mounted) {
              toast(context, ok ? tr('oc_opened') : trs('e_open_fail', path));
            }
          } else {
            toast(context, errOf(r));
          }
        }),
        const SizedBox(height: 7),
        Text(tr('oc_soft_s'), style: ui(t, 11.5, color: t.ink3)),
        const SizedBox(height: 12),
        // Боевой: пароль выключен совсем — опасно, только после недели.
        Container(
          padding: const EdgeInsets.all(11),
          decoration: BoxDecoration(
            color: t.crit.withValues(alpha: .1),
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: t.crit.withValues(alpha: .4)),
          ),
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text(tr('oc_hard_warn'), style: ui(t, 11.5, color: t.crit)),
            const SizedBox(height: 8),
            Btn(tr('oc_hard'), danger: true, sm: false, onTap: () async {
              final r = await model.osProfile('only');
              if (!context.mounted) return;
              if (r['ok'] == true) {
                final path = r['path'] as String;
                final ok = await plat.openUrl(path);
                if (context.mounted) {
                  toast(context, ok ? tr('oc_opened') : trs('e_open_fail', path));
                }
              } else {
                toast(context, errOf(r));
              }
            }),
          ]),
        ),
        const SizedBox(height: 12),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
        ]),
      ]),
    ));
  }

}
