// Ключи: подключённые ключи строками и одно «что можно сделать» под ними.
// Только настоящие данные.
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

/// Что сейчас в портах и что служба помнит о резервах — одним ответом.
/// `ok` — служба ответила: без этого «резервов нет» было бы догадкой.
typedef _Ports = ({
  bool ok,
  List<CardInPort> cards,
  List<String> others,
  List<BackupFreshness> known,
});

/// Действие над одним ключом. Главное встаёт кнопкой в строку ключа,
/// остальные — под «подробнее».
class _Do {
  final String label;
  /// Короткая подпись для строки ключа: «Обновить» вместо «Обновить
  /// резервный ключ» — про какой ключ речь, там видно и так.
  final String? short;
  final String? icon;
  final bool solid, danger;
  final VoidCallback onTap;
  const _Do(this.label, this.onTap,
      {this.short, this.icon, this.solid = false, this.danger = false});
}

class KeysPane extends StatelessWidget {
  final AppModel model;
  final AppSettings settings;
  final bool compact;
  const KeysPane(
      {super.key, required this.model, required this.settings, required this.compact});

  double _needs(int keys) {
    final acts = (Platform.isMacOS ? 6 : 5) + 1;
    return (132 + keys * 56 + acts * 52) * (uiScale < 1 ? 1 : uiScale);
  }

  Future<_Ports> _ports() async => (
        ok: (await model.backupTargets())['ok'] == true,
        cards: await model.cardsInPorts(),
        others: await model.otherReaders(),
        known: await model.backupFreshness(),
      );

  Widget _box(Tk t, List<Widget> rows) => Container(
        clipBehavior: Clip.antiAlias,
        decoration: BoxDecoration(
          color: t.surf2.withValues(alpha: .7),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: t.line),
        ),
        child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          for (final (i, r) in rows.indexed) ...[
            if (i > 0) Container(height: 1, color: t.lineSoft),
            r,
          ],
        ]),
      );

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final st = model.status;
    return LayoutBuilder(builder: (context, box) {
      // Ключи, чужие считыватели и память о резервах — один ответ службы
      // (backupTargets), поэтому и ждём их одним разом.
      return FutureBuilder<_Ports>(
        future: _ports(),
        builder: (context, snap) {
          final ports = snap.data;
          final keys = _keyRows(context, t, ports);
          final tight = box.maxHeight < _needs(keys.length);
          return ListView(
            padding: EdgeInsets.fromLTRB(
                compact ? 13 : 18, tight ? 12 : 18, compact ? 13 : 18, tight ? 10 : 16),
            children: [
              if (compact) ...[
                Text(tr('tab_keys'), style: ui(t, 15, weight: 600)),
                if (!tight) ...[
                  const SizedBox(height: 2),
                  Text(tr('keys_sub'), style: ui(t, 11.5, color: t.ink3)),
                ],
              ] else
                Row(crossAxisAlignment: CrossAxisAlignment.end, children: [
                  Text(tr('tab_keys'), style: ui(t, 18, weight: 600)),
                  const SizedBox(width: 11),
                  Flexible(
                    child: Padding(
                      padding: const EdgeInsets.only(bottom: 2),
                      child: Text(tr('keys_sub'), style: ui(t, 12.5, color: t.ink3),
                          overflow: TextOverflow.ellipsis),
                    ),
                  ),
                ]),
              SizedBox(height: tight ? 9 : 12),
              if (keys.isNotEmpty) _box(t, keys),

              // Дальше — всё, что можно сделать, одним списком: строка,
              // а не карточка с кнопкой. Сверху то, что нужно каждому
              // (резервный ключ, резервный код), ниже редкое.
              Padding(
                padding: EdgeInsets.fromLTRB(2, keys.isEmpty ? 0 : (tight ? 10 : 13), 2, 5),
                child: Text(tr('kl_acts').toUpperCase(), style: lbl(t)),
              ),
              _box(t, [
                // Резервов нет — это и есть следующий шаг, и строка так и
                // говорит. Пока служба не ответила (или не смогла), не
                // говорим ничего: «нет» было бы догадкой.
                _ActRow(
                  key: const ValueKey('act-backup'),
                  title: ports != null && ports.known.isNotEmpty
                      ? tr('kl_bk_more')
                      : tr('second_key'),
                  sub: tr('second_key_s'),
                  note: ports != null && ports.ok && ports.known.isEmpty
                      ? tr('kl_bk_none')
                      : null,
                  noteColor: t.warn,
                  tight: tight,
                  onTap: () => openBackupWizard(context, model),
                ),
                // Резервный код: заводят один раз, потом только проверяют.
                // Записан — строка открывает проверку: непроверенный код
                // восстановлением не считается.
                _ActRow(
                  key: const ValueKey('act-recovery'),
                  title: tr('rec_t'),
                  sub: st.recovery ? tr('kl_rec_chk') : tr('kl_rec_s'),
                  note: st.recovery ? tr('kl_rec_on') : tr('kl_rec_off'),
                  noteColor: st.recovery ? t.ok : t.warn,
                  tight: tight,
                  onTap: st.recovery
                      ? () => _checkPhrase(context, t)
                      : () => openRecoveryWizard(context, model),
                ),
                // Слияние двух ключей: у каждого свой Vault, если правили
                // на разных машинах. Не перезатирает — доливает
                // недостающее в обе стороны, спорное отдаёт в резолвер.
                _ActRow(
                  key: const ValueKey('act-merge'),
                  title: tr('sk_card'),
                  sub: tr('sk_card_s'),
                  tight: tight,
                  onTap: () async {
                    // Мастер вернёт true, если после слияния остались
                    // конфликты и человек захотел разобрать их сразу.
                    // Разбор живёт в «Рабочем месте» — там же, где и сам
                    // обмен состоянием.
                    final toResolve = await openSyncWizard(context, model);
                    if (toResolve == true && context.mounted) {
                      await resolveConflicts(context, model);
                    }
                  },
                ),
                // Переезд на ключ другой породы: ходил с Рутокенами, купил
                // YubiKey — или наоборот. Своей механики у мастера нет, он
                // ведёт по трём существующим шагам.
                _ActRow(
                  key: const ValueKey('act-move'),
                  title: tr('kl_move'),
                  sub: tr('mig_card_s'),
                  tight: tight,
                  onTap: () => openMigrateWizard(context, model),
                ),
                // Выдача НОВОГО ключа — отдельно от резервного: там мы
                // копируем Vault на второй ключ, здесь готовим ключ с
                // нуля, стерев его.
                _ActRow(
                  key: const ValueKey('act-enroll'),
                  title: tr('enr_card'),
                  sub: tr('enr_card_s'),
                  tight: tight,
                  onTap: () => openEnrollWizard(context, model),
                ),
                // Вход в ОС только по ключу. macOS — профиль .mobileconfig
                // (мастер ниже); Linux — плейбук pam_pkcs11 на вкладке
                // Плейбуки. Включено ли это сейчас, служба не знает —
                // поэтому справа ничего не пишем.
                if (Platform.isMacOS)
                  _ActRow(
                    key: const ValueKey('act-oslogin'),
                    title: tr('oc_card'),
                    sub: tr('oc_card_s'),
                    tight: tight,
                    onTap: () => _onlyCardWizard(context, t),
                  ),
              ]),
              // Потеря ключа — последней и отдельно: этого не случается
              // никогда, а красная строка посреди списка читается как
              // приглашение.
              SizedBox(height: tight ? 8 : 10),
              _box(t, [
                _ActRow(
                  key: const ValueKey('act-lost'),
                  title: tr('lk_card'),
                  sub: tr('lk_card_s'),
                  danger: true,
                  tight: tight,
                  onTap: () => openLostKeyWizard(context, model),
                ),
              ]),
            ],
          );
        },
      );
    });
  }

  /// Строки списка ключей: всё, что в портах, затем резервы, которых в
  /// портах нет, затем считыватели, с которыми мы работать не умеем.
  List<Widget> _keyRows(BuildContext context, Tk t, _Ports? ports) {
    if (ports == null) {
      return [
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
          child: Text(tr('tok_reading'), style: ui(t, 12.5, color: t.ink3)),
        ),
      ];
    }
    // Строка на КАЖДЫЙ ключ в порту, а не одна на «рабочий». Раздел
    // называется «Ключи» и обязан показывать ключи: второй YubiKey раньше
    // был виден строчкой «резерв сведён», а Рутокены не были видны вовсе —
    // человек считал ключи в портах и в программе и получал разные числа.
    //
    // Порядок — не тот, в котором PC/SC перечислил считыватели: сперва
    // ключ, которым работаем, потом несущие Vault, потом пустые. Человек
    // ищет глазами свой, а не первый попавшийся.
    final sorted = [...ports.cards]..sort((a, b) {
        int rank(CardInPort c) => c.current ? 0 : (c.hasVault ? 1 : 2);
        final d = rank(a) - rank(b);
        return d != 0 ? d : a.serial.compareTo(b.serial);
      });
    final here = {for (final c in ports.cards) c.serial};
    return [
      for (final c in sorted) _token(context, t, c),
      // Резервы, которых НЕТ в порту: резерв обычно лежит не в машине, и
      // сказать «он отстал» полезно ровно тогда. У воткнутого ключа то же
      // самое стоит в его собственной строке.
      for (final b in ports.known)
        if (!here.contains(b.serial))
          _KeyRow(
            key: ValueKey('key-${b.serial}'),
            icon: b.stale ? 'diff' : 'shield',
            tint: b.stale ? t.warn : t.ok,
            name: '${tr('bk_title')} ${b.serial}',
            state: tr('kl_away'),
            stateColor: t.ink3,
            notes: [
              if (b.stale)
                (tr('kl_stale'), true)
              else if (b.synced == 0)
                (tr('fr_never'), false)
              else
                (trs('kl_synced', _when(b.synced)), false),
            ],
            compact: compact,
          ),
      // Ключи, с которыми мы работать НЕ умеем. Рутокены сюда не
      // попадают — они полноценные и стоят выше. Остаётся честная строка
      // про чужой считыватель: человек видит его в порту, и молчать о нём
      // нельзя.
      for (final name in ports.others)
        _KeyRow(
          key: ValueKey('other-$name'),
          icon: 'db',
          tint: t.ink3,
          name: tr('tok_other'),
          notes: [(name, false)],
          about: tr('tok_other_nolib'),
          rows: [KvRow(tr('tok_seen_as'), name)],
          compact: compact,
        ),
    ];
  }

  /// Строка одного ключа: имя, состояние, главное о нём и одно действие.
  /// Характеристики и остальные действия — под «подробнее». Секретов
  /// здесь нет: чем пользоваться — в «Секретах».
  Widget _token(BuildContext context, Tk t, CardInPort c) {
    final mine = c.current;
    final factoryCodes = c.factory == true;
    final token = c.isToken;
    final backup = !mine && c.hasVault && c.synced > 0;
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

    // Действия — те же и в том же порядке, что были кнопками карточки.
    final acts = <_Do>[
      if (!mine)
        _Do(tr('tok_make_current'), () => _makeCurrent(context, c)),
      // Резерв отстал — Vault менялся после последнего слияния. Кнопка
      // прямо в строке ключа: искать «Свести два ключа» ниже человек не
      // обязан, а отставший резерв — ровно то, что подводит в аварию.
      // Свежий резерв обновить тоже можно: это то же слияние.
      if (backup)
        _Do(tr('fr_update'), () => _refreshBackup(context, t, c),
            short: tr('kl_update'), icon: 'rotate', solid: c.stale),
      // Ключ SSH резерва: закрытая часть основного с карты не выходит,
      // скопировать её нельзя — у резерва свой ключ, и его надо
      // разнести туда же, куда пускает основной.
      if (!mine && !token && c.hasVault && c.slotSsh == false)
        _Do(tr('ssb_init'), () => _sshInitBackup(context, t, c),
            icon: 'term', solid: true),
      if (!mine && !token && c.hasVault && c.slotSsh == true)
        _Do(tr('ssb_spread'), () => _sshSpread(context, t, c), icon: 'server'),
      if (!mine && c.hasVault)
        _Do(tr('tok_verify'), () => _verifyBackup(context, t, c)),
      // Усилить можно только тот ключ, на котором открыт Vault: для
      // перехода нужны ключи Vault, а их даёт только открытая сессия.
      // Порода значения не имеет — у каждой свой потолок.
      if (mine && !c.atCeiling)
        _Do(tr('wrap_up_btn'), () => _upgradeWrap(context, c), solid: true),
      if (mine) _Do(tr('pinc_btn'), () => openPinChange(context, model)),
      if (!mine)
        _Do(token ? tr('tok_wipe_ours') : tr('tok_wipe'), () => _wipe(context, t, c),
            danger: true),
    ];
    // Главное — то, что ждёт действия ПРЯМО СЕЙЧАС (оно сплошное); если
    // ничего не ждёт — привычное для этого ключа: рабочему сменить PIN,
    // резервному обновиться, остальным — стать рабочим.
    final main = acts.where((a) => a.solid).firstOrNull ??
        (mine
            ? acts.last
            : (backup ? acts.firstWhere((a) => a.short != null) : acts.first));

    // Что сказать о ключе одной строкой. Сперва то, что требует внимания.
    // Счётчик попыток у рабочего ключа служба не отдаёт нарочно: запрос
    // сбросил бы проверку PIN на открытой сессии.
    final tries = c.pinRetries;
    final triesNote = tries == null
        ? null
        : (
            trs('kl_pin',
                '$tries ${plural(tries, tr('kl_try_1'), tr('kl_try_2'), tr('kl_try_5'))}'),
            tries < 3,
          );
    final notes = <(String, bool)>[
      if (factoryCodes) (token ? tr('kl_factory1') : tr('kl_factory'), true),
      if (triesNote != null && triesNote.$2) triesNote,
      if (backup && c.stale) (tr('kl_stale'), true),
      if (!mine && !token && c.hasVault && c.slotSsh == false) (tr('kl_no_ssh'), true),
      if (backup && !c.stale) (trs('kl_synced', _when(c.synced)), false),
      if (!mine && c.hasVault && c.synced == 0) (tr('tok_sub_own'), false),
      if (!mine && !c.hasVault) (tr('tok_sub_empty'), false),
      if (triesNote != null && !triesNote.$2) triesNote,
    ];

    return _KeyRow(
      key: ValueKey('key-${c.serial}'),
      // У токена свой значок: два ключа в одном списке человек должен
      // различать взглядом, а не вчитываясь в серийник.
      icon: token ? 'db' : 'key',
      tint: factoryCodes ? t.warn : (mine ? t.acc : (c.hasVault ? t.ok : t.ink3)),
      name: token
          ? '${c.model.isEmpty ? tr('brand_rt') : c.model} ${c.serial}'
          : 'YubiKey ${c.serial}',
      state: mine
          ? tr('primary')
          : (c.hasVault
              ? (c.synced > 0 ? tr('kl_backup') : tr('tok_own_chip'))
              : tr('tok_blank')),
      stateColor: mine ? t.acc : (c.hasVault ? t.ok : t.ink3),
      notes: notes,
      compact: compact,
      main: Btn(main.short ?? main.label,
          solid: main.solid, danger: main.danger, onTap: main.onTap),
      more: [
        for (final a in acts)
          if (!identical(a, main))
            Btn(a.label, icon: a.icon, solid: a.solid, danger: a.danger, onTap: a.onTap),
      ],
      rows: [
        if (c.fw.isNotEmpty) KvRow(tr('fw'), c.fw),
        // У Рутокена нет ни PUK нашего распоряжения, ни кода управления:
        // право записи — сам PIN. Строка про «три кода» здесь была бы
        // выдумкой, поэтому у токена она про один.
        KvRow(token ? tr('tok_pin_only') : tr('tok_codes'),
            token ? codesOne() : codes(),
            hot: factoryCodes),
        // Счётчик попыток PIN токен без входа не отдаёт, а входить ради
        // показа строки нельзя — это стоило бы попытки.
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
        // Чем закрыт ключ Vault на этом ключе. Строка важная: она
        // единственная говорит человеку, чем ДЕЙСТВИТЕЛЬНО защищены его
        // секреты, если ключ унесут, а PIN не узнают.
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
        // Присутствие на критичной записи — на ЛЮБОМ рабочем ключе, а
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

/// Строка под курсором чуть светлеет: это строка-действие, а не подпись.
class _RowTap extends StatefulWidget {
  final VoidCallback? onTap;
  final String label;
  final Widget child;
  const _RowTap({required this.onTap, required this.label, required this.child});

  @override
  State<_RowTap> createState() => _RowTapState();
}

class _RowTapState extends State<_RowTap> {
  bool _hover = false;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final on = widget.onTap != null;
    return Semantics(
      button: on,
      label: widget.label,
      child: MouseRegion(
        cursor: on ? SystemMouseCursors.click : MouseCursor.defer,
        onEnter: on ? (_) => setState(() => _hover = true) : null,
        onExit: on ? (_) => setState(() => _hover = false) : null,
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: widget.onTap,
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 140),
            color: _hover ? t.surf3.withValues(alpha: .6) : t.surf3.withValues(alpha: 0),
            child: widget.child,
          ),
        ),
      ),
    );
  }
}

/// Ключ одной строкой: значок, имя, состояние, главное о нём и одно
/// действие. Нажатие на строку раскрывает «подробнее» — характеристики и
/// остальные действия над этим ключом, как пункт в «Готовности».
class _KeyRow extends StatefulWidget {
  final String icon;
  final Color tint;
  final String name;
  /// Состояние словом: «в работе», «резервный». Пусто — не показываем.
  final String state;
  final Color? stateColor;
  /// Что сказать о ключе одной строкой: текст и «требует внимания».
  /// Самое важное — первым: в узком окне показываем только его.
  final List<(String, bool)> notes;
  final bool compact;
  final Widget? main;
  /// Под «подробнее»: пояснение, строки «что — значение», прочие действия.
  final String? about;
  final List<Widget> rows;
  final List<Widget> more;
  const _KeyRow({
    super.key,
    required this.icon,
    required this.tint,
    required this.name,
    this.state = '',
    this.stateColor,
    this.notes = const [],
    required this.compact,
    this.main,
    this.about,
    this.rows = const [],
    this.more = const [],
  });

  @override
  State<_KeyRow> createState() => _KeyRowState();
}

class _KeyRowState extends State<_KeyRow> {
  bool _open = false;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final w = widget;
    final canOpen = w.about != null || w.rows.isNotEmpty || w.more.isNotEmpty;
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      _RowTap(
        label: w.name,
        onTap: canOpen ? () => setState(() => _open = !_open) : null,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
          child: Row(children: [
            Ic(w.icon, 16, w.tint),
            const SizedBox(width: 10),
            Expanded(child: LayoutBuilder(builder: (context, box) => _text(context, t, box.maxWidth, canOpen))),
            if (w.main != null) ...[const SizedBox(width: 8), w.main!],
          ]),
        ),
      ),
      AnimatedSize(
        duration: const Duration(milliseconds: 220),
        curve: ease,
        alignment: Alignment.topCenter,
        child: !(_open && canOpen)
            ? const SizedBox(width: double.infinity)
            : Padding(
                padding: const EdgeInsets.fromLTRB(38, 0, 12, 12),
                child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
                  if (w.about != null)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 4),
                      child: Text(w.about!, style: ui(t, 11.5, color: t.ink3)),
                    ),
                  ...w.rows,
                  if (w.more.isNotEmpty) ...[
                    const SizedBox(height: 10),
                    Wrap(spacing: 7, runSpacing: 7, children: w.more),
                  ],
                ]),
              ),
      ),
    ]);
  }

  /// Текст строки: имя и состояние, под ними — главное о ключе и
  /// «подробнее».
  ///
  /// Имя с серийником многоточием не режем — по серийнику ключи и
  /// различают. Поэтому состояние стоит рядом с именем, только пока
  /// влезает; не влезло — уходит в начало второй строки, а если и там
  /// тесно — на свою собственную. Ширину считаем заранее: иначе в узком
  /// окне одна строка списка выходила в два ряда, а соседняя в три.
  Widget _text(BuildContext context, Tk t, double width, bool canOpen) {
    final w = widget;
    final scaler = MediaQuery.textScalerOf(context);
    // Мерить надо тем же стилем, каким рисует Text: он подмешивает стиль
    // окружения (у Material там разрядка букв), и без него имя выходило
    // на несколько пикселей уже настоящего — и резалось многоточием.
    final around = DefaultTextStyle.of(context).style;
    double wide(String s, TextStyle style) {
      final p = TextPainter(
          text: TextSpan(text: s, style: around.merge(style)),
          textDirection: TextDirection.ltr,
          maxLines: 1,
          textScaler: scaler)
        ..layout();
      final v = p.width;
      p.dispose();
      return v;
    }

    final sc = w.stateColor ?? t.ink3;
    final nameStyle = ui(t, 12.5, weight: 600);
    final subStyle = ui(t, 11.5, color: t.ink3);
    final all = (w.compact ? w.notes.take(1) : w.notes).toList();
    final hot = [for (final n in all) if (n.$2) n];
    final hasState = w.state.isNotEmpty;
    final stateW = hasState ? 6 + 5 + wide(w.state, subStyle) : 0.0;
    final inline = !hasState || wide(w.name, nameStyle) + 8 + stateW <= width;
    final below = hasState && !inline;
    final sepW = wide(' · ', subStyle);
    final moreW = canOpen ? wide(tr('kl_more'), subStyle) + 4 + wide('›', subStyle) : 0.0;

    // Влезет ли нижняя строка: состояние (если ему не хватило места у
    // имени), заметки и «подробнее» — через точку.
    bool fits(bool withState, List<(String, bool)> ns) {
      var total = 0.0;
      var parts = 0;
      void add(double v) {
        total += (parts > 0 ? sepW : 0) + v;
        parts++;
      }

      if (withState) add(stateW);
      if (ns.isNotEmpty) add(wide(ns.map((n) => n.$1).join(' · '), subStyle));
      if (canOpen) add(moreW);
      return total <= width;
    }

    // Чем жертвуем, когда тесно, по порядку: спокойной заметкой (она есть
    // под «подробнее»), потом высотой — состояние, а за ним и тревожная
    // заметка уходят на свою строку. Тревожное не прячем никогда.
    var shown = all;
    var stateAlone = false, notesAlone = false;
    if (fits(below, all)) {
      // всё в одну строку
    } else if (fits(below, hot)) {
      shown = hot;
    } else if (below && fits(false, hot)) {
      shown = hot;
      stateAlone = true;
    } else {
      shown = hot;
      notesAlone = hot.isNotEmpty;
      stateAlone = below && !fits(true, const []);
    }

    final state = Row(mainAxisSize: MainAxisSize.min, children: [
      Container(width: 6, height: 6, decoration: BoxDecoration(shape: BoxShape.circle, color: sc)),
      const SizedBox(width: 5),
      Text(w.state, style: ui(t, 11.5, color: sc)),
    ]);
    InlineSpan notesSpan(bool lead) => TextSpan(children: [
          for (final (i, n) in shown.indexed) ...[
            if (i > 0 || lead) TextSpan(text: ' · ', style: subStyle),
            TextSpan(text: n.$1, style: ui(t, 11.5, color: n.$2 ? t.warn : t.ink3)),
          ],
        ]);
    final stateLast = below && !stateAlone;
    final notesLast = shown.isNotEmpty && !notesAlone;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Row(children: [
        Flexible(
          child: Text(w.name, style: nameStyle, maxLines: 1, overflow: TextOverflow.ellipsis),
        ),
        if (hasState && inline) ...[const SizedBox(width: 8), state],
      ]),
      if (stateAlone) ...[const SizedBox(height: 1), state],
      if (notesAlone) ...[
        const SizedBox(height: 1),
        Text.rich(notesSpan(false), maxLines: 1, overflow: TextOverflow.ellipsis),
      ],
      if (stateLast || notesLast || canOpen) ...[
        const SizedBox(height: 2),
        Row(children: [
          if (stateLast) state,
          if (notesLast)
            Flexible(
              child: Text.rich(notesSpan(stateLast), maxLines: 1, overflow: TextOverflow.ellipsis),
            ),
          if (canOpen) ...[
            Text(stateLast || notesLast ? ' · ${tr('kl_more')}' : tr('kl_more'), style: subStyle),
            const SizedBox(width: 4),
            AnimatedRotation(
              turns: _open ? .25 : 0,
              duration: const Duration(milliseconds: 200),
              curve: ease,
              child: Text('›', style: subStyle),
            ),
          ],
        ]),
      ],
    ]);
  }
}

/// Действие строкой: название, пояснение одной строкой, справа — состояние
/// словом (где оно есть) и «›».
class _ActRow extends StatelessWidget {
  final String title, sub;
  final String? note;
  final Color? noteColor;
  final bool danger;
  /// Низкое окно: пояснение уходит в подсказку, строка — в один ряд.
  final bool tight;
  final VoidCallback onTap;
  const _ActRow({
    super.key,
    required this.title,
    required this.sub,
    this.note,
    this.noteColor,
    this.danger = false,
    this.tight = false,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final row = _RowTap(
      label: title,
      onTap: onTap,
      child: Padding(
        padding: EdgeInsets.symmetric(horizontal: 12, vertical: tight ? 7 : 8),
        child: Row(children: [
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(title,
                  style: ui(t, 12.5, weight: 600, color: danger ? t.crit : t.ink),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis),
              if (!tight)
                Text(sub,
                    style: ui(t, 11.5, color: t.ink3),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis),
            ]),
          ),
          if (note != null) ...[
            const SizedBox(width: 8),
            Text(note!, style: ui(t, 11.5, color: noteColor ?? t.ink3)),
          ],
          const SizedBox(width: 8),
          Text('›', style: ui(t, 15, color: danger ? t.crit : t.ink3)),
        ]),
      ),
    );
    return tight
        ? Tooltip(message: sub, waitDuration: const Duration(milliseconds: 400), child: row)
        : row;
  }
}
