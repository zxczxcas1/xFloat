// Рабочее место: как ЭТА машина обменивается состоянием с другими.
//
// Раздел заведён потому, что перенос и синхронизация жили в «Ключах» и
// путали: они возят Vault, плейбуки, журнал и настройки — то есть говорят
// про машину, а не про железку. «Ключи» после этого остались тем, чем
// называются: управлением аппаратными ключами.
import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../platform.dart' as plat;
import '../theme.dart';
import '../widgets/pin_pad.dart';
import '../widgets/ui.dart';
import 'ai_claude.dart';

class WorkPane extends StatelessWidget {
  final AppModel model;
  /// Настройки рабочего места: синк может привезти общие (серверы,
  /// категории, теги, реестр «чем открывать»), и приложение обязано
  /// перечитать файл — иначе покажет старое и затрёт новое первым же
  /// сохранением.
  final AppSettings settings;
  final bool compact;
  const WorkPane({super.key, required this.model, required this.settings,
      required this.compact});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return ListView(
      padding: EdgeInsets.fromLTRB(compact ? 13 : 18, 18, compact ? 13 : 18, 26),
      children: [
        Row(crossAxisAlignment: CrossAxisAlignment.end, children: [
          Text(tr('tab_work'), style: ui(t, compact ? 15 : 18, weight: 600)),
          const SizedBox(width: 11),
          if (!compact)
            Padding(
              padding: const EdgeInsets.only(bottom: 2),
              child: Text(tr('work_sub'), style: ui(t, 12.5, color: t.ink3)),
            ),
        ]),
        const SizedBox(height: 14),

        // Конфликты синка — первыми: они уже случились.
        FutureBuilder<List<SyncConflict>>(
          future: model.syncConflicts(),
          builder: (context, snap) {
            final n = snap.data ?? const [];
            if (n.isEmpty) return const SizedBox.shrink();
            return Padding(
              padding: const EdgeInsets.only(bottom: 11),
              child: InfoCard(
                icon: 'diff', warn: true, compact: compact,
                title: '${tr('cf_card')} · ${n.length}',
                sub: tr('cf_card_s'),
                actions: [
                  Btn(tr('cf_resolve'), solid: true,
                      onTap: () => resolveConflicts(context, model)),
                ],
              ),
            );
          },
        ),

        // Сломанный синк — пунктом с действием, а не молчанием: тихий
        // отказ автосинка по кругу снаружи выглядит вечной загрузкой.
        if (model.status.syncError != null)
          Padding(
            padding: const EdgeInsets.only(bottom: 11),
            child: InfoCard(
              icon: 'globe', warn: true, compact: compact,
              title: tr('gs_err_card'),
              sub: model.status.syncError!,
              actions: [
                Btn(tr('gs_setup'), solid: true,
                    onTap: () => _gitSetup(context, t)),
                Btn(tr('gs_run'), onTap: () => _gitSync(context, t)),
              ],
            ),
          ),
        // Настроенный синк выглядел так же, как ненастроенный, — карточка
        // молчала о состоянии, и человек не знал, всё ли получилось.
        InfoCard(
          icon: 'globe', compact: compact,
          title: tr('gs_card'),
          sub: model.status.syncOn && model.status.syncError == null
              ? tr('gs_sub_on')
              : tr('gs_sub'),
          actions: [
            Btn(tr('gs_setup'), onTap: () => _gitSetup(context, t)),
            Btn(tr('gs_run'), onTap: () => _gitSync(context, t)),
          ],
        ),
        const SizedBox(height: 11),
        InfoCard(
          icon: 'doc', compact: compact,
          title: tr('mig_card'), sub: tr('mig_sub'),
          actions: [
            Btn(tr('mig_export'), onTap: () => _exportBundle(context)),
            Btn(tr('mig_import'), onTap: () => _importBundle(context, t)),
          ],
        ),
        const SizedBox(height: 11),
        // Принять переданное: другой человек поделился записями — файл
        // + фраза (отдаётся у него в карточке записи, «Поделиться»).
        InfoCard(
          icon: 'diff', compact: compact,
          title: tr('sh_in_card'), sub: tr('sh_in_sub'),
          actions: [
            Btn(tr('sh_in_btn'), onTap: () => _shareIn(context, t)),
          ],
        ),

        // ИИ. Авторизация Claude была спрятана параметром внутри мастера
        // прогона плейбука — найти её можно было, только начав прогон.
        const SizedBox(height: 18),
        Text(tr('ai_grp').toUpperCase(), style: lbl(t)),
        const SizedBox(height: 8),
        ClaudeCard(model: model, compact: compact),
        const SizedBox(height: 10),
        AiAccessCard(model: model, compact: compact),
      ],
    );
  }

  /// Принять переданные записи: файл + фраза → свой Vault. Занятые
  /// имена не затираются — приехавшее получает суффикс, и отчёт это
  /// называет.
  Future<void> _shareIn(BuildContext context, Tk t) async {
    final path = await plat.pickFile(tr('sh_in_pick'), exts: ['xfs']);
    if (path == null || !context.mounted) return;
    final ctrl = TextEditingController();
    final phrase = await sheet<String>(context, Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('sh_in_phrase_t'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 7),
      Text(tr('sh_in_phrase_s'), style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 10),
      TextField(
        controller: ctrl, autofocus: true, maxLines: 2,
        style: mono(t, 12.5), cursorColor: t.acc,
        onSubmitted: (v) => Navigator.of(context).pop(v),
        decoration: InputDecoration(
          hintText: tr('sh_in_phrase_hint'),
          hintStyle: ui(t, 11.5, color: t.ink3),
          isDense: true, filled: true, fillColor: t.surf,
          contentPadding: const EdgeInsets.all(10),
          enabledBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9),
              borderSide: BorderSide(color: t.line)),
          focusedBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9),
              borderSide: BorderSide(color: t.acc)),
        ),
      ),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false,
            onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn(tr('sh_in_go'), solid: true, sm: false,
            onTap: () => Navigator.of(context).pop(ctrl.text)),
      ]),
    ]));
    if (phrase == null || phrase.trim().isEmpty || !context.mounted) return;
    final r = await model.shareImport(path, phrase);
    if (!context.mounted) return;
    if (r['ok'] != true) {
      toast(context, errOf(r));
      return;
    }
    final renamed = (r['renamed'] as List?)?.cast<String>() ?? const [];
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('sh_in_done'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 10),
      KvRow(tr('sh_in_added'), '${r['added']}'),
      if (renamed.isNotEmpty) ...[
        const SizedBox(height: 6),
        Text('${tr('sh_in_renamed')}:', style: ui(t, 12.5, color: t.ink2)),
        for (final n in renamed)
          Text('· $n', style: ui(t, 11.5, color: t.ink3)),
      ],
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('close'), sm: false,
            onTap: () => Navigator.of(context).pop()),
      ]),
    ]));
  }

    /// Собрать перенос в выбранную папку и показать файл рядом.
  Future<void> _exportBundle(BuildContext context) async {
    final dir = await plat.pickFolder(tr('mig_where'));
    if (dir == null || !context.mounted) return;
    final path = '$dir/xfloat-perenos.xfb';
    final r = await model.exportBundle(path);
    if (!context.mounted) return;
    if (r['ok'] == true) {
      toast(context, tr('mig_done'));
      await plat.revealFile(path);
    } else {
      toast(context, errOf(r));
    }
  }

  /// Применить перенос. На замке демон честно просит PIN — это и есть
  /// первый запуск на новой машине; итог показываем листом с числами.
  Future<void> _importBundle(BuildContext context, Tk t) async {
    final path = await plat.pickFile(tr('mig_pick'), exts: ['xfb']);
    if (path == null || !context.mounted) return;
    var r = await model.importBundle(path);
    if (r['need'] == 'pin' && context.mounted) {
      final d = await askPin(context, tr('mig_pin_t'), tr('mig_pin_s'),
          token: model.status.isToken);
      if (d == null || !context.mounted) return;
      r = await model.importBundle(path, digits: d);
    }
    if (!context.mounted) return;
    if (r['ok'] != true) {
      toast(context, errOf(r));
      return;
    }
    // Синк мог привезти общие настройки (серверы, категории, теги,
    // реестр) — демон переписал файл, и приложение обязано перечитать
    // его, иначе покажет старое и затрёт новое первым же сохранением.
    if (r['settings_written'] == true) settings.reload();
    final conflicts = (r['conflicts'] as List?)?.cast<String>() ?? const [];
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('mig_applied'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 10),
      KvRow(tr('mig_records'), '${r['records']}'),
      KvRow(tr('mig_took'), '${r['took_theirs']}'),
      KvRow(tr('mig_pb'), '${r['playbooks_added']} / ${r['playbooks_updated']}'),
      KvRow(tr('mig_runs'), '${r['runs_added']}'),
      // Настройки рабочего места служба возит и о результате докладывает,
      // а отчёт про них молчал. На чистой машине это ровно то, что
      // изменилось: серверы и категории приехали, а табличка показывала
      // одни нули и читалась как «ничего не произошло».
      KvRow(tr('gs_settings'),
          tr(r['settings_written'] == true ? 'gs_set_yes' : 'gs_set_no')),
      if (conflicts.isNotEmpty) ...[
        const SizedBox(height: 10),
        Text(tr('mig_conflicts'), style: ui(t, 11.5, color: t.warn)),
        const SizedBox(height: 4),
        for (final n in conflicts)
          Text('· $n', style: mono(t, 10.5, color: t.ink2)),
      ],
      const SizedBox(height: 12),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        if (conflicts.isNotEmpty)
          Btn(tr('cf_resolve'), onTap: () async {
            Navigator.of(context).pop();
            await resolveConflicts(context, model);
          }),
        const Spacer(),
        Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
      ]),
    ]));
  }

  /// Настройка git-синка: адрес репозитория и имя записи с токеном.
  /// Сам токен через приложение не ходит — он обычная запись Vault.
  Future<void> _gitSetup(BuildContext context, Tk t) async {
    final cur = await model.gitSyncConfig();
    if (!context.mounted) return;
    final url = TextEditingController(text: cur['url'] as String? ?? '');
    final rec = TextEditingController(text: cur['token_record'] as String? ?? '');
    var auto = cur['auto'] == true;
    var syncSettings = cur['settings'] != false;
    // Настроен ли синк уже — от этого зависит, есть ли из него выход.
    final configured = (cur['url'] as String? ?? '').isNotEmpty;
    var offAsk = false;
    // Пока служба держит своё окно открытым, кнопка обязана показывать,
    // что ждёт: иначе человек жмёт её второй раз и получает второе окно.
    var tokenBusy = false;
    var tokenOk = false;
    final tok = TextEditingController();
    InputDecoration deco(String h) => InputDecoration(
          hintText: h, hintStyle: ui(t, 12.5, color: t.ink3),
          isDense: true,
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
        Text(tr('gs_card'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 12),
        Text(tr('gs_name').toUpperCase(), style: lbl(t)),
        const SizedBox(height: 5),
        TextField(controller: rec, style: ui(t, 12.5), cursorColor: t.acc,
            decoration: deco('git-sync-token')),
        const SizedBox(height: 10),
        Text(tr('gs_url').toUpperCase(), style: lbl(t)),
        const SizedBox(height: 5),
        TextField(controller: url, style: mono(t, 12.5), cursorColor: t.acc,
            decoration: deco('https://git.example.com/you/xfloat-sync.git')),
        const SizedBox(height: 10),
        Text(tr('gs_tok_field').toUpperCase(), style: lbl(t)),
        const SizedBox(height: 5),
        TextField(controller: tok, obscureText: true,
            style: mono(t, 12.5), cursorColor: t.acc,
            decoration: deco(tr('gs_tok_hint'))),
        const SizedBox(height: 7),
        Row(children: [
          Btn(tokenBusy ? tr('gs_tok_wait2') : tr('gs_tok_check'),
              icon: 'key',
              onTap: tokenBusy ? null : () async {
                if (tok.text.trim().isEmpty) {
                  toast(context, tr('gs_tok_need'));
                  return;
                }
                setSheet(() => tokenBusy = true);
                final r = await model.gitToken(url.text.trim(),
                    rec.text.trim().isEmpty ? 'git-sync-token' : rec.text.trim(),
                    token: tok.text);
                if (!context.mounted) return;
                setSheet(() => tokenBusy = false);
                if (r['ok'] == true) {
                  setSheet(() {
                    rec.text = r['record'] as String? ?? '';
                    tok.clear();
                    tokenOk = true;
                  });
                  toast(context, tr('gs_tok_ok'));
                } else {
                  toast(context, errOf(r));
                }
              }),
          const SizedBox(width: 9),
          if (tokenOk || (rec.text.trim().isNotEmpty && tok.text.isEmpty))
            Expanded(
              child: Text('${tr('gs_tok_have')} · ${rec.text.trim()}',
                  style: ui(t, 11.5, color: t.ok),
                  overflow: TextOverflow.ellipsis),
            ),
        ]),
        const SizedBox(height: 12),
        Row(children: [
          Expanded(child: Text(tr('gs_auto'), style: ui(t, 12.5, color: t.ink2))),
          Sw(auto, (v) => setSheet(() => auto = v)),
        ]),
        const SizedBox(height: 10),
        // Настройки рабочего места. Тема и масштаб не ездят никогда —
        // это свойство КОНКРЕТНОГО компьютера, и навязывать их другому
        // было бы неприятной неожиданностью. Что именно едет, названо
        // прямо здесь: иначе тумблер «настройки» ничего не обещает.
        Row(children: [
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start,
              children: [
            Text(tr('gs_set'), style: ui(t, 12.5, color: t.ink2)),
            const SizedBox(height: 2),
            Text(tr('gs_set_s'), style: ui(t, 11.5, color: t.ink3)),
          ])),
          const SizedBox(width: 10),
          Sw(syncSettings, (v) => setSheet(() => syncSettings = v)),
        ]),
        const SizedBox(height: 14),
        // Выход из настройки. Настроив синк, отказаться от него было
        // нечем — только удалив файл руками; настройка без выхода это
        // ловушка. Спрашиваем один раз и прямо говорим, чего НЕ будет:
        // репозиторий цел, другие машины продолжают синхронизироваться.
        if (offAsk) ...[
          Container(
            padding: const EdgeInsets.all(11),
            decoration: BoxDecoration(
              color: t.warn.withValues(alpha: .12),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: t.warn.withValues(alpha: .45)),
            ),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(tr('gs_off_q'), style: ui(t, 12.5, weight: 600)),
              const SizedBox(height: 5),
              Text(tr('gs_off_s'), style: ui(t, 11.5, color: t.ink2)),
            ]),
          ),
          const SizedBox(height: 12),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('cancel'), quiet: true, sm: false,
                onTap: () => setSheet(() => offAsk = false)),
            const SizedBox(width: 8),
            Btn(tr('tr_disable'), danger: true, sm: false, onTap: () async {
              final r = await model.gitSyncOff();
              if (!context.mounted) return;
              Navigator.of(context).pop();
              toast(context, r['ok'] == true
                  ? tr('gs_off_done')
                  : (errOf(r)));
            }),
          ]),
        ] else
          Row(children: [
            if (configured)
              Btn(tr('gs_off'), danger: true, sm: false,
                  onTap: () => setSheet(() => offAsk = true)),
            const Spacer(),
            Btn(tr('cancel'), quiet: true, sm: false,
                onTap: () => Navigator.of(context).pop()),
            const SizedBox(width: 8),
            Btn(tr('save'), solid: true, sm: false, onTap: () async {
              // Вставленный, но не проверенный токен «Сохранить» молча
              // выбрасывал (ревизия): сперва проверяем и кладём его.
              if (tok.text.trim().isNotEmpty) {
                final tk = await model.gitToken(url.text.trim(),
                    rec.text.trim().isEmpty ? 'git-sync-token' : rec.text.trim(),
                    token: tok.text);
                if (!context.mounted) return;
                if (tk['ok'] != true) {
                  toast(context, errOf(tk));
                  return;
                }
                rec.text = tk['record'] as String? ?? rec.text;
                tok.clear();
              }
              final r = await model.gitSyncConfig(
                  url: url.text.trim(), tokenRecord: rec.text.trim(), auto: auto,
                  settings: syncSettings);
              if (!context.mounted) return;
              Navigator.of(context).pop();
              toast(context, r['ok'] == true
                  ? tr('gs_saved')
                  : (errOf(r)));
            }),
          ]),
      ]);
    }));
  }

  /// Запустить синк и показать итог теми же числами, что у импорта.
  /// Перезапись репозитория состоянием этой машины — с предупреждением.
  Future<void> _gitResetSheet(BuildContext context, Tk t, String why) async {
    await sheet(context, StatefulBuilder(builder: (context, setSheet) {
      return Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('gs_reset_t'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 6),
        Text(why, style: ui(t, 12.5, color: t.ink2)),
        const SizedBox(height: 12),
        Container(
          padding: const EdgeInsets.all(11),
          decoration: BoxDecoration(
            color: t.warn.withValues(alpha: .12),
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: t.warn.withValues(alpha: .45)),
          ),
          child: Text(
            tr('gs_reset_s'),
            style: ui(t, 11.5, color: t.ink2),
          ),
        ),
        const SizedBox(height: 14),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('cancel'), quiet: true, sm: false,
              onTap: () => Navigator.of(context).pop()),
          const SizedBox(width: 8),
          Btn(tr('gs_reset_go'), danger: true, sm: false, onTap: () async {
            final r = await model.gitSync(reset: true);
            if (!context.mounted) return;
            Navigator.of(context).pop();
            toast(context, r['ok'] == true
                ? tr('gs_reset_ok')
                : (errOf(r)));
          }),
        ]),
      ]);
    }));
  }

  Future<void> _gitSync(BuildContext context, Tk t) async {
    final r = await model.gitSync();
    if (!context.mounted) return;
    if (r['ok'] != true) {
      if (r['need'] == 'config') {
        await _gitSetup(context, t);
        return;
      }
      final err = errOf(r);
      // Демон помечает случай, который чинится ровно одним действием, —
      // предлагаем его кнопкой. Раньше здесь показывался тост с командой
      // терминала, и это был тупик: состояние создаёт мастер потери
      // ключа, живущий в приложении, а чинилось оно только в терминале.
      if (err.startsWith('NEED_RESET')) {
        await _gitResetSheet(context, t, err.replaceFirst('NEED_RESET: ', ''));
        return;
      }
      toast(context, err);
      return;
    }
    // Синк привёз общие настройки — приложение обязано перечитать файл.
    // Ровно эта строка стояла в импорте (и комментарий при ней говорил
    // про СИНК), а в самом синке её не было. Значит после синхронизации
    // окно показывало старые серверы и категории и затирало привезённые
    // первым же сохранением — путь, которым пользуются каждый день.
    if (r['settings_written'] == true) settings.reload();
    final conflicts = (r['conflicts'] as List?)?.cast<String>() ?? const [];
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('gs_done'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 4),
      Text(r['pushed'] == true ? tr('gs_pushed') : tr('gs_fresh'),
          style: ui(t, 11.5, color: t.ink3)),
      const SizedBox(height: 10),
      KvRow(tr('mig_records'), '${r['records']}'),
      KvRow(tr('mig_took'), '${r['took_theirs']}'),
      KvRow(tr('mig_pb'), '${r['playbooks_added']} / ${r['playbooks_updated']}'),
      KvRow(tr('mig_runs'), '${r['runs_added']}'),
      KvRow(tr('gs_settings'),
          tr(r['settings_written'] == true ? 'gs_set_yes' : 'gs_set_no')),
      if (conflicts.isNotEmpty) ...[
        const SizedBox(height: 10),
        Text(tr('mig_conflicts'), style: ui(t, 11.5, color: t.warn)),
        const SizedBox(height: 4),
        for (final n in conflicts)
          Text('· $n', style: mono(t, 10.5, color: t.ink2)),
      ],
      const SizedBox(height: 12),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        if (conflicts.isNotEmpty)
          Btn(tr('cf_resolve'), onTap: () async {
            Navigator.of(context).pop();
            await resolveConflicts(context, model);
          }),
        const Spacer(),
        Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
      ]),
    ]));
  }
}

/// Разрешение конфликтов синка: по каждому имени — «оставить своё» или
/// «взять чужое». В Vault до решения лежит НАШ вариант (так их сводит
/// демон), поэтому «оставить своё» просто забывает конфликт. Функция
/// верхнего уровня — зовётся и из итогов синка, и из карточки Ключей.
Future<void> resolveConflicts(BuildContext context, AppModel model) async {
  final t = Theme.of(context).extension<Tk>()!;
  await sheet(context, StatefulBuilder(builder: (context, setSheet) {
    return FutureBuilder<List<SyncConflict>>(
      future: model.syncConflicts(),
      builder: (context, snap) {
        final names = snap.data ?? const [];
        return Column(mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Text(tr('cf_title'), style: ui(t, 15, weight: 600)),
          const SizedBox(height: 4),
          Text(tr('cf_hint'), style: ui(t, 11.5, color: t.ink3)),
          const SizedBox(height: 10),
          if (snap.connectionState != ConnectionState.done)
            Center(child: Padding(padding: const EdgeInsets.all(16),
                child: SizedBox(width: 16, height: 16,
                    child: CircularProgressIndicator(strokeWidth: 2, color: t.acc))))
          else if (names.isEmpty)
            Text(tr('cf_none'), style: ui(t, 12.5, color: t.ok))
          else
            for (final c in names)
              Container(
                margin: const EdgeInsets.only(bottom: 8),
                padding: const EdgeInsets.all(11),
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(11),
                  border: Border.all(color: t.lineSoft),
                ),
                child: Wrap(spacing: 6, runSpacing: 8,
                    crossAxisAlignment: WrapCrossAlignment.center, children: [
                  SizedBox(width: double.infinity,
                      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                        Text(c.name, style: mono(t, 12.5, color: t.ink),
                            overflow: TextOverflow.ellipsis),
                        const SizedBox(height: 2),
                        Text(c.source, style: ui(t, 11.5, color: t.ink3)),
                        const SizedBox(height: 8),
                        _ConflictTable(c),
                      ])),
                  Btn(tr('cf_ours'), onTap: () async {
                    await model.syncResolve(c.name, 'ours');
                    setSheet(() {});
                  }),
                  Btn(c.takeLabel, solid: true, onTap: () async {
                    final r = await model.syncResolve(c.name, 'theirs');
                    if (context.mounted && r['ok'] != true) {
                      toast(context, errOf(r));
                    }
                    setSheet(() {});
                  }),
                ]),
              ),
          const SizedBox(height: 12),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
          ]),
        ]);
      },
    );
  }));
}

class _ConflictTable extends StatelessWidget {
  final SyncConflict c;
  const _ConflictTable(this.c);

  static String _at(int s) {
    if (s <= 0) return '—';
    final d = DateTime.fromMillisecondsSinceEpoch(s * 1000);
    String two(int v) => v.toString().padLeft(2, '0');
    return '${two(d.day)}.${two(d.month)} ${two(d.hour)}:${two(d.minute)}';
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final newer = c.hereAt == c.thereAt ? 0 : (c.hereAt > c.thereAt ? 1 : 2);
    Widget row(String what, String a, String b,
        {bool head = false, bool aNew = false, bool bNew = false}) {
      TextStyle st(bool hot) => head
          ? ui(t, 10.5, weight: 600, color: t.ink3)
          : ui(t, 11.5, color: hot ? t.acc : t.ink2);
      return Padding(
        padding: const EdgeInsets.only(bottom: 3),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Expanded(flex: 4, child: Text(what, style: head ? st(false) : ui(t, 11.5, color: t.ink3))),
          Expanded(flex: 3, child: Text(a, style: st(aNew))),
          Expanded(flex: 3, child: Text(b, style: st(bNew))),
        ]),
      );
    }

    final nw = ' · ${tr('cf_newer')}';
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      row('', tr('cf_col_here').toUpperCase(), c.thereShort.toUpperCase(), head: true),
      row(tr('cf_edited'), _at(c.hereAt) + (newer == 1 ? nw : ''),
          _at(c.thereAt) + (newer == 2 ? nw : ''),
          aNew: newer == 1, bNew: newer == 2),
      for (final (w, a, b) in c.diff) row(w, a, b),
      if (newer == 0)
        Padding(
          padding: const EdgeInsets.only(top: 2),
          child: Text(tr('cf_same_time'), style: ui(t, 11.5, color: t.ink3)),
        ),
    ]);
  }
}
