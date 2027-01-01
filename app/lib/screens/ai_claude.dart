// Всё про ИИ в одном месте.
//
// Авторизация Claude жила ПАРАМЕТРОМ внутри мастера прогона плейбука:
// найти её можно было, только начав прогон плейбука. Токен при этом —
// обычная вещь рабочего места, и человек ищет его там, где остальное
// про эту машину.
//
// Значение токена в приложение не заходит и здесь: поле отдаёт строку
// демону, тот кладёт её КРИТИЧНОЙ записью Vault — то есть каждый прогон
// с ней потребует PIN и касания.
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'ai_connect.dart';
import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import '../tabs.dart';
import '../theme.dart';
import '../widgets/kit.dart' show FChip, Lead;
import '../widgets/ui.dart';
import 'audit_sheet.dart';
import 'record_form.dart';

/// Карточка «Claude Code» для раздела «Рабочее место».
class ClaudeCard extends StatefulWidget {
  final AppModel model;
  final bool compact;
  const ClaudeCard({super.key, required this.model, required this.compact});

  @override
  State<ClaudeCard> createState() => _ClaudeCardState();
}

class _ClaudeCardState extends State<ClaudeCard> {
  static const _rec = 'claude-oauth';

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final have = widget.model.records.any((r) => r.name == _rec);
    return InfoCard(
      icon: 'cloud',
      compact: widget.compact,
      tint: have ? t.ok : null,
      title: tr('ai_claude'),
      sub: have ? '$_rec — ${tr('ai_claude_have')}' : tr('ai_claude_none'),
      actions: [
        Btn(have ? tr('ai_claude_again') : tr('ai_claude_auth'), solid: !have,
            onTap: () async {
          await authorizeClaude(context, widget.model);
          if (mounted) setState(() {});
        }),
        // Плейбук настройки на сервере лежит в библиотеке и вшит в бинарь;
        // отсюда просто открываем его, а не повторяем мастер прогона.
        Btn(tr('ai_open_pb'), icon: 'doc',
            onTap: () => widget.model.openTab(Tabs.play)),
      ],
    );
  }
}

Future<void> authorizeClaude(BuildContext context, AppModel model) async {
  final t = Theme.of(context).extension<Tk>()!;
  final ctrl = TextEditingController();
  await sheet(context, Column(mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    Text(tr('pb_tok_auth'), style: ui(t, 15, weight: 600)),
    const SizedBox(height: 7),
    Text(tr('pb_tok_how'), style: ui(t, 12.5, color: t.ink2)),
    const SizedBox(height: 10),
    TextField(
      controller: ctrl, autofocus: true, obscureText: true,
      style: mono(t, 12.5), cursorColor: t.acc,
      decoration: InputDecoration(
        hintText: 'sk-ant-…', hintStyle: ui(t, 12.5, color: t.ink3),
        isDense: true, filled: true, fillColor: t.surf,
        contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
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
      Btn(tr('save'), solid: true, sm: false, onTap: () async {
        final nav = Navigator.of(context);
        final r = await model.saveClaudeToken(ctrl.text);
        ctrl.clear();
        if (!context.mounted) return;
        if (r['ok'] == true) {
          toast(context, tr('pb_tok_saved'));
          nav.pop();
        } else {
          toast(context, errOf(r));
        }
      }),
    ]),
  ]));
  ctrl.dispose();
}

/// Сводка выдачи одной строкой: срок · область · флаги · Telegram · почта.
/// Одна на карточку в «Обмене» и на «Доступы»: два места, одни слова.
String aiGrantSummary(Map<String, dynamic> g) {
  final until = g['until'];
  final when = until == null
      ? tr('ai_mcp_until_lock')
      : '${tr('ai_mcp_until')} ${_hm(DateTime.fromMillisecondsSinceEpoch((until as num).toInt() * 1000))}';
  final sc = g['scope'] as Map<String, dynamic>? ?? const {};
  final vals = (sc['values'] as List? ?? const []).join(', ');
  final what = switch (sc['kind']) {
    'tags' => '${tr('ai_mcp_sc_tag')}: $vals',
    'cats' => '${tr('ai_mcp_sc_cat')}: $vals',
    'names' => vals,
    _ => tr('ai_mcp_sc_all'),
  };
  String res(String key, String allKey) {
    final l = [for (final x in (g[key] as List? ?? const [])) x.toString()];
    if (l.isEmpty) return '';
    final name = switch (key) { 'tg' => tr('acc_tg'), 'mail' => tr('acc_mail'), _ => tr('gg_title') };
    return ' · $name: ${l.contains('*') ? tr(allKey) : l.join(', ')}';
  }
  return '$when · $what'
      '${g['crit'] == true ? ' · ${tr('ai_mcp_once_on')}' : ''}'
      // Пропуск: обычный ssh агента входит на серверы сам, без касаний.
      '${g['pass'] is Map && g['pass']['valid'] == true ? ' · ${tr('ai_mcp_pass_on')}' : ''}'
      '${g['reveal'] == true ? ' · ${tr('ai_mcp_reveal_on')}' : ''}'
      '${g['edit'] == true ? ' · ${tr('ai_mcp_edit_on')}' : ''}'
      '${res('tg', 'acc_tg_all')}${res('mail', 'acc_mail_all')}${res('google', 'gg_all_acc')}'
      '${g['auto'] == true ? ' · ${tr('ai_mcp_auto_on')}' : ''}';
}

String _whoLine(String id) {
  final ls = liveSettings;
  if (ls == null) return id;
  final pos = ls.personPos(id);
  return pos.isEmpty ? ls.personName(id) : '${ls.personName(id)} — $pos';
}

String _hm(DateTime d) =>
    '${d.hour.toString().padLeft(2, '0')}:${d.minute.toString().padLeft(2, '0')}';

/// Карточка «Доступ для ИИ»: выдать Claude (через MCP, `agent mcp`)
/// доступ к Секретам на время и с областью, увидеть, что выдано, отозвать.
///
/// Сами секреты ИИ по умолчанию не видит: он ими ПОЛЬЗУЕТСЯ (вход на
/// сервер, переменная окружения команды), а значения вычищаются из
/// вывода. Показ значения — отдельный флажок, и каждый показ служба
/// подтверждает PIN и касанием. Выдача — тоже PIN и касание.
class AiAccessCard extends StatelessWidget {
  final AppModel model;
  final bool compact;
  const AiAccessCard({super.key, required this.model, required this.compact});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final grants = ((model.aiGrant?['grants'] as List?) ?? const [])
        .cast<Map<String, dynamic>>();
    final on = grants.isNotEmpty;
    final asks = model.aiRequest;
    return InfoCard(
      icon: 'shield',
      compact: compact,
      tint: on ? t.ok : null,
      warn: asks != null,
      title: tr('ai_mcp'),
      sub: on ? tr('ai_mcp_agents').replaceAll('%n', '${grants.length}') : tr('ai_mcp_off'),
      trailing: on ? StChip(tr('ai_mcp_on'), t.ok) : null,
      body: (!on && asks == null) ? null : Column(
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        if (asks != null)
          _row(t,
              tr('ai_mcp_asks').replaceAll('%s', (asks['agent'] as String?) ?? ''),
              (asks['reason'] as String?) ?? '',
              [
                Btn(tr('ai_mcp_look'), solid: true,
                    onTap: model.status.gate == Gate.unlocked
                        ? () => aiGrantSheet(context, model, request: asks)
                        : null),
              ]),
        for (final g in grants)
          _row(t, _whoLine((g['who'] as String?) ?? ''), aiGrantSummary(g), [
            Btn(tr('ai_mcp_change'),
                onTap: model.status.gate == Gate.unlocked
                    ? () => aiGrantSheet(context, model,
                        request: {'agent': g['who'], 'reason': ''})
                    : null),
            Btn(tr('ai_mcp_revoke'), danger: true,
                onTap: () => model.aiRevoke(who: g['who'] as String?)),
          ]),
      ]),
      actions: [
        // Подключить xFloat к Claude Code / Claude Desktop одной кнопкой.
        Btn(tr('ai_conn_btn'), icon: 'ai', quiet: true, onTap: () => connectAiAgent(context)),
        if (grants.length > 1)
          Btn(tr('ai_mcp_revoke_all'), danger: true, onTap: () => model.aiRevoke()),
        Btn(tr('au_ai'), icon: 'doc',
            onTap: () => auditSheet(context, model, aiOnly: true)),
      ],
    );
  }

  static Widget _row(Tk t, String title, String sub, List<Widget> btns) => Container(
        padding: const EdgeInsets.symmetric(vertical: 8),
        decoration: BoxDecoration(border: Border(top: BorderSide(color: t.lineSoft))),
        child: Row(children: [
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(title, style: ui(t, 12.5, weight: 600), overflow: TextOverflow.ellipsis),
            if (sub.isNotEmpty)
              Text(sub, style: ui(t, 11.5, color: t.ink2), maxLines: 2,
                  overflow: TextOverflow.ellipsis),
          ])),
          const SizedBox(width: 8),
          Wrap(spacing: 6, children: btns),
        ]),
      );
}

/// Сторож запросов доступа: агент представился через MCP
/// (xfloat_request_access) — открываем лист выдачи с его именем и
/// причиной. Закрыл лист — запрос снимается, агент получит отказ при
/// следующей проверке и спросит снова, если нужно.
class AiRequestLayer extends StatefulWidget {
  final AppModel model;
  const AiRequestLayer({super.key, required this.model});
  @override
  State<AiRequestLayer> createState() => _AiRequestLayerState();
}

class _AiRequestLayerState extends State<AiRequestLayer> {
  int? _shown;
  int? _pwShown;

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
    final pa = widget.model.aiPwAsk;
    final pat = (pa?['at'] as num?)?.toInt();
    if (pa != null && pat != null && pat != _pwShown && widget.model.status.gate == Gate.unlocked) {
      _pwShown = pat;
      WidgetsBinding.instance.addPostFrameCallback((_) async {
        if (!mounted) return;
        final t = Theme.of(context).extension<Tk>()!;
        final name = pa['record'] as String? ?? '';
        final go = await sheet<bool>(context, Column(mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Text(tr('ai_pw_ask_t').replaceAll('%s', pa['agent'] as String? ?? ''), style: ui(t, 15, weight: 600)),
          const SizedBox(height: 8),
          Text(tr('ai_pw_ask_s').replaceAll('%r', name).replaceAll('%w', pa['what'] as String? ?? ''),
              style: ui(t, 12.5, color: t.ink2)),
          const SizedBox(height: 14),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('later'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop(false)),
            const SizedBox(width: 8),
            Btn(tr('ai_pw_ask_go'), solid: true, sm: false, onTap: () => Navigator.of(context).pop(true)),
          ]),
        ]));
        await widget.model.aiPwAskDone();
        if (go == true && mounted) {
          final rec = widget.model.records.where((r) => r.name == name).firstOrNull;
          if (rec != null) await openRecordForm(context, widget.model, edit: rec, open: 'more');
        }
      });
    }
    final q = widget.model.aiRequest;
    final at = (q?['at'] as num?)?.toInt();
    // Выдать можно только на открытом Vault: на замке запрос ждёт.
    if (q == null || at == null || at == _shown ||
        widget.model.status.gate != Gate.unlocked) {
      return;
    }
    _shown = at;
    // Роль, которой агент назвался, — в «Доступы», рядом с его именем.
    final ls = liveSettings;
    if (ls != null && ls.rememberRole((q['agent'] as String?) ?? '', (q['role'] as String?) ?? '')) {
      ls.save();
    }
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      if (!mounted) return;
      final granted = await aiGrantSheet(context, widget.model, request: q);
      if (!granted) await widget.model.aiRequestDismiss();
    });
  }

  @override
  Widget build(BuildContext context) => const SizedBox.shrink();
}

/// Лист выдачи доступа. [request] — агент представился сам: его имя и
/// причина наверху, доступ записывается на него. Возвращает «выдан ли».
///
/// «Изменить» открывает этот же лист с именем агента: выдача перезаписывает
/// прежнюю целиком, поэтому лист начинается с того, что выдано сейчас, —
/// иначе правка одного флажка молча снимала бы остальные.
Future<bool> aiGrantSheet(BuildContext context, AppModel model,
    {Map<String, dynamic>? request}) async {
  final who = (request?['agent'] as String?) ?? '';
  final why = (request?['reason'] as String?) ?? '';
  // Что служба проверила сама (папка процесса MCP, клиент, номер), и номер
  // запроса: доступ уйдёт ровно этому процессу.
  final peer = request?['peer'] as Map<String, dynamic>?;
  final reqId = (request?['id'] as num?)?.toInt();
  final t = Theme.of(context).extension<Tk>()!;
  const mins = [60, 240, 0];
  final minLabels = [tr('ai_mcp_1h'), tr('ai_mcp_4h'), tr('ai_mcp_until_lock')];
  final tags = {for (final r in model.records) if ((r.tag ?? '').isNotEmpty) r.tag!}.toList()..sort();
  final cats = {for (final r in model.records) if (r.category.isNotEmpty) r.category}.toList()..sort();
  final kinds = ['all', if (tags.isNotEmpty) 'tags', if (cats.isNotEmpty) 'cats'];
  String kindLabel(String k) => switch (k) {
        'tags' => tr('ai_mcp_sc_tag'),
        'cats' => tr('ai_mcp_sc_cat'),
        _ => tr('ai_mcp_sc_all'),
      };
  var m = 0, k = 0, v = 0;
  var reveal = false;
  var edit = false;
  var once = true;
  var auto = liveSettings?.grantAuto ?? false;
  // Telegram и почта — отдельные ресурсы: пусто значит «закрыт».
  final tg = <String>{};
  final mail = <String>{};
  final google = <String>{};
  final now = ((model.aiGrant?['grants'] as List?) ?? const [])
      .cast<Map<String, dynamic>>()
      .where((g) => (g['who'] as String? ?? '') == who && who.isNotEmpty)
      .firstOrNull;
  if (now != null) {
    reveal = now['reveal'] == true;
    edit = now['edit'] == true;
    once = now['crit'] == true;
    auto = now['auto'] == true;
    tg.addAll([for (final x in (now['tg'] as List? ?? const [])) x.toString()]);
    mail.addAll([for (final x in (now['mail'] as List? ?? const [])) x.toString()]);
    google.addAll([for (final x in (now['google'] as List? ?? const [])) x.toString()]);
    final sc = now['scope'] as Map<String, dynamic>? ?? const {};
    final ki = kinds.indexOf(sc['kind'] as String? ?? 'all');
    if (ki > 0) {
      k = ki;
      final first = (sc['values'] as List? ?? const []).firstOrNull?.toString();
      final vi = (kinds[ki] == 'tags' ? tags : cats).indexOf(first ?? '');
      if (vi >= 0) v = vi;
    }
  }
  var tgOn = tg.isNotEmpty, mailOn = mail.isNotEmpty, ggOn = google.isNotEmpty;
  var simple = now == null;
  var preset = liveSettings?.grantPreset == 'full' ? 'full' : 'use';
  // Аккаунты, боты и ящики спрашиваем, только когда ресурс включили: за
  // чатами служба ходит в сеть, и держать лист ради них незачем.
  Future<List<_Grp>>? chatsF, boxesF, ggF;
  void pick(Set<String> sel, String x) {
    // «Все» и отдельные пункты взаимоисключающи: список с «*» и чем-то ещё
    // читался бы двусмысленно.
    if (x == '*') {
      final had = sel.contains('*');
      sel.clear();
      if (!had) sel.add('*');
    } else {
      sel.remove('*');
      sel.contains(x) ? sel.remove(x) : sel.add(x);
    }
  }
  // Внутри группы — то же правило: «весь аккаунт» снимает отдельные чаты.
  void pickIn(Set<String> sel, _Grp g, String x) {
    sel.remove('*');
    final all = '${g.id}/*';
    if (x == all) {
      final had = sel.contains(all);
      sel.removeWhere((v) => g.owns(v));
      if (!had) sel.add(all);
    } else {
      sel.remove(all);
      sel.contains(x) ? sel.remove(x) : sel.add(x);
    }
  }
  String grpLabel(Set<String> sel, _Grp g, String allKey) {
    if (sel.contains('*') || sel.contains('${g.id}/*')) return '${g.name}: ${tr(allKey)}';
    final n = sel.where(g.owns).length;
    return n > 0
        ? '${g.name}: ${tr('acc_picked').replaceAll('%n', '$n')}'
        : '${g.name}: ${tr('acc_pick_none')}';
  }
  final go = await sheet<bool>(context, StatefulBuilder(builder: (context, set) {
    final kind = kinds[k];
    final values = kind == 'tags' ? tags : kind == 'cats' ? cats : const <String>[];
    if (v >= values.length) v = 0;
    Widget resource(String title, String sub, bool on, ValueChanged<bool> onOn,
            Future<List<_Grp>>? groups, Set<String> sel,
            String allAllKey, String allKey, String emptyKey) =>
        SetRow(title, on ? sub : tr('acc_res_off'),
            trailing: Sw(on, onOn),
            below: !on
                ? null
                : FutureBuilder<List<_Grp>>(
                    future: groups,
                    builder: (context, snap) {
                      final list = snap.data ?? const <_Grp>[];
                      return Wrap(spacing: 8, runSpacing: 6,
                          crossAxisAlignment: WrapCrossAlignment.center, children: [
                        FChip(tr(allAllKey), sel.contains('*'), onTap: () => set(() => pick(sel, '*'))),
                        for (final g in list)
                          MultiDd(label: grpLabel(sel, g, allKey), icon: g.icon,
                              items: [
                                ('${g.id}/*', tr(allKey)),
                                ...g.items,
                                // Выдано раньше, а в списке сейчас нет (чат
                                // переименовали, старая выдача без аккаунта) —
                                // показываем, чтобы можно было снять.
                                for (final x in sel)
                                  if (g.owns(x) && x != '${g.id}/*' && !g.items.any((e) => e.$1 == x)) (x, x),
                              ],
                              selected: sel,
                              onToggle: (x) => set(() => pickIn(sel, g, x))),
                        if (snap.connectionState == ConnectionState.done && list.isEmpty)
                          Text(tr(emptyKey), style: ui(t, 11.5, color: t.ink3)),
                      ]);
                    }));
    final head = <Widget>[
      Text(who.isEmpty ? tr('ai_mcp_grant_t') : tr('ai_mcp_asks').replaceAll('%s', _whoLine(who)),
          style: ui(t, 15, weight: 600)),
      if (peer != null) ...[
        const SizedBox(height: 4),
        Text(tr(peer['app'] == true ? 'ai_mcp_peer_app' : 'ai_mcp_peer')
                .replaceAll('%c', '${peer['parent'] ?? ''}')
                .replaceAll('%p', '${peer['pid'] ?? ''}')
                .replaceAll('%d', '${peer['cwd'] ?? ''}'),
            style: ui(t, 11.5, color: t.ink3), maxLines: 2, overflow: TextOverflow.ellipsis),
      ],
      if (why.isNotEmpty) ...[
        const SizedBox(height: 6),
        Text('«$why»', style: ui(t, 12.5, color: t.ink), maxLines: 3, overflow: TextOverflow.ellipsis),
      ],
    ];
    final buttons = Row(mainAxisAlignment: MainAxisAlignment.end, children: [
      Btn(tr('cancel'), quiet: true, sm: false,
          onTap: () => Navigator.of(context).pop(false)),
      const SizedBox(width: 8),
      Btn(tr('ai_mcp_grant'), solid: true, sm: false,
          onTap: () => Navigator.of(context).pop(true)),
    ]);
    if (simple) {
      // Строка выбора: вся строка нажимается, отмеченная — с точкой.
      Widget opt(String id, String title, String sub) {
        final on = id == preset;
        return GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: () => set(() {
            if (id == 'custom') {
              simple = false;
            } else {
              preset = id;
            }
          }),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Padding(
                padding: const EdgeInsets.only(top: 1),
                child: Container(
                  width: 16, height: 16, alignment: Alignment.center,
                  decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      border: Border.all(
                          color: id == 'custom' ? Colors.transparent : on ? t.acc : t.ink3,
                          width: 1.5)),
                  child: on
                      ? Container(width: 8, height: 8,
                          decoration: BoxDecoration(shape: BoxShape.circle, color: t.acc))
                      : null,
                ),
              ),
              const SizedBox(width: 10),
              Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text(title, style: ui(t, 12.5, weight: 600, color: on ? t.ink : t.ink2)),
                const SizedBox(height: 2),
                Text(sub, style: ui(t, 11.5, color: t.ink3)),
              ])),
            ]),
          ),
        );
      }
      final rule = Container(height: 1, color: t.lineSoft);
      // Enter — выдать отмеченное: окно всплыло, рука на клавиатуре, дальше
      // PIN набирается с неё же.
      return Focus(
        autofocus: true,
        onKeyEvent: (_, e) {
          if (e is KeyDownEvent &&
              (e.logicalKey == LogicalKeyboardKey.enter ||
                  e.logicalKey == LogicalKeyboardKey.numpadEnter)) {
            Navigator.of(context).pop(true);
            return KeyEventResult.handled;
          }
          return KeyEventResult.ignored;
        },
        child: Column(mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          ...head,
          const SizedBox(height: 12),
          Container(
            decoration: BoxDecoration(
                color: t.surf2,
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: t.line)),
            child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              opt('full', tr('ai_mcp_p_full'), tr('ai_mcp_p_full_sub')),
              rule,
              opt('use', tr('ai_mcp_p_use'), tr('ai_mcp_p_use_sub')),
              rule,
              opt('custom', tr('ai_mcp_p_custom'), tr('ai_mcp_p_custom_sub')),
            ]),
          ),
          // «Только пользоваться» связь не открывает — и спрашивать не о чем.
          if (preset == 'full') ...[
            const SizedBox(height: 8),
            SetRow(tr('ai_mcp_auto'), tr('ai_mcp_auto_sub'),
                trailing: Sw(auto, (x) => set(() => auto = x))),
          ],
          const SizedBox(height: 10),
          Text(tr('ai_mcp_grant_how2'), style: ui(t, 11.5, color: t.ink3)),
          const SizedBox(height: 14),
          buttons,
        ]),
      );
    }
    return Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Flexible(child: SingleChildScrollView(child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      ...head,
      // Назад к трём строкам — только новому агенту: у «Изменить» простого
      // вида нет, там правят то, что уже выдано.
      if (now == null) ...[
        const SizedBox(height: 6),
        Align(
          alignment: Alignment.centerLeft,
          child: Btn(tr('ai_mcp_p_back'), quiet: true, onTap: () => set(() => simple = true)),
        ),
      ],
      const SizedBox(height: 7),
      Text(tr('ai_mcp_grant_how'), style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 12),
      Wrap(spacing: 8, runSpacing: 8, children: [
        PickDd(label: minLabels[m], icon: 'clock', items: minLabels,
            current: m, onPick: (i) => set(() => m = i)),
        PickDd(label: kindLabel(kind), icon: 'sliders',
            items: [for (final x in kinds) kindLabel(x)],
            current: k, onPick: (i) => set(() { k = i; v = 0; })),
        if (values.isNotEmpty)
          PickDd(label: values[v], icon: 'folder', items: values,
              current: v, onPick: (i) => set(() => v = i)),
      ]),
      const SizedBox(height: 12),
      SetRow(tr('ai_mcp_once'), tr('ai_mcp_once_sub'),
          trailing: Sw(once, (x) => set(() => once = x))),
      SetRow(tr('ai_mcp_reveal'), tr('ai_mcp_reveal_sub'),
          trailing: Sw(reveal, (x) => set(() => reveal = x))),
      SetRow(tr('ai_mcp_edit'), tr('ai_mcp_edit_sub'),
          trailing: Sw(edit, (x) => set(() => edit = x))),
      resource(tr('acc_tg'), tr('acc_tg_sub'), tgOn, (x) => set(() {
            tgOn = x;
            if (x && tg.isEmpty) tg.add('*');
            if (x) chatsF ??= _tgGroups(model);
          }), chatsF ?? (tgOn ? (chatsF = _tgGroups(model)) : null), tg, 'cm_all_acc', 'acc_tg_all',
          'acc_tg_none'),
      resource(tr('acc_mail'), tr('acc_mail_sub'), mailOn, (x) => set(() {
            mailOn = x;
            if (x && mail.isEmpty) mail.add('*');
            if (x) boxesF ??= _mailBoxes(model);
          }), boxesF ?? (mailOn ? (boxesF = _mailBoxes(model)) : null), mail, 'acc_mail_all', 'acc_mail_box_all',
          'acc_mail_none'),
      // Google — по аккаунтам и службам: отправка писем и доступ к
      // файлам — отдельными пунктами, по умолчанию закрыты.
      resource(tr('gg_title'), tr('gg_res_sub'), ggOn, (x) => set(() {
            ggOn = x;
            if (x && google.isEmpty) google.add('*');
            if (x) ggF ??= _googleAccounts(model);
          }), ggF ?? (ggOn ? (ggF = _googleAccounts(model)) : null), google, 'gg_all_acc', 'gg_acc_all',
          'gg_res_none'),
      if (tgOn || mailOn || ggOn)
        SetRow(tr('ai_mcp_auto'), tr('ai_mcp_auto_sub'),
            trailing: Sw(auto, (x) => set(() => auto = x))),
      ]))),
      const SizedBox(height: 14),
      buttons,
    ]);
  }));
  if (go != true) return false;
  // Простой выбор: состав зашит здесь, а не в настройках окна.
  if (simple) {
    final full = preset == 'full';
    m = full ? 2 : 0; // «пока не отзову» / «на 1 час»
    k = 0; // все записи
    once = true;
    reveal = full;
    edit = full;
    tgOn = mailOn = ggOn = full;
    for (final x in [tg, mail, google]) {
      x.clear();
      if (full) x.add('*');
    }
  }
  // Лист уже закрыт: пин-пад и сцена касания — поверх окна, не под листом.
  final kind = kinds[k];
  final values = kind == 'tags' ? [tags[v]] : kind == 'cats' ? [cats[v]] : <String>[];
  final r = await model.aiGrantAccess(
      minutes: mins[m], kind: kind, values: values, reveal: reveal, edit: edit,
      once: once, who: who, req: reqId,
      tg: tgOn ? tg.toList() : const [], mail: mailOn ? mail.toList() : const [],
      google: ggOn ? google.toList() : const [],
      auto: auto && (tgOn || mailOn || ggOn));
  if (r['ok'] == true && simple) {
    final ls = liveSettings;
    if (ls != null && (ls.grantPreset != preset || (preset == 'full' && ls.grantAuto != auto))) {
      ls.grantPreset = preset;
      if (preset == 'full') ls.grantAuto = auto;
      ls.save();
    }
  }
  // Доступ выдан, а пропуск на серверы ключ не подписал (не коснулись):
  // говорим прямо — иначе агент пойдёт на серверы и упрётся в касания.
  final passErr = '${r['pass_error'] ?? ''}';
  if (context.mounted) {
    toast(context, r['ok'] != true ? errOf(r)
        : passErr.isEmpty ? tr('ai_mcp_granted') : trs('ai_mcp_granted_nopass', passErr));
  }
  return r['ok'] == true;
}

/// Группа выбора в листе выдачи: аккаунт Telegram, бот или почтовый ящик.
/// Пункты — `<id>/<чат или папка>`; `bare` — аккаунт по умолчанию, ему
/// принадлежат и старые выдачи без «id/».
class _Grp {
  final String id, name, icon;
  final List<(String, String)> items;
  final bool bare;
  const _Grp(this.id, this.name, this.icon, this.items, {this.bare = false});

  bool owns(String v) {
    final x = v.toLowerCase();
    return x.startsWith('${id.toLowerCase()}/') || (bare && x != '*' && !x.contains('/'));
  }
}

/// Аккаунты и боты Telegram для выдачи. Бот уведомлений сюда не попадает:
/// агентам служба его не даёт ни при какой выдаче.
Future<List<_Grp>> _tgGroups(AppModel model) async {
  try {
    final r = await model.tgAccounts();
    final out = <_Grp>[];
    final users = [for (final a in (r['accounts'] as List? ?? const [])) if (a is Map) a];
    for (final (i, a) in users.indexed) {
      final id = '${a['account'] ?? ''}';
      if (id.isEmpty) continue;
      final me = (a['me'] as Map?) ?? const {};
      final name = '${a['title'] ?? ''}'.isNotEmpty
          ? '${a['title']}'
          : '${me['name'] ?? ''}'.isNotEmpty ? '${me['name']}' : id;
      final chats = a['state'] == 'ready' ? await model.tgChats(account: id, limit: 200) : const [];
      out.add(_Grp(id, name, 'user', [
        for (final c in chats)
          if ('${c['title'] ?? ''}'.isNotEmpty) ('$id/${c['title']}', '${c['title']}'),
      ], bare: i == 0));
    }
    for (final b in (r['bots'] as List? ?? const [])) {
      if (b is! Map || b['notify'] == true) continue;
      final id = '${b['account'] ?? ''}';
      if (id.isEmpty) continue;
      final chats = await model.tgChats(account: id, limit: 200);
      out.add(_Grp(id, '@${b['username'] ?? id}', 'prompt', [
        for (final c in chats)
          if ('${c['title'] ?? ''}'.isNotEmpty) ('$id/${c['title']}', '${c['title']}'),
      ]));
    }
    return out;
  } catch (_) {
    return const [];
  }
}

/// Ящики почты для выдачи: `<ящик>/*` и папки, если служба их назвала.
///
/// Служба отказала или ящиков нет — список пуст, и выдать можно только
/// «все ящики».
Future<List<_Grp>> _mailBoxes(AppModel model) async {
  try {
    return [
      for (final a in await model.mailAccounts())
        if ('${a['id'] ?? ''}'.isNotEmpty)
          _Grp('${a['id']}', '${a['title'] ?? ''}'.isNotEmpty ? '${a['title']}' : '${a['email'] ?? a['id']}', 'mail', [
            for (final f in (a['folders'] as List? ?? const []))
              if ((f is Map ? (f['path'] ?? f['name'] ?? '') : f).toString().isNotEmpty)
                ('${a['id']}/${f is Map ? (f['path'] ?? f['name']) : f}', '${f is Map ? (f['path'] ?? f['name']) : f}'),
          ]),
    ];
  } catch (_) {
    return const [];
  }
}

/// Аккаунты Google для выдачи: `<адрес>/*` и пункты по службам, которые
/// открыл вход. Отправка писем и доступ к файлам Диска — свои пункты.
Future<List<_Grp>> _googleAccounts(AppModel model) async {
  try {
    final st = await model.googleStatus();
    return [
      for (final a in (st['accounts'] as List? ?? const []))
        if (a is Map && '${a['email'] ?? ''}'.isNotEmpty)
          _Grp('${a['email']}', '${a['email']}', 'cloud', [
            for (final s in (a['services'] as List? ?? const []))
              ...switch ('$s') {
                'gmail' => [('${a['email']}/gmail', tr('gg_i_gmail')), ('${a['email']}/gmail#send', tr('gg_i_send'))],
                'drive' => [('${a['email']}/drive', tr('gg_i_drive')), ('${a['email']}/drive#share', tr('gg_i_share'))],
                'docs' => [('${a['email']}/docs', tr('gg_docs'))],
                'sheets' => [('${a['email']}/sheets', tr('gg_sheets'))],
                'calendar' => [('${a['email']}/calendar', tr('gg_cal'))],
                _ => const <(String, String)>[],
              },
          ]),
    ];
  } catch (_) {
    return const [];
  }
}

class AiConfirmLayer extends StatefulWidget {
  final AppModel model;
  const AiConfirmLayer({super.key, required this.model});
  @override
  State<AiConfirmLayer> createState() => _AiConfirmLayerState();
}

class _AiConfirmLayerState extends State<AiConfirmLayer> {
  bool _open = false;
  /// Отвеченные: до следующего опроса служба ещё присылает их в статусе.
  final Set<int> _done = {};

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
    if (!mounted || _open) return;
    // На замке не спрашиваем: окно ворот не место для решений об агенте,
    // а служба подождёт (или откажет агенту по сроку сама).
    if (widget.model.status.gate != Gate.unlocked) return;
    final ask = widget.model.aiConfirms
        .where((x) => !_done.contains((x['id'] as num?)?.toInt()))
        .firstOrNull;
    final id = (ask?['id'] as num?)?.toInt();
    if (ask == null || id == null) return;
    _open = true;
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      if (!mounted) {
        _open = false;
        return;
      }
      final res = await sheet<String>(context, _ConfirmSheet(model: widget.model, ask: ask));
      _done.add(id);
      // Закрыли мимо кнопок — значит «нет»: на критичном действии молчание
      // не может быть согласием. 'gone' — просьбу сняла сама служба.
      if (res != 'gone') {
        final r = await widget.model.aiConfirmAnswer(id, res == 'ok');
        if (mounted && r['ok'] != true) toast(context, errOf(r));
      }
      _open = false;
      _sync();
    });
  }

  @override
  Widget build(BuildContext context) => const SizedBox.shrink();
}

class _ConfirmSheet extends StatefulWidget {
  final AppModel model;
  final Map<String, dynamic> ask;
  const _ConfirmSheet({required this.model, required this.ask});
  @override
  State<_ConfirmSheet> createState() => _ConfirmSheetState();
}

class _ConfirmSheetState extends State<_ConfirmSheet> {
  int get _id => (widget.ask['id'] as num?)?.toInt() ?? -1;
  /// Лист уже закрыт кнопкой: пока он уезжает, ответ убирает просьбу из
  /// модели, и без этого флага `_watch` закрыл бы второй раз — уже
  /// чужой маршрут под листом.
  bool _closed = false;

  void _close(String v) {
    if (_closed) return;
    _closed = true;
    Navigator.of(context).pop(v);
  }

  @override
  void initState() {
    super.initState();
    widget.model.addListener(_watch);
  }

  @override
  void dispose() {
    widget.model.removeListener(_watch);
    super.dispose();
  }

  /// Служба сняла просьбу сама (истёк срок, агент ушёл) — лист убираем,
  /// иначе «Разрешить» отвечало бы на то, чего уже нет.
  void _watch() {
    if (!mounted || _closed) return;
    final alive = widget.model.aiConfirms.any((x) => (x['id'] as num?)?.toInt() == _id);
    if (!alive && ModalRoute.of(context)?.isCurrent == true) {
      _close('gone');
    } else if (alive) {
      setState(() {});
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final agent = (widget.ask['agent'] as String?) ?? '';
    final more = widget.model.aiConfirms.length - 1;
    // Тревога (сменился ключ сервера): красный заголовок, а главная
    // кнопка — «Не доверять». Подмену сервера нельзя пропустить одним
    // привычным нажатием на «Разрешить».
    final danger = widget.ask['danger'] == true;
    return Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Row(children: [
        const Lead('shield', on: true),
        const SizedBox(width: 11),
        Expanded(
          child: Text(
              danger
                  ? tr('hk_t')
                  : tr('aic_t').replaceAll('%s', agent.isEmpty ? tr('au_who_ai') : agent),
              style: ui(t, 15, weight: 600, color: danger ? t.crit : null)),
        ),
      ]),
      const SizedBox(height: 10),
      Flexible(
        child: SingleChildScrollView(
          child: SelectableText((widget.ask['text'] as String?) ?? '',
              style: ui(t, 12.5, color: t.ink)),
        ),
      ),
      const SizedBox(height: 8),
      Text(more > 0 ? '${tr('aic_s')} · ${tr('aic_more').replaceAll('%n', '$more')}' : tr('aic_s'),
          style: ui(t, 11.5, color: t.ink3)),
      const SizedBox(height: 14),
      if (danger)
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('hk_ok'), danger: true, sm: false,
              onTap: () => _close('ok')),
          const SizedBox(width: 8),
          Btn(tr('hk_no'), solid: true, sm: false,
              onTap: () => _close('no')),
        ])
      else
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('aic_no'), danger: true, sm: false,
              onTap: () => _close('no')),
          const SizedBox(width: 8),
          Btn(tr('aic_ok'), solid: true, sm: false,
              onTap: () => _close('ok')),
        ]),
    ]);
  }
}
