import 'dart:convert';

import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import '../theme.dart';
import '../widgets/blocks.dart';
import '../widgets/kit.dart';
import '../widgets/ui.dart';
import 'ai_claude.dart';
import 'ai_connect.dart';
import 'audit_sheet.dart';

class AccessPane extends StatefulWidget {
  final AppModel model;
  final AppSettings settings;
  final bool compact;
  const AccessPane({super.key, required this.model, required this.settings, required this.compact});

  @override
  State<AccessPane> createState() => _AccessPaneState();
}

/// Всё, что известно об одном получателе, сведённое из реестра.
class _Person {
  final String id;
  Map<String, dynamic>? grant; // действующая выдача
  Map<String, dynamic>? lastGrant; // последняя выдача из истории
  Map<String, dynamic>? lastAsk; // последний запрос доступа
  bool revoked = false; // последним событием был отзыв
  final Map<String, bool> keys = {}; // сервер → ключ стоит сейчас
  int last = 0; // последнее событие — для порядка карточек
  _Person(this.id);

  List<String> get keysOn => [for (final e in keys.entries) if (e.value) e.key];
}

class _AccessPaneState extends State<AccessPane> {
  Map<String, dynamic>? _reg;
  String? _err;
  String _grantSeen = '';

  @override
  void initState() {
    super.initState();
    _grantSeen = jsonEncode(widget.model.aiGrant);
    widget.model.addListener(_tick);
    widget.settings.addListener(_redraw);
    _load();
  }

  @override
  void dispose() {
    widget.model.removeListener(_tick);
    widget.settings.removeListener(_redraw);
    super.dispose();
  }

  void _redraw() {
    if (mounted) setState(() {});
  }

  /// Выдачу поменяли (здесь, в «Обмене», по сроку) — реестр устарел.
  void _tick() {
    final now = jsonEncode(widget.model.aiGrant);
    if (now != _grantSeen) {
      _grantSeen = now;
      _load();
    }
  }

  Future<void> _load() async {
    final r = await widget.model.accessRegistry();
    if (!mounted) return;
    // Роль, которой агент назвался, окно помнит само: служба держит её
    // только до перезапуска.
    var changed = false;
    for (final e in ((r['roles'] as Map?) ?? const {}).entries) {
      changed = widget.settings.rememberRole('${e.key}', '${e.value}') || changed;
    }
    if (changed) widget.settings.save();
    setState(() {
      if (r['ok'] == true) {
        _reg = r;
        _err = null;
      } else {
        _err = errOf(r);
      }
    });
  }

  List<Map<String, dynamic>> _list(String k) =>
      [for (final x in (_reg?[k] as List? ?? const [])) if (x is Map<String, dynamic>) x];

  /// Свести реестр по получателям: выдачи, история и ключи — в карточки.
  List<_Person> _people() {
    final by = <String, _Person>{};
    _Person of(String id) => by.putIfAbsent(id, () => _Person(id));
    for (final g in _list('grants')) {
      final p = of(((g['who'] ?? g['agent']) as String?) ?? '');
      p.grant = g;
      p.last = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    }
    // История — новыми вперёд: первое встреченное и есть последнее.
    for (final e in _list('history')) {
      final id = (e['agent'] as String?) ?? '';
      if (id.isEmpty || e['ok'] == false) continue;
      final p = of(id);
      final ts = (e['ts'] as num?)?.toInt() ?? 0;
      if (ts > p.last) p.last = ts;
      switch (e['ev']) {
        case 'ai_grant':
          p.lastGrant ??= e;
        case 'ai_request':
          p.lastAsk ??= e;
        case 'ai_revoke' when p.lastGrant == null:
          p.revoked = true;
      }
    }
    for (final e in _list('ssh_keys')) {
      final id = (e['agent'] as String?) ?? '';
      final host = (e['target'] as String?) ?? '';
      if (id.isEmpty || host.isEmpty || e['ok'] == false) continue;
      final p = of(id);
      if (e['ev'] == 'key_grant') p.keys.putIfAbsent(host, () => true);
      if (e['ev'] == 'key_revoke') p.keys.putIfAbsent(host, () => false);
    }
    final out = by.values.toList()
      ..sort((a, b) {
        if ((a.grant != null) != (b.grant != null)) return a.grant != null ? -1 : 1;
        return b.last.compareTo(a.last);
      });
    return out;
  }

  static String _when(int ts) {
    final d = DateTime.fromMillisecondsSinceEpoch(ts * 1000);
    String p(int v) => v.toString().padLeft(2, '0');
    return '${p(d.day)}.${p(d.month)} ${p(d.hour)}:${p(d.minute)}';
  }

  /// Срок выдачи коротко: «до 18:30» сегодня, иначе с датой.
  static String _until(Map<String, dynamic> g) {
    final u = (g['until'] as num?)?.toInt();
    if (u == null) return tr('ai_mcp_until_lock');
    final d = DateTime.fromMillisecondsSinceEpoch(u * 1000);
    final now = DateTime.now();
    final today = d.year == now.year && d.month == now.month && d.day == now.day;
    String p(int v) => v.toString().padLeft(2, '0');
    final hm = '${p(d.hour)}:${p(d.minute)}';
    return '${tr('ai_mcp_until')} ${today ? hm : '${p(d.day)}.${p(d.month)} $hm'}';
  }

  /// Область выдачи: (подпись строки, что открыто). Папки — путём
  /// через «›», как в Секретах.
  static (String, String) _scope(Map<String, dynamic> g) {
    final sc = g['scope'] as Map<String, dynamic>? ?? const {};
    final vals = [for (final x in (sc['values'] as List? ?? const [])) '$x'];
    return switch (sc['kind']) {
      'tags' => (tr('acc_r_folders'), vals.map((v) => tagSegs(tagStore[v]?.name ?? v).join(' › ')).join(', ')),
      'cats' => (tr('acc_r_cats'), vals.map((v) => catStore[v]?.name ?? v).join(', ')),
      'names' => (tr('acc_r_scope'), vals.join(', ')),
      _ => (tr('acc_r_scope'), tr('ai_mcp_sc_all')),
    };
  }

  static String _rights(Map<String, dynamic> g) {
    final r = [
      if (g['reveal'] == true) tr('ai_mcp_reveal_on'),
      if (g['edit'] == true) tr('ai_mcp_edit_on'),
      if (g['crit'] == true) tr('ai_mcp_once_on'),
    ];
    return r.isEmpty ? tr('acc_r_use') : r.join(' · ');
  }

  static String _res(Map<String, dynamic> g, String key, String allKey) {
    final l = [for (final x in (g[key] as List? ?? const [])) '$x'];
    return l.contains('*') ? tr(allKey) : l.join(', ');
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final people = _people();
    final c = widget.compact;
    final pad = c ? 14.0 : 22.0;
    final m = widget.model;
    final unlocked = m.status.gate == Gate.unlocked;
    final req = m.aiRequest;
    final asks = m.aiConfirms;
    final pending = <Widget>[
      if (req != null) _ask(t,
          who: '${req['agent'] ?? ''}',
          text: '${req['reason'] ?? ''}',
          kind: tr('aip_req_access'),
          no: () => m.aiRequestDismiss(),
          yes: unlocked ? () async {
            await aiGrantSheet(context, m, request: req);
            _load();
          } : null,
          yesLabel: tr('aip_grant')),
      for (final a in asks) _ask(t,
          who: '${a['agent'] ?? ''}',
          text: '${a['text'] ?? ''}',
          kind: tr('aip_req_confirm'),
          no: () => _answer((a['id'] as num?)?.toInt(), false),
          yes: () => _answer((a['id'] as num?)?.toInt(), true),
          yesLabel: tr('aic_ok')),
    ];
    return ListView(
      padding: EdgeInsets.fromLTRB(pad, 14, pad, 24),
      children: [
        Row(crossAxisAlignment: CrossAxisAlignment.center, children: [
          Text(tr('tab_ai'), style: ui(t, 22, weight: 600)),
          const Spacer(),
          // Лента событий — в Журнале: здесь справочник, а не история.
          Btn(tr('acc_journal'), icon: 'doc',
              onTap: () => auditSheet(context, widget.model, aiOnly: true)),
          const SizedBox(width: 6),
          Btn('', icon: 'rotate', tip: tr('acc_reload'), onTap: _load),
        ]),
        if (!c) ...[
          const SizedBox(height: 4),
          Text(tr('acc_sub'), style: ui(t, fMeta, color: t.ink3)),
        ],
        if (_err != null) ...[
          const SizedBox(height: 12),
          Text(_err!, style: ui(t, 12.5, color: t.crit)),
        ],
        // Запросы — только когда они есть: пустой блок «ничего не ждут»
        // съедал бы место карточек.
        if (pending.isNotEmpty)
          GlassBlock(icon: 'wait', title: tr('aip_pending'), hint: tr('aip_pending_s'),
              n: pending.length, compact: c, rows: pending),
        GlassBlock(
          icon: 'ai',
          title: tr('aip_agents'),
          hint: tr('aip_agents_s'),
          n: people.where((p) => p.grant != null).length,
          compact: c,
          empty: _reg != null && people.isEmpty ? BlockNote(tr('acc_empty')) : null,
          rows: [for (final p in people) _card(t, p)],
        ),
        // Подключить xFloat к Claude Code / Claude Desktop одной кнопкой —
        // там, где агентов и ищут.
        const SizedBox(height: 10),
        Align(alignment: Alignment.centerLeft,
            child: Btn(tr('ai_conn_btn'), icon: 'ai', quiet: true,
                onTap: () => connectAiAgent(context))),
      ],
    );
  }

  Future<void> _answer(int? id, bool ok) async {
    if (id == null) return;
    final r = await widget.model.aiConfirmAnswer(id, ok);
    if (mounted && r['ok'] != true) toast(context, errOf(r));
  }

  /// Строка запроса агента: кто, что просит, «Нет» / «Да».
  Widget _ask(Tk t,
      {required String who,
      required String text,
      required String kind,
      required VoidCallback no,
      required VoidCallback? yes,
      required String yesLabel}) {
    final name = who.isEmpty ? tr('au_who_ai') : widget.settings.personName(who);
    final c = widget.compact;
    final buttons = [
      Btn(tr('aic_no'), danger: true, onTap: no),
      const SizedBox(width: 6),
      Btn(yesLabel, solid: true, onTap: yes),
    ];
    // В узком окне кнопки — строкой ниже: рядом с ними текст сжимался
    // в колонку по слову.
    return Padding(
      padding: EdgeInsets.symmetric(vertical: c ? 6 : 8),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          const Lead('prompt', on: true),
          const SizedBox(width: 10),
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text.rich(TextSpan(children: [
                TextSpan(text: name, style: ui(t, fBody, weight: 600)),
                TextSpan(text: ' · $kind', style: ui(t, fMeta, color: t.ink3)),
              ]), maxLines: c ? 2 : 1, overflow: TextOverflow.ellipsis),
              if (text.isNotEmpty)
                Text(text, maxLines: c ? 2 : 3, overflow: TextOverflow.ellipsis,
                    style: ui(t, fMeta, color: t.ink2)),
            ]),
          ),
          if (!c) ...[const SizedBox(width: 6), ...buttons],
        ]),
        if (c)
          Padding(
            padding: const EdgeInsets.only(top: 6),
            child: Row(mainAxisAlignment: MainAxisAlignment.end, children: buttons),
          ),
      ]),
    );
  }

  Widget _card(Tk t, _Person p) {
    final s = widget.settings;
    final g = p.grant;
    final on = g != null;
    final unlocked = widget.model.status.gate == Gate.unlocked;
    final name = p.id.isEmpty ? tr('acc_any_agent') : s.personName(p.id);
    final pos = s.personPos(p.id);
    final facts = <(String, String)>[];
    if (g != null) {
      facts.add(_scope(g));
      facts.add((tr('acc_r_rights'), _rights(g)));
      if (_res(g, 'tg', 'acc_tg_all').isNotEmpty) facts.add((tr('acc_tg'), _res(g, 'tg', 'acc_tg_all')));
      if (_res(g, 'mail', 'acc_mail_all').isNotEmpty) facts.add((tr('acc_mail'), _res(g, 'mail', 'acc_mail_all')));
    } else if (p.lastGrant case final lg?) {
      // Выдачи нет — показываем последнюю: что именно ему открывали.
      facts.add((tr('acc_r_last'),
          '${_when((lg['ts'] as num?)?.toInt() ?? 0)} · ${(lg['detail'] as String?) ?? ''}'));
    }
    // Зачем просил — и у действующего, и у прошлого: так видно, под
    // какую работу доступ.
    if (p.lastAsk case final la?) {
      final why = (la['detail'] as String?) ?? '';
      facts.add((tr('acc_r_asked'),
          '${_when((la['ts'] as num?)?.toInt() ?? 0)}${why.isEmpty ? '' : ' · «$why»'}'));
    }
    if (p.keysOn.isNotEmpty) facts.add((tr('acc_r_ssh'), p.keysOn.join(', ')));

    final status = on
        ? StChip(_until(g), t.ok)
        : StChip(tr(p.revoked ? 'acc_st_revoked' : (p.lastGrant != null ? 'acc_st_off' : 'acc_st_never')), t.ink3);

    // Строка блока «Агенты» — как строки «Связи»: без своей рамки, под
    // общим стеклом раздела.
    return Padding(
      padding: EdgeInsets.symmetric(vertical: widget.compact ? 6 : 9),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Row(children: [
          Lead('ai', on: on),
          const SizedBox(width: 10),
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              // В две строки: в узком окне «Имя — должность» иначе
              // обрезалось как раз на должности.
              Text.rich(
                TextSpan(children: [
                  TextSpan(text: name, style: ui(t, fBody, weight: 600)),
                  if (pos.isNotEmpty)
                    TextSpan(text: ' — $pos', style: ui(t, fBody, color: t.ink2)),
                ]),
                maxLines: 2, overflow: TextOverflow.ellipsis,
              ),
              Text(tr('acc_kind_ai'), style: ui(t, fMeta, color: t.ink3)),
            ]),
          ),
          const SizedBox(width: 8),
          status,
        ]),
        // В узком окне факты — одним абзацем во всю ширину: столбик
        // «подпись · значение» на каждый уводил нижние карточки под край.
        if (facts.isNotEmpty && widget.compact)
          Padding(
            padding: const EdgeInsets.only(top: 6),
            child: Text.rich(
              TextSpan(children: [
                for (final (i, (k, v)) in facts.indexed) ...[
                  if (i > 0) TextSpan(text: ' · ', style: ui(t, fMeta, color: t.ink3)),
                  TextSpan(text: '$k: ', style: ui(t, fMeta, color: t.ink3)),
                  TextSpan(text: v, style: ui(t, fMeta, color: on ? t.ink : t.ink2)),
                ],
              ]),
              maxLines: 3, overflow: TextOverflow.ellipsis,
            ),
          ),
        if (facts.isNotEmpty && !widget.compact) const SizedBox(height: 8),
        if (!widget.compact)
        for (final (k, v) in facts)
          Padding(
            padding: const EdgeInsets.only(top: 3, left: kLead + 10),
            child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
              SizedBox(width: widget.compact ? 74 : 92, child: Text(k, style: ui(t, fMeta, color: t.ink3))),
              Expanded(
                child: Text(v, maxLines: 2, overflow: TextOverflow.ellipsis,
                    style: ui(t, fMeta, color: on ? t.ink : t.ink2)),
              ),
            ]),
          ),
        const SizedBox(height: 8),
        Row(children: [
          if (!widget.compact) const SizedBox(width: kLead + 10),
          if (p.id.isNotEmpty)
            Btn(tr(on ? 'ai_mcp_change' : 'acc_again'),
                onTap: unlocked
                    ? () async {
                        await aiGrantSheet(context, widget.model,
                            request: {'agent': p.id, 'reason': ''});
                        _load();
                      }
                    : null),
          if (on) ...[
            const SizedBox(width: 6),
            Btn(tr('ai_mcp_revoke'), danger: true, onTap: () async {
              await widget.model.aiRevoke(who: p.id);
              _load();
            }),
          ],
          const Spacer(),
          if (p.id.isNotEmpty)
            Btn('', icon: 'pencil', tip: tr('rename'), onTap: () => _rename(p.id)),
        ]),
      ]),
    );
  }

  /// «Переименовать»: как называть и кем работает. Пустое имя — снова
  /// как агент назвался сам.
  Future<void> _rename(String id) async {
    final t = Theme.of(context).extension<Tk>()!;
    final s = widget.settings;
    final cur = s.people[id] ?? const {};
    final name = TextEditingController(text: cur['name'] ?? '');
    final pos = TextEditingController(text: cur['pos'] ?? '');
    final role = (cur['role'] ?? '').trim();
    InputDecoration deco(String hint) => InputDecoration(hintText: hint, isDense: true, filled: true,
        fillColor: t.surf,
        enabledBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.line)),
        focusedBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.acc)));
    final ok = await sheet<bool>(context, Builder(builder: (context) => Column(
        mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('rename'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 4),
      Text(id, maxLines: 1, overflow: TextOverflow.ellipsis, style: mono(t, 10.5, color: t.ink3)),
      const SizedBox(height: 12),
      Text(tr('acc_name'), style: ui(t, fMeta, color: t.ink2)),
      const SizedBox(height: 4),
      TextField(controller: name, autofocus: true, style: ui(t, 12.5), cursorColor: t.acc,
          decoration: deco(id)),
      const SizedBox(height: 10),
      Text(tr('acc_pos'), style: ui(t, fMeta, color: t.ink2)),
      const SizedBox(height: 4),
      TextField(controller: pos, style: ui(t, 12.5), cursorColor: t.acc,
          onSubmitted: (_) => Navigator.of(context).pop(true),
          decoration: deco(role.isNotEmpty ? role : tr('acc_pos_hint'))),
      if (role.isNotEmpty) ...[
        const SizedBox(height: 4),
        Text(tr('acc_role_from').replaceAll('%s', role), style: ui(t, fTag, color: t.ink3)),
      ],
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop(false)),
        const SizedBox(width: 8),
        Btn(tr('save'), solid: true, sm: false, onTap: () => Navigator.of(context).pop(true)),
      ]),
    ])));
    if (ok == true) {
      final m = s.people[id] ??= {};
      m['name'] = name.text.trim();
      m['pos'] = pos.text.trim();
      s.save();
    }
    name.dispose();
    pos.dispose();
  }
}
