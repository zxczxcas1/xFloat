import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../tabs.dart';
import '../theme.dart';
import '../widgets/blocks.dart';
import '../widgets/kit.dart';
import '../widgets/ui.dart';
import 'people_access.dart';
import 'share_sheet.dart';

class PeoplePane extends StatefulWidget {
  final AppModel model;
  final bool compact;
  const PeoplePane({super.key, required this.model, required this.compact});

  @override
  State<PeoplePane> createState() => _PeoplePaneState();
}

/// Каналы передачи словом: «Telegram», «почта».
String shareKind(String k) => k == 'tg' ? 'Telegram' : tr('ppl_k_mail');

/// Какими каналами ушла передача: «Telegram + почта», «почта»,
/// «почта, одним письмом».
String shareHow(Map<String, dynamic> s) {
  final f = '${s['file_kind'] ?? ''}', p = '${s['phrase_kind'] ?? ''}';
  if (s['together'] == true) return tr(f == 'tg' ? 'ppl_k_tg_one' : 'ppl_k_mail_one');
  return f == p || p.isEmpty ? shareKind(f) : '${shareKind(f)} + ${shareKind(p)}';
}

/// Итог передачи: (слово, плохо ли).
(String, bool) shareStatus(Map<String, dynamic> s) => switch (s['status']) {
      'sent' => (tr('ppl_st_sent'), false),
      'file_only' => (tr('ppl_st_file_only'), true),
      'denied' => (tr('ppl_st_denied'), true),
      _ => (tr('ppl_st_failed'), true),
    };

class _PeoplePaneState extends State<PeoplePane> {
  List<Map<String, dynamic>> _people = const [];
  List<Map<String, dynamic>> _shares = const [];
  /// Где у кого вход на серверах: id человека → «host (login)».
  Map<String, List<String>> _access = const {};
  /// Сырые выдачи по людям — для листа «Доступ к серверам».
  Map<String, List<Map<String, dynamic>>> _grants = const {};
  bool _loaded = false;
  String? _err;
  String _q = '';
  /// Чью карточку переспрашиваем об удалении.
  String? _ask;

  AppModel get m => widget.model;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final r = await m.peopleList();
    if (!mounted) return;
    List<Map<String, dynamic>> list(Map<String, dynamic> from, String k) =>
        [for (final x in (from[k] as List? ?? const [])) if (x is Map<String, dynamic>) x];
    setState(() {
      _loaded = true;
      _err = r['ok'] == true ? null : errOf(r);
      _people = list(r, 'people');
      _shares = list(r, 'shares');
    });
    // Вход на серверах — вторым запросом: справочник не ждёт учёта.
    // Учёт служба сверяет при каждом чтении сервера в «Доступах».
    final a = await m.peopleAccess();
    if (!mounted) return;
    final access = <String, List<String>>{};
    final grants = <String, List<Map<String, dynamic>>>{};
    for (final g in list(a, 'grants')) {
      grants.putIfAbsent('${g['person']}', () => []).add(g);
      final port = (g['port'] as num?)?.toInt() ?? 22;
      final host = port == 22 || port == 0 ? '${g['host']}' : '${g['host']}:$port';
      access.putIfAbsent('${g['person']}', () => []).add('$host (${g['login']})');
    }
    setState(() {
      _access = access;
      _grants = grants;
    });
  }

  List<Map<String, dynamic>> _of(String id) => [for (final s in _shares) if (s['person'] == id) s];

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final c = widget.compact;
    final q = _q.trim().toLowerCase();
    final shown = [
      for (final p in _people)
        if (q.isEmpty ||
            '${personLabel(p)} ${personContacts(p)} ${p['git_login'] ?? ''}'.toLowerCase().contains(q))
          p,
    ];
    // Свежие передачи — выше: с кем работаем сейчас, тот и нужен.
    int last(Map<String, dynamic> p) => _of('${p['id']}').fold(0, (a, s) {
          final ts = (s['ts'] as num?)?.toInt() ?? 0;
          return ts > a ? ts : a;
        });
    shown.sort((a, b) => last(b).compareTo(last(a)));
    final pad = c ? 14.0 : 22.0;
    return ListView(
      padding: EdgeInsets.fromLTRB(pad, 14, pad, 24),
      children: [
        Row(children: [
          Text(tr('tab_people'), style: ui(t, 22, weight: 600)),
          const Spacer(),
          Btn(tr('acc_journal'), icon: 'doc', onTap: () => _journal(context)),
          const SizedBox(width: 6),
          Btn('', icon: 'rotate', tip: tr('acc_reload'), onTap: _load),
        ]),
        if (!c) ...[
          const SizedBox(height: 4),
          Text(tr('ppl_sub'), style: ui(t, fMeta, color: t.ink3)),
        ],
        if (_err != null) ...[
          const SizedBox(height: 10),
          Text(_err!, style: ui(t, 12.5, color: t.crit)),
        ],
        if (_people.length > 5) ...[
          const SizedBox(height: 10),
          FindField(hint: tr('ppl_find'), onChanged: (v) => setState(() => _q = v)),
        ],
        GlassBlock(
          icon: 'people',
          title: tr('ppl_block'),
          hint: tr('ppl_block_s'),
          n: _people.length,
          compact: c,
          action: c
              ? Btn('', icon: 'plus', tip: tr('ppl_new'), onTap: _add)
              : Btn(tr('ppl_new'), icon: 'plus', onTap: _add),
          empty: _loaded && _people.isEmpty ? BlockNote(tr('ppl_empty')) : null,
          rows: [for (final p in shown) _card(t, p)],
        ),
      ],
    );
  }

  Future<void> _add() async {
    final p = await personSheet(context, m);
    if (p != null && mounted) _load();
  }

  Widget _card(Tk t, Map<String, dynamic> p) {
    final c = widget.compact;
    final id = '${p['id']}';
    final shares = _of(id);
    final asking = _ask == id;
    final keys = '${p['ssh_pubkey'] ?? ''}'.split('\n').where((l) => l.trim().isNotEmpty).length;
    final meta = [
      personContacts(p),
      if ('${p['git_login'] ?? ''}'.isNotEmpty) 'Git: ${p['git_login']}',
      if (keys > 0) tr('ppl_ssh_n').replaceAll('%n', '$keys'),
    ].join(' · ');
    final has = <String, int>{};
    for (final s in shares) {
      final st = '${s['status'] ?? ''}';
      if (st != 'sent' && st != 'file_only') continue;
      final ts = (s['ts'] as num?)?.toInt() ?? 0;
      for (final r in (s['records'] as List? ?? const [])) {
        final k = '$r';
        if ((has[k] ?? 0) < ts) has[k] = ts;
      }
    }
    final recs = has.keys.toList()..sort((a, b) => has[b]!.compareTo(has[a]!));
    final servers = _access[id] ?? const <String>[];
    return Padding(
      padding: EdgeInsets.symmetric(vertical: c ? 6 : 8),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Row(children: [
          Lead('user', on: recs.isNotEmpty || servers.isNotEmpty),
          const SizedBox(width: 10),
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text.rich(
                TextSpan(children: [
                  TextSpan(text: '${p['name']}', style: ui(t, fBody, weight: 600)),
                  if ('${p['position'] ?? ''}'.isNotEmpty)
                    TextSpan(text: ' — ${p['position']}', style: ui(t, fBody, color: t.ink2)),
                ]),
                // В узком окне — в две строки: иначе обрезалась должность.
                maxLines: c ? 2 : 1, overflow: TextOverflow.ellipsis,
              ),
              if (!c)
                Text(meta, maxLines: 1, overflow: TextOverflow.ellipsis, style: ui(t, fMeta, color: t.ink3)),
            ]),
          ),
          const SizedBox(width: 6),
          if (asking) ...[
            Btn(tr('cancel'), quiet: true, onTap: () => setState(() => _ask = null)),
            const SizedBox(width: 6),
            Btn(tr('delete'), danger: true, onTap: () async {
              setState(() => _ask = null);
              final r = await m.personDelete(id);
              if (mounted && r['ok'] != true) toast(context, errOf(r));
              _load();
            }),
          ] else ...[
            Btn(c ? '' : tr('ppl_acc_btn'), icon: 'server', tip: c ? tr('ppl_acc_btn') : null,
                onTap: () async {
                  await peopleAccessSheet(context, m, p, _grants[id] ?? const []);
                  if (mounted) _load();
                }),
            const SizedBox(width: 6),
            c
                ? Btn('', icon: 'share', tip: tr('sh_btn'), onTap: () => _share(id))
                : Btn(tr('sh_btn'), icon: 'share', onTap: () => _share(id)),
            const SizedBox(width: 6),
            Btn('', icon: 'pencil', tip: tr('edit'), onTap: () async {
              final r = await personSheet(context, m, person: p);
              if (r != null && mounted) _load();
            }),
            // В узком окне удаление — в карточке человека: три кнопки
            // съедали имя.
            if (!c) ...[
              const SizedBox(width: 6),
              Btn('', icon: 'x', tip: tr('delete'), onTap: () => setState(() => _ask = id)),
            ],
          ],
        ]),
        // В узком окне подробности — во всю ширину под значком.
        if (c && !asking)
          Padding(
            padding: const EdgeInsets.only(top: 3),
            child: Text(meta, maxLines: 1, overflow: TextOverflow.ellipsis, style: ui(t, fMeta, color: t.ink3)),
          ),
        if (asking)
          Padding(
            padding: const EdgeInsets.only(top: 6, left: kLead + 10),
            child: Text(tr('ppl_del_q'), style: ui(t, fMeta, color: t.ink2)),
          )
        else ...[
          // Вход на серверах — ключами из карточки: при увольнении это
          // первое, что надо отозвать.
          if (servers.isNotEmpty)
            Padding(
              padding: EdgeInsets.only(top: 3, left: c ? 0 : kLead + 10),
              child: Row(children: [
                Ic('server', 12, t.acc),
                const SizedBox(width: 6),
                Expanded(
                  child: Text(trs('ppl_srv_access', servers.join(', ')),
                      maxLines: c ? 2 : 1, overflow: TextOverflow.ellipsis,
                      style: ui(t, fMeta, color: t.ink2)),
                ),
              ]),
            ),
          if (recs.isEmpty && servers.isEmpty)
            Padding(
              padding: EdgeInsets.only(top: 4, left: c ? 0 : kLead + 10),
              child: Text(tr('ppl_never'), style: ui(t, fMeta, color: t.ink3)),
            ),
          if (recs.isNotEmpty)
            Padding(
              padding: EdgeInsets.only(top: 6, left: c ? 0 : kLead + 10),
              child: Wrap(spacing: 6, runSpacing: 6, children: [
                for (final name in recs) _recChip(t, name, has[name]!),
              ]),
            ),
        ],
      ]),
    );
  }

  /// Запись, к которой у человека есть доступ: значок типа, имя, когда
  /// передали. Нажатие открывает её в «Секретах».
  Widget _recChip(Tk t, String name, int ts) {
    final r = m.records.where((x) => x.name == name).firstOrNull;
    final kind = r == null
        ? 'none'
        : r.creds.isNotEmpty
            ? (r.creds.where((a) => a.id == r.primary).firstOrNull ?? r.creds.first).kind
            : (r.auth.contains('ssh') ? 'ssh' : 'web');
    return Tooltip(
      message: trs('ppl_rec_when', shortWhen(ts)),
      waitDuration: const Duration(milliseconds: 400),
      child: GestureDetector(
        onTap: r == null
            ? null
            : () {
                m.openTab(Tabs.res);
                openCard.value = recCardKey(name);
              },
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 5),
          decoration: BoxDecoration(
            color: t.surf3.withValues(alpha: .7),
            borderRadius: BorderRadius.circular(chipRadius),
            border: Border.all(color: t.line),
          ),
          child: Row(mainAxisSize: MainAxisSize.min, children: [
            Ic(kindIcon(kind), 13, r == null ? t.ink3 : t.acc),
            const SizedBox(width: 6),
            Text(r == null ? trs('ppl_rec_gone', name) : name,
                style: ui(t, fMeta, color: r == null ? t.ink3 : t.ink)),
          ]),
        ),
      ),
    );
  }

  Widget _shareLine(Tk t, Map<String, dynamic> s, {required bool withWho}) {
    final (st, bad) = shareStatus(s);
    final recs = [for (final r in (s['records'] as List? ?? const [])) '$r'].join(', ');
    final how = shareHow(s);
    final by = '${s['by'] ?? ''}';
    return Tooltip(
      message: [
        if (s['together'] == true)
          '${tr('shs_both')}: ${s['file_via'] ?? ''}'
        else ...[
          '${tr('shs_file')}: ${s['file_via'] ?? ''}',
          '${tr('shs_phrase')}: ${s['phrase_via'] ?? ''}',
        ],
        if ('${s['error'] ?? ''}'.isNotEmpty) '${s['error']}',
      ].join('\n'),
      waitDuration: const Duration(milliseconds: 400),
      child: Padding(
        padding: EdgeInsets.only(top: 3, left: withWho || widget.compact ? 0 : kLead + 10),
        child: Text.rich(
          TextSpan(children: [
            TextSpan(text: '${shortWhen((s['ts'] as num?)?.toInt() ?? 0)}  ', style: mono(t, 10.5, color: t.ink3)),
            if (withWho) TextSpan(text: '${s['name'] ?? ''} · ', style: ui(t, fMeta, weight: 600, color: t.ink)),
            TextSpan(text: recs, style: ui(t, fMeta, color: t.ink)),
            // В узком окне каналы — в подсказке: строке хватает «что и дошло ли».
            TextSpan(text: widget.compact && !withWho ? '  · ' : '  · $how · ', style: ui(t, fMeta, color: t.ink3)),
            TextSpan(text: st, style: ui(t, fMeta, color: bad ? t.crit : t.ok)),
            if (by.isNotEmpty) TextSpan(text: ' · $by', style: ui(t, fMeta, color: t.acc)),
          ]),
          maxLines: withWho ? 2 : 1,
          overflow: TextOverflow.ellipsis,
        ),
      ),
    );
  }

  Future<void> _share(String id) async {
    await shareSheet(context, m, personId: id);
    if (mounted) _load();
  }

  /// Журнал передач — всех людей, новые первыми.
  Future<void> _journal(BuildContext context) async {
    final t = Theme.of(context).extension<Tk>()!;
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('ppl_journal_t'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 4),
      Text(tr('ppl_journal_s'), style: ui(t, fMeta, color: t.ink3)),
      const SizedBox(height: 10),
      if (_shares.isEmpty)
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 12),
          child: Text(tr('ppl_journal_none'), style: ui(t, 12.5, color: t.ink3)),
        )
      else
        Flexible(
          child: ListView(shrinkWrap: true, children: [
            for (final s in _shares)
              Container(
                padding: const EdgeInsets.symmetric(vertical: 4),
                decoration: BoxDecoration(border: Border(top: BorderSide(color: t.lineSoft))),
                child: _shareLine(t, s, withWho: true),
              ),
          ]),
        ),
      const SizedBox(height: 12),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
      ]),
    ]));
  }
}
