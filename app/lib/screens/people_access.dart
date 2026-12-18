
import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import '../theme.dart';
import '../widgets/blocks.dart';
import '../widgets/kit.dart';
import '../widgets/ui.dart';
import 'share_sheet.dart';

/// Логин по имени, как у службы: «Иван Петров» → ivan.
String loginFromName(String name) {
  const m = {
    'а': 'a', 'б': 'b', 'в': 'v', 'г': 'g', 'д': 'd', 'е': 'e', 'ё': 'e', 'э': 'e', 'ж': 'zh', 'з': 'z',
    'и': 'i', 'й': 'i', 'ы': 'i', 'к': 'k', 'л': 'l', 'м': 'm', 'н': 'n', 'о': 'o', 'п': 'p', 'р': 'r',
    'с': 's', 'т': 't', 'у': 'u', 'ф': 'f', 'х': 'h', 'ц': 'ts', 'ч': 'ch', 'ш': 'sh', 'щ': 'sch',
    'ю': 'yu', 'я': 'ya', 'ъ': '', 'ь': '',
  };
  final first = name.trim().split(RegExp(r'\s+')).first.toLowerCase();
  final b = StringBuffer();
  for (final ch in first.split('')) {
    if (m.containsKey(ch)) {
      b.write(m[ch]);
    } else if (RegExp(r'[a-z0-9]').hasMatch(ch)) {
      b.write(ch);
    }
  }
  final s = b.toString();
  return RegExp(r'^[a-z][a-z0-9_-]{0,31}$').hasMatch(s) ? s : '';
}

/// SSH-серверы, на которые можно выдать личный доступ: (запись, вход).
List<(VaultRecord, Access)> accessTargets(AppModel m) => [
      for (final r in m.records)
        for (final a in r.creds)
          if (a.kind == 'ssh' && !r.desc.contains('xfloat-access:')) (r, a),
    ];

Future<void> peopleAccessSheet(BuildContext context, AppModel m, Map<String, dynamic> person,
    List<Map<String, dynamic>> grants) async {
  final cards = await sheet<List<String>>(context, _AccessBody(model: m, person: person, grants: grants));
  if (cards == null || cards.isEmpty || !context.mounted) return;
  // Доступ выдан — сразу «Поделиться» с готовыми карточками (сервер и,
  // если он за промежуточным хостом, сам промежуточный).
  await shareSheet(context, m, names: cards, personId: '${person['id']}');
}

class _AccessBody extends StatefulWidget {
  final AppModel model;
  final Map<String, dynamic> person;
  final List<Map<String, dynamic>> grants;
  const _AccessBody({required this.model, required this.person, required this.grants});

  @override
  State<_AccessBody> createState() => _AccessBodyState();
}

class _AccessBodyState extends State<_AccessBody> {
  late final _login = TextEditingController(text: loginFromName('${widget.person['name']}'));
  late List<Map<String, dynamic>> _grants = [...widget.grants];
  final Set<String> _pick = {};
  String _q = '';
  bool _busy = false;
  String? _status;
  String? _err;

  AppModel get m => widget.model;
  String get _pid => '${widget.person['id']}';

  @override
  void dispose() {
    _login.dispose();
    super.dispose();
  }

  String _key(VaultRecord r, Access a) => '${r.name}#${a.id}';

  /// Выданные через карточку (у них есть запись сервера) — их и отзываем.
  List<Map<String, dynamic>> get _mine => [for (final g in _grants) if ('${g['record'] ?? ''}'.isNotEmpty) g];

  Future<void> _grant() async {
    final targets = [for (final x in accessTargets(m)) if (_pick.contains(_key(x.$1, x.$2))) x];
    if (targets.isEmpty || _busy) return;
    setState(() {
      _busy = true;
      _err = null;
    });
    final cards = <String>[];
    final bad = <String>[];
    for (final (r, a) in targets) {
      setState(() => _status = trs('ppl_acc_doing', r.name));
      final res = await m.personAccessGrant(_pid, r.name, a.id, _login.text.trim());
      if (!mounted) return;
      if (res['ok'] == true) {
        for (final c in (res['cards'] as List? ?? [res['card']])) {
          if (!cards.contains('$c')) cards.add('$c');
        }
      } else {
        bad.add('${r.name}: ${errOf(res)}');
      }
    }
    if (cards.isNotEmpty && bad.isEmpty) {
      Navigator.of(context).pop(cards);
      return;
    }
    setState(() {
      _busy = false;
      _status = null;
      _err = bad.join('\n');
    });
    // Часть выдана: карточку всё равно можно отправить.
    if (cards.isNotEmpty) {
      toast(context, tr('ppl_acc_partial'));
      Navigator.of(context).pop(cards);
    }
  }

  Future<void> _revoke({String record = ''}) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _err = null;
      _status = tr('ppl_acc_revoking');
    });
    final res = await m.personAccessRevoke(_pid, record: record);
    if (!mounted) return;
    final removed = [for (final x in (res['removed'] as List? ?? const [])) if (x is Map) '${x['server']}'];
    final failed = [for (final x in (res['failed'] as List? ?? const [])) if (x is Map) '${x['server']}: ${x['error']}'];
    final a = await m.peopleAccess();
    if (!mounted) return;
    setState(() {
      _busy = false;
      _status = null;
      _grants = [
        for (final g in (a['grants'] as List? ?? const []))
          if (g is Map<String, dynamic> && '${g['person']}' == _pid) g
      ];
      _err = failed.isNotEmpty ? failed.join('\n') : (removed.isEmpty && res['ok'] != true ? errOf(res) : null);
    });
    if (removed.isNotEmpty) toast(context, trs('ppl_acc_revoked', removed.join(', ')));
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final name = '${widget.person['name']}';
    final targets = accessTargets(m);
    final mine = _mine;
    final granted = {for (final g in mine) '${g['record']}'};
    return Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(trs('ppl_acc_t', name), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 4),
      Text(tr('ppl_acc_s'), style: ui(t, fMeta, color: t.ink3)),
      Flexible(
        child: SingleChildScrollView(
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            if (mine.isNotEmpty) ...[
              _label(t, tr('ppl_acc_have'),
                  trail: Btn(tr('ppl_acc_revoke_all'), icon: 'x', danger: true, onTap: _busy ? null : () => _revoke())),
              for (final g in mine)
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 4),
                  child: Row(children: [
                    Ic('server', 15, t.acc),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text.rich(TextSpan(children: [
                        TextSpan(text: '${g['record']}'.split('#').first, style: ui(t, 12.5, weight: 600)),
                        TextSpan(text: '  ${g['login']}@${g['host']}', style: ui(t, fMeta, color: t.ink3)),
                      ]), maxLines: 1, overflow: TextOverflow.ellipsis),
                    ),
                    Btn(tr('ppl_acc_revoke'), quiet: true,
                        onTap: _busy ? null : () => _revoke(record: '${g['record']}'.split('#').first)),
                  ]),
                ),
            ],
            _label(t, tr('ppl_acc_give')),
            if (targets.isEmpty)
              Text(tr('ppl_acc_no_srv'), style: ui(t, fMeta, color: t.ink3))
            else ...[
              // Серверов много — поиск по имени и адресу; список целиком,
              // прокручивается вместе с окном (вложенный короткий список
              // прятал половину серверов).
              if (targets.length > 8)
                Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: TextField(
                    key: const Key('ppl_acc_find'),
                    style: ui(t, 12.5), cursorColor: t.acc,
                    decoration: fieldDeco(t, tr('ppl_acc_find')),
                    onChanged: (v) => setState(() => _q = v.trim().toLowerCase()),
                  ),
                ),
              for (final (r, a) in targets)
                if (_q.isEmpty || _pick.contains(_key(r, a)) ||
                    '${r.name} ${a.label} ${a.addr} ${r.addr} ${a.jump}'.toLowerCase().contains(_q))
                  _target(t, r, a, granted.contains(_key(r, a))),
            ],
            const SizedBox(height: 8),
            Row(children: [
              SizedBox(width: 130, child: Text(tr('ppl_acc_login'), style: ui(t, fMeta, color: t.ink2))),
              Expanded(
                child: TextField(controller: _login, enabled: !_busy, style: mono(t, 12.5), cursorColor: t.acc,
                    decoration: fieldDeco(t, tr('ppl_acc_login_h'))),
              ),
            ]),
            if (_status != null) ...[
              const SizedBox(height: 8),
              Text(_status!, style: ui(t, fMeta, color: t.ink2)),
            ],
            if (_err != null && _err!.isNotEmpty) ...[
              const SizedBox(height: 8),
              Text(_err!, style: ui(t, 12.5, color: t.crit)),
            ],
          ]),
        ),
      ),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn(_busy ? tr('ppl_acc_busy') : tr('ppl_acc_go'), icon: 'share', solid: true, sm: false,
            onTap: _pick.isNotEmpty && !_busy && _login.text.trim().isNotEmpty ? _grant : null),
      ]),
    ]);
  }

  Widget _target(Tk t, VaultRecord r, Access a, bool already) {
    final k = _key(r, a);
    final via = a.jump.trim();
    final addr = a.addr.isNotEmpty ? a.addr : r.addr;
    final on = _pick.contains(k);
    return Opacity(
      opacity: already ? .55 : 1,
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 3),
        child: Row(children: [
          Ic('server', 15, on ? t.acc : t.ink3),
          const SizedBox(width: 8),
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(a.label.isEmpty ? r.name : '${r.name} · ${a.label}',
                  maxLines: 1, overflow: TextOverflow.ellipsis, style: ui(t, 12.5, weight: 600)),
              Text(already ? tr('ppl_acc_already') : (via.isEmpty ? addr : trs('ppl_acc_via', via).replaceFirst('%a', addr)),
                  maxLines: 1, overflow: TextOverflow.ellipsis, style: ui(t, fMeta, color: t.ink3)),
            ]),
          ),
          if (!already)
            Sw(on, (v) => setState(() => v ? _pick.add(k) : _pick.remove(k))),
        ]),
      ),
    );
  }

  Widget _label(Tk t, String text, {Widget? trail}) => Padding(
        padding: const EdgeInsets.only(top: 12, bottom: 6),
        child: Row(children: [
          Expanded(child: Text(text.toUpperCase(), style: ui(t, fMeta, weight: 600, color: t.ink3))),
          ?trail,
        ]),
      );
}
