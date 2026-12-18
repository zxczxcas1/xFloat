
import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../theme.dart';
import '../widgets/blocks.dart';
import '../widgets/ui.dart';

/// Возраст на выбор: сразу, час, сутки, неделя.
const ruleAges = [0, 1, 24, 168];
const _ageKeys = ['mr_age_0', 'mr_age_1h', 'mr_age_1d', 'mr_age_7d'];

Map<String, dynamic> _match(Map r) => ((r['match'] as Map?) ?? const {}).cast<String, dynamic>();

String _s(Map m, String k) => '${m[k] ?? ''}'.trim();

/// Возраст словами: «сразу», «старше 1 сут», «старше 6 ч».
String ruleAge(int h) => h == 0
    ? tr('mr_age_0')
    : h % 24 == 0
        ? trs('mr_age_d', h ~/ 24)
        : trs('mr_age_h', h);

/// Правило одной строкой: «INBOX · от x · тема с «y» · старше 1 сут → Счета».
String ruleLine(Map r) {
  final m = _match(r);
  final act = _s(r, 'action');
  final to = act.startsWith('move_to:') ? act.substring(8) : tr('mr_trash');
  final parts = [
    _s(r, 'folder').isEmpty ? 'INBOX' : _s(r, 'folder'),
    if (_s(m, 'from_contains').isNotEmpty) trs('mr_s_from', _s(m, 'from_contains')),
    if (_s(m, 'subject_starts').isNotEmpty) trs('mr_s_starts', _s(m, 'subject_starts')),
    if (_s(m, 'subject_contains').isNotEmpty) trs('mr_s_has', _s(m, 'subject_contains')),
    ruleAge((r['older_than_hours'] as num?)?.toInt() ?? 0),
  ];
  return '${parts.join(' · ')} → $to';
}

/// Итог правила: проба (сколько подходит) или последний прогон службы.
/// (текст, цвет: 0 — обычный, 1 — внимание, 2 — ошибка).
(String, int) ruleStatus(Map r, Map? probe) {
  if (probe != null) {
    final e = _s(probe, 'error');
    if (e.isNotEmpty) return (probe['need_touch'] == true ? tr('mr_touch') : errHuman(e), 2);
    final n = '${probe['matched'] ?? 0}${probe['more'] == true ? '+' : ''}';
    return ([trs('mr_found', n), if (probe['new_folder'] == true) tr('mr_new_folder')].join(' · '), 0);
  }
  final last = r['last'];
  if (last is! Map) return (tr('mr_never'), 0);
  if (last['need_touch'] == true) return (tr('mr_touch'), 1);
  final e = _s(last, 'error');
  if (e.isNotEmpty) return (errHuman(e), 2);
  final at = (last['at'] as num?)?.toInt() ?? 0;
  return ('${trs('mr_last', shortWhen(at))} · ${trs('mr_moved', last['moved'] ?? 0)}', 0);
}

/// Форма правила.
class _RuleForm {
  final Map<String, dynamic> orig;
  final name = TextEditingController();
  final folder = TextEditingController();
  final from = TextEditingController();
  final subject = TextEditingController();
  final to = TextEditingController();
  /// 'starts' — тема начинается, 'has' — содержит.
  String subjMode = 'starts';
  bool move = true;
  int age = 0;
  (bool, String)? result;
  List<String> sample = const [];
  bool busy = false;
  /// Из какого поля правила тема попала в форму.
  String _loadedSlot = 'subject_starts';

  _RuleForm(this.orig) {
    final m = _match(orig);
    name.text = _s(orig, 'name');
    folder.text = _s(orig, 'folder').isEmpty ? 'INBOX' : _s(orig, 'folder');
    from.text = _s(m, 'from_contains');
    if (_s(m, 'subject_starts').isEmpty && _s(m, 'subject_contains').isNotEmpty) {
      subjMode = 'has';
      _loadedSlot = 'subject_contains';
      subject.text = _s(m, 'subject_contains');
    } else {
      subject.text = _s(m, 'subject_starts');
    }
    final act = _s(orig, 'action');
    move = act.isEmpty || act.startsWith('move_to:');
    to.text = act.startsWith('move_to:') ? act.substring(8) : '';
    age = (orig['older_than_hours'] as num?)?.toInt() ?? 0;
  }

  bool get isNew => _s(orig, 'id').isEmpty;

  /// Что не так до службы: нет условия или некуда перекладывать.
  String? get problem => from.text.trim().isEmpty && subject.text.trim().isEmpty
      ? tr('mr_need')
      : move && to.text.trim().isEmpty
          ? tr('mr_need_to')
          : null;

  /// Правило для службы. Чужие форме поля (вторая часть темы, заданная
  /// агентом) переезжают как были.
  Map<String, dynamic> toJson() {
    final m = {..._match(orig)};
    m['from_contains'] = from.text.trim();
    final slot = subjMode == 'starts' ? 'subject_starts' : 'subject_contains';
    m[slot] = subject.text.trim();
    // Тему перенесли в другое поле («начинается» ↔ «содержит») — из
    // прежнего она уходит, иначе правило требовало бы обе.
    if (slot != _loadedSlot) m.remove(_loadedSlot);
    return {
      ...orig,
      'name': name.text.trim(),
      'folder': folder.text.trim().isEmpty ? 'INBOX' : folder.text.trim(),
      'match': m,
      'action': move ? 'move_to:${to.text.trim()}' : 'delete',
      'older_than_hours': age,
      'enabled': orig['enabled'] ?? true,
    }..remove('last');
  }

  void dispose() {
    for (final c in [name, folder, from, subject, to]) {
      c.dispose();
    }
  }
}

/// Лист правил ящика [account] (как его отдаёт `mail_accounts`).
Future<void> mailRulesSheet(BuildContext context, AppModel model, Map<String, dynamic> account) async {
  final t = Theme.of(context).extension<Tk>()!;
  final id = '${account['id'] ?? ''}';
  final title = '${account['title'] ?? ''}'.isNotEmpty ? '${account['title']}' : '${account['email'] ?? id}';
  List<Map<String, dynamic>> listOf(Map<String, dynamic> r) =>
      [for (final x in (r['rules'] as List? ?? const [])) if (x is Map) x.cast<String, dynamic>()];
  final first = await model.mailRules(id);
  if (!context.mounted) return;
  var rules = first['ok'] == true
      ? listOf(first)
      : [for (final x in (account['rules'] as List? ?? const [])) if (x is Map) x.cast<String, dynamic>()];
  _RuleForm? form;
  String? askDelete;
  String? busy; // 'check' | 'run'
  (bool, String)? note;
  final probe = <String, Map>{};

  InputDecoration deco(String h) => InputDecoration(
        hintText: h, hintStyle: ui(t, 12.5, color: t.ink3), isDense: true,
        contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
        filled: true, fillColor: t.surf,
        enabledBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.line)),
        focusedBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.acc)),
      );

  Widget field(TextEditingController c, String hint, {bool mono_ = false, void Function(String)? onChanged}) =>
      TextField(controller: c, cursorColor: t.acc, onChanged: onChanged,
          style: mono_ ? mono(t, 12.5) : ui(t, 12.5), decoration: deco(hint));

  Widget label(String key) => Padding(
        padding: const EdgeInsets.only(bottom: 5),
        child: Text(tr(key).toUpperCase(), style: lbl(t)),
      );

  Widget pill(String text, bool on, VoidCallback onTap) => GestureDetector(
        onTap: onTap,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
          decoration: BoxDecoration(
            color: on ? t.accWash : t.surf3.withValues(alpha: .55),
            borderRadius: BorderRadius.circular(999),
            border: Border.all(color: on ? t.accDim : t.lineSoft),
          ),
          child: Text(text, style: ui(t, 11.5, color: on ? t.acc : t.ink2)),
        ),
      );

  Widget resultLine((bool, String) r) => Padding(
        padding: const EdgeInsets.only(top: 8),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Ic(r.$1 ? 'check' : 'x', 13, r.$1 ? t.acc : t.crit),
          const SizedBox(width: 6),
          Expanded(child: Text(r.$2, style: ui(t, 11.5, color: r.$1 ? t.ink2 : t.crit))),
        ]),
      );

  await sheet(context, StatefulBuilder(builder: (context, set) {
    Future<void> reload() async {
      final r = await model.mailRules(id);
      if (!context.mounted || r['ok'] != true) return;
      set(() => rules = listOf(r));
    }

    // ── форма правила ──
    final f = form;
    if (f != null) {
      void close() => set(() {
            WidgetsBinding.instance.addPostFrameCallback((_) => f.dispose());
            form = null;
          });

      Future<void> check() async {
        final p = f.problem;
        if (p != null) {
          set(() => f.result = (false, p));
          return;
        }
        set(() {
          f.busy = true;
          f.result = null;
          f.sample = const [];
        });
        final r = await model.mailRulesRun(id, draft: f.toJson()..remove('id'));
        if (!context.mounted) return;
        final res = (r['results'] as List? ?? const []).whereType<Map>().firstOrNull;
        set(() {
          f.busy = false;
          if (r['ok'] != true || res == null) {
            f.result = (false, errOf(r));
            return;
          }
          final st = ruleStatus(const {}, res);
          f.result = (st.$2 == 0, st.$1);
          f.sample = [for (final x in (res['sample'] as List? ?? const [])) '$x'];
        });
      }

      Future<void> save() async {
        final p = f.problem;
        if (p != null) {
          set(() => f.result = (false, p));
          return;
        }
        final r = await model.mailRuleSave(id, f.toJson());
        if (!context.mounted) return;
        if (r['ok'] != true) {
          set(() => f.result = (false, errOf(r)));
          return;
        }
        set(() => rules = listOf(r));
        toast(context, tr('gs_saved'));
        close();
      }

      return Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(f.isNew ? tr('mr_new') : _s(f.orig, 'name'), maxLines: 1, overflow: TextOverflow.ellipsis,
            style: ui(t, 15, weight: 600)),
        const SizedBox(height: 10),
        Row(children: [
          Expanded(flex: 3, child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            label('mr_name'),
            field(f.name, tr('mr_name_h')),
          ])),
          const SizedBox(width: 10),
          Expanded(flex: 2, child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            label('mr_folder'),
            field(f.folder, 'INBOX', mono_: true),
          ])),
        ]),
        const SizedBox(height: 8),
        label('mr_from'),
        field(f.from, tr('mr_from_h'), mono_: true, onChanged: (_) => set(() => f.result = null)),
        const SizedBox(height: 8),
        Row(children: [
          Text(tr('mr_subj').toUpperCase(), style: lbl(t)),
          const Spacer(),
          pill(tr('mr_subj_starts'), f.subjMode == 'starts', () => set(() => f.subjMode = 'starts')),
          const SizedBox(width: 6),
          pill(tr('mr_subj_has'), f.subjMode == 'has', () => set(() => f.subjMode = 'has')),
        ]),
        const SizedBox(height: 5),
        field(f.subject, tr('mr_subj_h'), onChanged: (_) => set(() => f.result = null)),
        const SizedBox(height: 8),
        Row(children: [
          Text(tr('mr_act').toUpperCase(), style: lbl(t)),
          const Spacer(),
          pill(tr('mr_act_move'), f.move, () => set(() => f.move = true)),
          const SizedBox(width: 6),
          pill(tr('delete'), !f.move, () => set(() => f.move = false)),
        ]),
        if (f.move) ...[
          const SizedBox(height: 5),
          field(f.to, tr('mr_to_h'), onChanged: (_) => set(() => f.result = null)),
        ],
        const SizedBox(height: 8),
        label('mr_age'),
        Wrap(spacing: 6, runSpacing: 6, children: [
          for (final (i, h) in ruleAges.indexed)
            pill(tr(_ageKeys[i]), f.age == h, () => set(() => f.age = h)),
          // Возраст, заданный агентом не из списка, — виден и выбран.
          if (!ruleAges.contains(f.age)) pill(ruleAge(f.age), true, () {}),
        ]),
        if (f.result != null) resultLine(f.result!),
        for (final s in f.sample.take(2))
          Padding(
            padding: const EdgeInsets.only(left: 19, top: 2),
            child: Text('— $s', maxLines: 1, overflow: TextOverflow.ellipsis,
                style: ui(t, 11.5, color: t.ink3)),
          ),
        const SizedBox(height: 12),
        Row(children: [
          Btn(f.busy ? '…' : tr('tok_verify'), onTap: f.busy ? null : check),
          const Spacer(),
          Btn(tr('cancel'), quiet: true, sm: false, onTap: close),
          const SizedBox(width: 8),
          Btn(tr('save'), solid: true, sm: false, onTap: f.busy ? null : save),
        ]),
      ]);
    }

    // ── список правил ──
    Future<void> runAll(bool dry) async {
      set(() {
        busy = dry ? 'check' : 'run';
        note = null;
      });
      final r = await model.mailRulesRun(id, dryRun: dry);
      if (!context.mounted) return;
      final res = [for (final x in (r['results'] as List? ?? const [])) if (x is Map) x];
      set(() {
        busy = null;
        probe.clear();
        if (r['ok'] != true) {
          note = (false, errOf(r));
          return;
        }
        if (dry) {
          for (final x in res) {
            probe['${x['id']}'] = x;
          }
        } else {
          final n = res.fold<int>(0, (a, x) => a + ((x['moved'] as num?)?.toInt() ?? 0));
          note = (res.every((x) => _s(x, 'error').isEmpty), trs('mr_moved', n));
        }
      });
      if (!dry) await reload();
    }

    Future<void> toggle(Map<String, dynamic> r, bool on) async {
      final res = await model.mailRuleSave(id, {...r, 'enabled': on}..remove('last'));
      if (!context.mounted) return;
      if (res['ok'] != true) {
        toast(context, errOf(res));
        return;
      }
      set(() => rules = listOf(res));
    }

    final anyOn = rules.any((r) => r['enabled'] != false);
    return Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(trs('mr_t', title), maxLines: 1, overflow: TextOverflow.ellipsis, style: ui(t, 15, weight: 600)),
      const SizedBox(height: 6),
      Text(tr('mr_hint'), style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 12),
      if (rules.isEmpty)
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 10),
          child: Text(tr('mr_empty'), style: ui(t, 12.5, color: t.ink3)),
        ),
      for (final r in rules)
        Builder(builder: (context) {
          final rid = '${r['id']}';
          final on = r['enabled'] != false;
          final st = ruleStatus(r, probe[rid]);
          return Container(
            margin: const EdgeInsets.only(bottom: 8),
            padding: const EdgeInsets.fromLTRB(11, 9, 9, 9),
            decoration: BoxDecoration(
              color: t.surf,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: t.lineSoft),
            ),
            child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              Row(children: [
                Sw(on, (v) => toggle(r, v)),
                const SizedBox(width: 10),
                Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Text(_s(r, 'name'), maxLines: 1, overflow: TextOverflow.ellipsis,
                      style: ui(t, 12.5, weight: 600, color: on ? t.ink : t.ink3)),
                  Text(ruleLine(r), maxLines: 2, overflow: TextOverflow.ellipsis,
                      style: ui(t, 11.5, color: t.ink3)),
                ])),
                const SizedBox(width: 6),
                if (askDelete == rid) ...[
                  Btn(tr('cancel'), quiet: true, onTap: () => set(() => askDelete = null)),
                  const SizedBox(width: 6),
                  Btn(tr('delete'), danger: true, onTap: () async {
                    final res = await model.mailRuleDelete(id, rid);
                    if (!context.mounted) return;
                    if (res['ok'] != true) {
                      toast(context, errOf(res));
                      return;
                    }
                    set(() {
                      askDelete = null;
                      rules = listOf(res);
                    });
                  }),
                ] else ...[
                  Btn('', icon: 'pencil', tip: tr('edit'), onTap: () => set(() => form = _RuleForm(Map.of(r)))),
                  const SizedBox(width: 6),
                  Btn('', icon: 'x', tip: tr('delete'), onTap: () => set(() => askDelete = rid)),
                ],
              ]),
              Padding(
                padding: const EdgeInsets.only(top: 5, left: 52),
                child: Text(askDelete == rid ? tr('mr_del_q') : st.$1, maxLines: 2, overflow: TextOverflow.ellipsis,
                    style: ui(t, 11.5, color: askDelete == rid ? t.ink2 : [t.ink2, t.warn, t.crit][st.$2])),
              ),
            ]),
          );
        }),
      if (note != null) resultLine(note!),
      const SizedBox(height: 8),
      Row(children: [
        Btn(busy == 'check' ? '…' : tr('tok_verify'), onTap: busy != null || !anyOn ? null : () => runAll(true)),
        const SizedBox(width: 6),
        Btn(busy == 'run' ? '…' : tr('mr_run'), icon: 'rotate', onTap: busy != null || !anyOn ? null : () => runAll(false)),
        const Spacer(),
      ]),
      const SizedBox(height: 10),
      Row(children: [
        Btn(tr('mr_add'), icon: 'plus', onTap: () => set(() => form = _RuleForm(<String, dynamic>{}))),
        const Spacer(),
        Btn(tr('close'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop()),
      ]),
    ]);
  }));
  form?.dispose();
}
