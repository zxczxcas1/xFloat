import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import 'pw_change.dart';
import '../i18n.dart';
import '../models.dart';
import '../theme.dart';
import '../widgets/kit.dart';
import '../widgets/ui.dart';

class RotationPane extends StatefulWidget {
  final AppModel model;
  final bool compact;
  const RotationPane({super.key, required this.model, required this.compact});

  @override
  State<RotationPane> createState() => _RotationPaneState();
}

class _RotationPaneState extends State<RotationPane> {
  AppModel get model => widget.model;
  bool get compact => widget.compact;

  static const _overdueDays = 180; // полгода — порог «пора менять»
  /// Фильтр «Пора сменить» (волна 5A): только записи со сроком смены,
  /// который прошёл или близко.
  bool _due = false;

  int _ageDays(int changed) {
    // Неизвестная дата — НЕ просрочка: «дата неизвестна · пора менять»
    // утверждало сразу два несовместимых факта (ревизия). Отрицательное
    // значение не пройдёт ни один порог.
    if (changed == 0) return -1;
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    return ((now - changed) / 86400).floor();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final dueN = model.records.where((r) => r.hasPass && r.dueSoon).length;
    final pass = [for (final r in model.records) if (r.hasPass && (!_due || r.dueSoon)) r]
      ..sort((a, b) => _ageDays(b.changed).compareTo(_ageDays(a.changed)));
    final tokens = [for (final r in model.records) if (r.hasToken) r]
      ..sort((a, b) => _ageDays(b.changed).compareTo(_ageDays(a.changed)));

    return ListView(
      padding: EdgeInsets.fromLTRB(compact ? 13 : 18, 18, compact ? 13 : 18, 26),
      children: [
        Row(crossAxisAlignment: CrossAxisAlignment.end, children: [
          Text(tr('tab_rot'), style: ui(t, compact ? 15 : 18, weight: 600)),
          if (!compact) ...[
            const SizedBox(width: 11),
            // Expanded, а не Flexible: иначе подпись и Spacer делят место
            // поровну, и чип «Пора сменить» повисает посередине.
            Expanded(
                child: Padding(
                  padding: const EdgeInsets.only(bottom: 2),
                  child: Text(tr('rot_sub'), style: ui(t, 12.5, color: t.ink3),
                      overflow: TextOverflow.ellipsis),
                ),
              ),
          ],
          // Пора сменить — справа в заголовке; нечего — чипа нет.
          if (dueN > 0 || _due) ...[
            if (compact) const Spacer() else const SizedBox(width: 10),
            FChip('${tr('v_due')} $dueN', _due, icon: 'rotate', warn: true,
                onTap: () => setState(() => _due = !_due)),
          ],
        ]),
        const SizedBox(height: 14),
        // После потери ключа: полоса с числом несменённых. Считается по
        // метке `changed` относительно черты инцидента — то есть тает
        // сама, по мере того как человек меняет пароли на сервисах.
        if (model.status.incidentAt > 0 && model.status.unrotated > 0) ...[
          Container(
            padding: const EdgeInsets.all(14),
            margin: const EdgeInsets.only(bottom: 12),
            decoration: BoxDecoration(
              color: t.warn.withValues(alpha: .1),
              borderRadius: BorderRadius.circular(15),
              border: Border.all(color: t.warn.withValues(alpha: .45)),
            ),
            child: Row(children: [
              Ic('diff', 18, t.warn),
              const SizedBox(width: 11),
              Expanded(
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Text('${tr('inc_t')} · ${model.status.unrotated}',
                      style: ui(t, 12.5, weight: 600, color: t.warn)),
                  const SizedBox(height: 2),
                  Text(tr('inc_s'), style: ui(t, 11.5, color: t.ink2)),
                ]),
              ),
            ]),
          ),
        ],
        if (pass.isEmpty)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 30),
            // Пустой список значит РАЗНОЕ: либо паролей нет вовсе, либо
            // они все свежие. Второе — похвала, первое — просто пустота,
            // и хвалить там не за что.
            child: Center(
                child: Text(
                    model.records.isEmpty ? tr('rot_no_pass') : tr('rot_empty'),
                    style: ui(t, 12.5, color: t.ink3))),
          )
        else
          for (final r in pass)
            _RotRow(
              model: model,
              r: r,
              ageDays: _ageDays(r.changed),
              overdue: _ageDays(r.changed) >= _overdueDays || r.dueSoon,
            ),
        if (tokens.isNotEmpty) ...[
          const SizedBox(height: 14),
          Padding(
            padding: const EdgeInsets.only(bottom: 7),
            child: Text(tr('rot_tokens').toUpperCase(), style: lbl(t)),
          ),
          for (final r in tokens)
            _TokenRow(model: model, r: r, ageDays: _ageDays(r.changed),
                overdue: _ageDays(r.changed) >= _overdueDays),
        ],
        const SizedBox(height: 12),
        Container(
          padding: const EdgeInsets.all(13),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: t.lineSoft),
          ),
          child: Row(children: [
            Ic('rotate', 16, t.ink3),
            const SizedBox(width: 10),
            Expanded(child: Text(tr('rot_ssh_note'), style: ui(t, 11.5, color: t.ink3))),
          ]),
        ),
      ],
    );
  }
}

/// Токен: «Вставить новый» → prev жив до «Новый работает» / «Откатить».
class _TokenRow extends StatelessWidget {
  final AppModel model;
  final VaultRecord r;
  final int ageDays;
  final bool overdue;
  const _TokenRow({required this.model, required this.r,
      required this.ageDays, required this.overdue});

  String _age() {
    if (r.changed == 0) return tr('rot_never');
    if (ageDays <= 0) return tr('rot_today');
    if (ageDays < 60) {
      final word = uiLang == 'ru'
          ? plural(ageDays, tr('day2_1'), tr('day2_2'), tr('day2_5'))
          : (ageDays == 1 ? 'day' : 'days');
      return '$ageDays $word ${tr('rot_days')}';
    }
    return '${(ageDays / 30).round()} ${tr('rot_months')}';
  }

  Future<void> _paste(BuildContext context) async {
    final t = Theme.of(context).extension<Tk>()!;
    final ctrl = TextEditingController();
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text('${tr('tok_new')} · ${r.name}', style: ui(t, 15, weight: 600)),
      const SizedBox(height: 7),
      Text(tr('tok_new_s'), style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 10),
      TextField(
        controller: ctrl, autofocus: true, obscureText: true,
        style: mono(t, 12.5), cursorColor: t.acc,
        decoration: InputDecoration(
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
          final res = await model.rotateToken(r.name, ctrl.text);
          ctrl.clear();
          if (!context.mounted) return;
          if (res['ok'] == true) {
            nav.pop();
            toast(context, tr('tok_saved'));
          } else {
            toast(context, errOf(res));
          }
        }),
      ]),
    ]));
    ctrl.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final c = r.pending ? t.acc : (overdue ? t.warn : t.ink3);
    return Container(
      margin: const EdgeInsets.only(bottom: 6),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: r.pending
            ? t.accWash
            : (overdue ? t.warn.withValues(alpha: .08) : t.surf2.withValues(alpha: .46)),
        borderRadius: BorderRadius.circular(11),
        border: Border.all(
            color: r.pending
                ? t.acc
                : (overdue ? t.warn.withValues(alpha: .4) : t.lineSoft)),
      ),
      child: Row(children: [
        Container(
          width: 8, height: 8,
          decoration: BoxDecoration(color: c, borderRadius: BorderRadius.circular(2.5)),
        ),
        const SizedBox(width: 12),
        Expanded(
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(r.name, style: mono(t, 12.5, weight: FontWeight.w600),
                overflow: TextOverflow.ellipsis),
            const SizedBox(height: 2),
            Text(r.pending ? tr('tok_pending') : _age(),
                style: ui(t, 11.5, color: c)),
          ]),
        ),
        const SizedBox(width: 10),
        if (r.pending) ...[
          Btn(tr('tok_works'), solid: true, onTap: () async {
            final res = await model.rotateCommit(r.name);
            if (!context.mounted) return;
            toast(context, res['ok'] == true
                ? tr('tok_done') : (errOf(res)));
          }),
          const SizedBox(width: 6),
          Btn(tr('tok_revert'), danger: true, onTap: () async {
            final res = await model.rotateRevert(r.name);
            if (!context.mounted) return;
            toast(context, res['ok'] == true
                ? tr('tok_reverted') : (errOf(res)));
          }),
        ] else
          Btn(tr('tok_new'), icon: 'rotate', solid: overdue,
              onTap: () => _paste(context)),
      ]),
    );
  }
}

class _RotRow extends StatelessWidget {
  final AppModel model;
  final VaultRecord r;
  final int ageDays;
  final bool overdue;
  const _RotRow({required this.model, required this.r,
      required this.ageDays, required this.overdue});

  String _age() {
    if (r.changed == 0) return tr('rot_never');
    if (ageDays <= 0) return tr('rot_today');
    if (ageDays < 60) {
      final word = uiLang == 'ru'
          ? plural(ageDays, tr('day2_1'), tr('day2_2'), tr('day2_5'))
          : (ageDays == 1 ? 'day' : 'days');
      return '$ageDays $word ${tr('rot_days')}';
    }
    return '${(ageDays / 30).round()} ${tr('rot_months')}';
  }

  /// «Сменить» — тот же лист, что в карточке: в два шага с откатом, у
  /// сервера — автоматически. Прежний пароль больше не затирается сразу.
  Future<void> _rotate(BuildContext context) => pwChangeSheet(context, model, r);

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final c = overdue ? t.warn : t.ink3;
    return Container(
      margin: const EdgeInsets.only(bottom: 6),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: overdue ? t.warn.withValues(alpha: .08) : t.surf2.withValues(alpha: .46),
        borderRadius: BorderRadius.circular(11),
        border: Border.all(color: overdue ? t.warn.withValues(alpha: .4) : t.lineSoft),
      ),
      child: Row(children: [
        Container(
          width: 8, height: 8,
          decoration: BoxDecoration(color: c, borderRadius: BorderRadius.circular(2.5)),
        ),
        const SizedBox(width: 12),
        Expanded(
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(r.name, style: mono(t, 12.5, weight: FontWeight.w600),
                overflow: TextOverflow.ellipsis),
            const SizedBox(height: 2),
            Text([
              // Срок смены (волна 5A) — первым и с датой: в узком окне
              // хвост строки режется, а срок важнее давности.
              if (r.dueAt > 0) trs('life_due', dmy(r.dueAt)),
              _age(),
              if (r.dueAt == 0 && overdue) tr('rot_overdue'),
            ].join(' · '), style: ui(t, 11.5, color: c), maxLines: 1, overflow: TextOverflow.ellipsis),
          ]),
        ),
        const SizedBox(width: 10),
        Btn(tr('rot_btn'), icon: 'rotate',
            solid: overdue, onTap: () => _rotate(context)),
      ]),
    );
  }
}
