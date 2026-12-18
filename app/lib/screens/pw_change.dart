import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import '../theme.dart';
import '../widgets/kit.dart';
import '../widgets/pin_pad.dart';
import '../widgets/ui.dart';

/// Виды смены — в том порядке, в каком их показывает выбор.
const _backends = ['linux', 'postgres', 'forgejo', 'proxmox', 'windows'];

String _backendTitle(String b) => switch (b) {
      'linux' => tr('pwb_linux'),
      'postgres' => tr('pwb_pg'),
      'forgejo' => tr('pwb_fj'),
      'proxmox' => tr('pwb_pve'),
      _ => tr('pwb_win'),
    };

/// Входы карточки, у которых есть пароль: (доступ или null для плоской
/// записи, подпись).
List<(Access?, String)> _targets(VaultRecord r) {
  if (r.creds.isEmpty) {
    if (!r.hasPass) return const [];
    return [(null, r.username.isEmpty ? splitTitle(r.name).$1 : r.username)];
  }
  return [
    for (final a in r.creds)
      if (a.hasPass) (a, '${a.username.isEmpty ? '—' : a.username} · ${tr('v2_k_${accKind(r, a)}')}')
  ];
}

Future<void> pwChangeSheet(BuildContext context, AppModel model, VaultRecord r) async {
  if (_targets(r).isEmpty) {
    toast(context, tr('pw_none'));
    return;
  }
  // Где служба сменит пароль каждого входа — один быстрый вопрос до
  // показа: без сети и без секретов. Не ответила — остаётся ручной путь.
  final info = <String, Map<String, dynamic>>{};
  final got = await model.pwBackendInfo(r);
  for (final x in (got['targets'] as List? ?? const [])) {
    final m = Map<String, dynamic>.from(x as Map);
    info[m['access'] as String? ?? ''] = m;
  }
  if (!context.mounted) return;
  final t = Theme.of(context).extension<Tk>()!;
  final targets = _targets(r);
  // Начинаем с того входа, где смена уже идёт, иначе с первого.
  var i = targets.indexWhere((x) => x.$1?.pending ?? r.pending);
  if (i < 0) i = 0;
  // Выбранный вид по входу: сохранённый, иначе узнанный, иначе ручной.
  final pick = <String, String?>{
    for (final e in info.entries) e.key: (e.value['saved'] ?? e.value['auto']) as String?,
  };
  var busy = false;
  String? note;
  await sheet(context, StatefulBuilder(builder: (context, set) {
    // Свежие данные: после шага список записей перечитан.
    final cur = model.records.firstWhere((x) => x.name == r.name, orElse: () => r);
    final tg = _targets(cur);
    if (i >= tg.length) i = 0;
    final (acc, _) = tg[i];
    final key = acc?.id ?? '';
    final pending = acc?.pending ?? cur.pending;
    final crit = acc?.crit ?? cur.crit;
    final ti = info[key];
    final ways = Map<String, dynamic>.from(ti?['ways'] as Map? ?? const {});
    final sel = pick[key];
    final way = sel == null ? null : Map<String, dynamic>.from(ways[sel] as Map? ?? const {});
    final ready = way?['ok'] == true;

    Future<void> run(Future<Map<String, dynamic>> Function() f, String okText) async {
      set(() => busy = true);
      final res = await f();
      if (!context.mounted) return;
      set(() {
        busy = false;
        note = res['ok'] == true ? okText : errFrom(res);
      });
    }

    Future<void> onService() async {
      set(() => busy = true);
      final res = await model.pwOnServer(cur, acc?.id, backend: sel);
      if (!context.mounted) return;
      set(() {
        busy = false;
        if (res['ok'] != true) {
          note = errFrom(res);
        } else if (res['verified'] == true) {
          note = tr('pw_srv_done');
        } else {
          // Сменили, но проверить нечем — говорим честно и с причиной.
          final why = (res['note'] as String? ?? '').trim();
          note = why.isEmpty ? tr('pwb_unverified') : '${tr('pwb_unverified')}: $why';
        }
      });
    }

    Future<void> copyNew() async {
      List<int>? d = const [];
      if (crit) {
        d = await askPin(context, tr('crit_rec'), '«${cur.name}» ${tr('v_copy')} — ${presenceHint(model.status)}',
            token: model.status.isToken);
        if (d == null) return;
      }
      final res = await model.copy(cur, digits: d.isEmpty ? null : d, access: acc?.id);
      if (context.mounted) set(() => note = res['ok'] == true ? tr('pw_new_copied') : errFrom(res));
    }

    // Подпись под выбором: чем и куда пойдёт служба, или чего не хватает.
    Widget wayLine() {
      if (sel == null || way == null) return const SizedBox.shrink();
      final auto = sel == ti?['auto'] && ti?['saved'] == null;
      final raw = ready
          ? '${way['via'] ?? ''}${auto ? ' · ${tr('pwb_auto')}' : ''}'
          : (way['why'] as String? ?? '');
      // Служба пишет строчными (это кусок фразы) — строка в окне с заглавной.
      final text = raw.isEmpty ? raw : raw[0].toUpperCase() + raw.substring(1);
      return Padding(
        padding: const EdgeInsets.only(top: 8),
        child: Text(text, style: ui(t, fMeta, color: ready ? t.ink3 : t.warn)),
      );
    }

    return Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text('${tr('pw_t')} — ${splitTitle(cur.name).$1}', style: ui(t, 15, weight: 600)),
      const SizedBox(height: 10),
      if (tg.length > 1) ...[
        Wrap(spacing: 6, runSpacing: 6, children: [
          for (var k = 0; k < tg.length; k++)
            FChip(tg[k].$2, k == i, onTap: busy ? () {} : () => set(() { i = k; note = null; })),
        ]),
        const SizedBox(height: 12),
      ],
      if (!pending) ...[
        Text(tr('pwb_where'), style: ui(t, fMeta, color: t.ink3)),
        const SizedBox(height: 6),
        Wrap(spacing: 6, runSpacing: 6, children: [
          for (final b in _backends)
            FChip(_backendTitle(b), sel == b, quiet: true,
                // Повторное нажатие снимает выбор — остаётся ручной путь.
                onTap: busy ? () {} : () => set(() { pick[key] = sel == b ? null : b; note = null; })),
        ]),
        wayLine(),
        const SizedBox(height: 12),
        Text(sel != null ? tr('pw_srv_how') : tr('pw_web_how'), style: ui(t, 12.5, color: t.ink2)),
        const SizedBox(height: 14),
        Wrap(spacing: 8, runSpacing: 8, alignment: WrapAlignment.end, children: [
          if (sel != null)
            Btn(tr('pw_srv_go'), icon: 'server', solid: true, sm: false,
                onTap: busy || !ready ? null : onService),
          Btn(sel != null ? tr('pw_manual') : tr('pw_begin'), icon: 'rotate', solid: sel == null, sm: false,
              onTap: busy ? null : () => run(() => model.pwBegin(cur, acc?.id), tr('pw_begun'))),
        ]),
      ] else ...[
        Container(
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: t.warn.withValues(alpha: .08),
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: t.warn.withValues(alpha: .35)),
          ),
          child: Text(tr('pw_pending'), style: ui(t, 12.5, color: t.ink)),
        ),
        const SizedBox(height: 12),
        Wrap(spacing: 8, runSpacing: 8, children: [
          if (!crit)
            Btn(tr('pw_copy_prev'), icon: 'copy', onTap: busy ? null : () => run(() => model.pwCopyPrev(cur, acc?.id), tr('pw_prev_copied'))),
          Btn(tr('pw_copy_new'), icon: 'copy', onTap: busy ? null : copyNew),
        ]),
        const SizedBox(height: 12),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('pw_revert'), quiet: true, sm: false,
              onTap: busy ? null : () => run(() => model.pwEnd(cur, acc?.id, ok: false), tr('pw_reverted'))),
          const SizedBox(width: 8),
          Btn(tr('pw_commit'), icon: 'check', solid: true, sm: false,
              onTap: busy ? null : () => run(() => model.pwEnd(cur, acc?.id, ok: true), tr('pw_committed'))),
        ]),
      ],
      if (busy) ...[
        const SizedBox(height: 12),
        Row(children: [
          SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2, color: t.acc)),
          const SizedBox(width: 8),
          Text(tr('pw_busy'), style: ui(t, fMeta, color: t.ink3)),
        ]),
      ],
      if (note != null) ...[
        const SizedBox(height: 12),
        Text(note!, style: ui(t, 12.5, color: t.ink2)),
      ],
      const SizedBox(height: 12),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
      ]),
    ]);
  }));
}
