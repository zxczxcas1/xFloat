import 'package:material_ui/material_ui.dart';

import '../i18n.dart';
import '../theme.dart';
import '../widgets/kit.dart';
import '../widgets/ui.dart';

/// Строка справки: значок, ключи названия (несколько — через « · »),
/// ключ короткой фразы и ключ списка.
typedef _Sec = (String icon, List<String> title, String sub, String body);

class HelpPane extends StatefulWidget {
  final bool compact;
  const HelpPane({super.key, required this.compact});

  /// Группы по порядку: (ключ заголовка группы, строки).
  /// Вкладки — в порядке рельса (shell.dart: _vault, _comm, _enter, _store).
  /// Web, Удалённые столы, Папки и API — один экран с одинаковыми
  /// кнопками, поэтому одна строка на четыре вкладки.
  static const List<(String, List<_Sec>)> groups = [
    ('h_g_base', [
      ('unlock', ['h_start_t'], 'h_start_s', 'h_start_b'),
      ('shield', ['h_fix_t'], 'h_fix_s', 'h_fix_b'),
    ]),
    ('h_g_tabs', [
      ('lock', ['tab_res'], 'h_res_s', 'h_res_b'),
      ('plane', ['tab_comm'], 'h_comm_s', 'h_comm_b'),
      ('ai', ['tab_ai'], 'h_ai_s', 'h_ai_b'),
      ('globe', ['tab_web', 'tab_rdp', 'tab_smb', 'tab_api'], 'h_acl_s', 'h_acl_b'),
      ('term', ['tab_srv'], 'h_srv_s', 'h_srv_b'),
      ('key', ['tab_keys'], 'h_keys_s', 'h_keys_b'),
      ('people', ['tab_people'], 'h_ppl_s', 'h_ppl_b'),
      ('swap', ['tab_work'], 'h_work_s', 'h_work_b'),
      ('rotate', ['tab_rot'], 'h_rot_s', 'h_rot_b'),
      ('sliders', ['tab_set'], 'h_set_s', 'h_set_b'),
    ]),
    ('h_g_out', [
      ('monitor', ['h_tray_t'], 'h_tray_s', 'h_tray_b'),
      ('keyboard', ['up_v_ext'], 'h_ext_s', 'h_ext_b'),
    ]),
  ];

  @override
  State<HelpPane> createState() => _HelpPaneState();
}

class _HelpPaneState extends State<HelpPane> {
  /// Раскрытая строка — ключ её списка; null — все свёрнуты.
  String? _open;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final c = widget.compact;
    return ListView(
      padding: EdgeInsets.fromLTRB(c ? 13 : 18, 18, c ? 13 : 18, 26),
      children: [
        Row(crossAxisAlignment: CrossAxisAlignment.end, children: [
          Text(tr('tab_help'), style: ui(t, c ? 15 : 18, weight: 600)),
          const SizedBox(width: 11),
          Flexible(
            child: Padding(
              padding: const EdgeInsets.only(bottom: 2),
              child: Text(tr('help_sub'), style: ui(t, fMeta, color: t.ink3),
                  overflow: TextOverflow.ellipsis),
            ),
          ),
        ]),
        for (final (head, rows) in HelpPane.groups) ...[
          Padding(
            padding: const EdgeInsets.fromLTRB(2, 14, 2, 6),
            child: Text(tr(head).toUpperCase(), style: lbl(t)),
          ),
          Container(
            decoration: glassDeco(t),
            child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              for (var i = 0; i < rows.length; i++) ...[
                if (i > 0) Container(height: 1, color: t.lineSoft),
                _Row(
                  sec: rows[i],
                  open: _open == rows[i].$4,
                  compact: c,
                  onTap: () => setState(
                      () => _open = _open == rows[i].$4 ? null : rows[i].$4),
                ),
              ],
            ]),
          ),
        ],
      ],
    );
  }
}

class _Row extends StatelessWidget {
  final _Sec sec;
  final bool open;
  final bool compact;
  final VoidCallback onTap;
  const _Row({required this.sec, required this.open, required this.compact, required this.onTap});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final (icon, title, sub, body) = sec;
    final name = title.map(tr).join(' · ');
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      MouseRegion(
        cursor: SystemMouseCursors.click,
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: onTap,
          child: Padding(
            padding: EdgeInsets.symmetric(horizontal: compact ? 10 : 12, vertical: 7),
            child: Row(children: [
              Container(
                width: 26, height: 26,
                alignment: Alignment.center,
                decoration: BoxDecoration(
                  color: open ? t.acc.withValues(alpha: .14) : t.surf3,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Ic(icon, 14, open ? t.acc : t.ink2),
              ),
              const SizedBox(width: 10),
              // Название и фраза — одной строкой: в узком окне фраза
              // обрезается, а не переносит строку вниз.
              Expanded(
                child: Text.rich(
                  TextSpan(children: [
                    TextSpan(text: name, style: ui(t, fBody, weight: 600, color: open ? t.acc : t.ink)),
                    TextSpan(text: '   ${tr(sub)}', style: ui(t, fMeta, color: t.ink3)),
                  ]),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              const SizedBox(width: 6),
              AnimatedRotation(
                turns: open ? .25 : 0,
                duration: const Duration(milliseconds: 200),
                curve: ease,
                child: Icon(Icons.chevron_right_rounded, size: 17, color: t.ink3),
              ),
            ]),
          ),
        ),
      ),
      AnimatedSize(
        duration: const Duration(milliseconds: 220),
        curve: ease,
        alignment: Alignment.topCenter,
        child: !open
            ? const SizedBox(width: double.infinity)
            : Padding(
                padding: EdgeInsets.fromLTRB(compact ? 46 : 48, 0, compact ? 12 : 18, 10),
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  // В узком окне фраза под названием обрезана — повторим её
                  // целиком первой строкой.
                  if (compact)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 5),
                      child: Text(tr(sub), style: ui(t, fMeta, color: t.ink3)),
                    ),
                  for (final line in tr(body).split('\n'))
                    Padding(
                      padding: const EdgeInsets.only(bottom: 5),
                      child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                        Padding(
                          padding: const EdgeInsets.only(top: 7, right: 8),
                          child: Container(
                            width: 4, height: 4,
                            decoration: BoxDecoration(color: t.ink3, shape: BoxShape.circle),
                          ),
                        ),
                        Expanded(child: Text.rich(_marked(t, line))),
                      ]),
                    ),
                ]),
              ),
      ),
    ]);
  }

  /// Названия кнопок в «ёлочках» (и “кавычках” в английском) — плотнее
  /// остального текста: по ним глаз ищет кнопку на экране.
  static TextSpan _marked(Tk t, String line) {
    final base = ui(t, fBody, color: t.ink2, height: 1.45);
    final strong = ui(t, fBody, weight: 600, color: t.ink, height: 1.45);
    final out = <TextSpan>[];
    var at = 0;
    for (final m in RegExp(r'«[^»]*»|“[^”]*”').allMatches(line)) {
      if (m.start > at) out.add(TextSpan(text: line.substring(at, m.start), style: base));
      out.add(TextSpan(text: m.group(0), style: strong));
      at = m.end;
    }
    if (at < line.length) out.add(TextSpan(text: line.substring(at), style: base));
    return TextSpan(children: out);
  }
}
