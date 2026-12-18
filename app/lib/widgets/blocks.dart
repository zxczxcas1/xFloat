// Раздел-блок «стеклом» — тот же вид, что у разделов «Связи»: значок,
// название со счётом и пояснением, действие справа; ниже — строки через
// тонкий разделитель. Вынесен сюда, когда тот же вид понадобился «AI» и
// «Людям» (волна 4): копия разъехалась бы на первой правке.
import 'package:material_ui/material_ui.dart';

import '../theme.dart';
import 'kit.dart';

class GlassBlock extends StatelessWidget {
  final String icon;
  final String title;
  final String? hint;
  final int n;
  final bool compact;
  /// Справа в заголовке: «Добавить», «Журнал»…
  final Widget? action;
  /// Строка «пока пусто» — тем же рядом, что и строки.
  final Widget? empty;
  final List<Widget> rows;
  const GlassBlock(
      {super.key,
      required this.icon,
      required this.title,
      this.hint,
      this.n = 0,
      required this.compact,
      this.action,
      this.empty,
      this.rows = const []});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final body = <Widget>[?empty, ...rows];
    return Container(
      margin: EdgeInsets.only(top: compact ? 10 : 14),
      padding: EdgeInsets.fromLTRB(compact ? 10 : 14, compact ? 10 : 12, compact ? 10 : 12, compact ? 6 : 8),
      decoration: glassDeco(t),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Row(children: [
          Lead(icon, on: n > 0),
          const SizedBox(width: 10),
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text.rich(TextSpan(children: [
                TextSpan(text: title, style: ui(t, fBody, weight: 600)),
                if (n > 0) TextSpan(text: '  $n', style: ui(t, fMeta, color: t.ink3)),
              ])),
              // Пояснение — только в широком окне: в узком оно съедало
              // место нижних строк, а смысл раздела ясен по названию.
              if (!compact && hint != null)
                Text(hint!, maxLines: 1, overflow: TextOverflow.ellipsis,
                    style: ui(t, fMeta, color: t.ink3)),
            ]),
          ),
          if (action != null) ...[const SizedBox(width: 8), action!],
        ]),
        if (body.isNotEmpty) const SizedBox(height: 8),
        for (final w in body) ...[
          Container(height: 1, color: t.lineSoft),
          w,
        ],
      ]),
    );
  }
}

/// Строка-пояснение внутри блока («пока пусто»).
class BlockNote extends StatelessWidget {
  final String text;
  final Color? color;
  const BlockNote(this.text, {super.key, this.color});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Padding(
      padding: const EdgeInsets.fromLTRB(kLead + 10, 9, 0, 5),
      child: Text(text, style: ui(t, fMeta, color: color ?? t.ink3)),
    );
  }
}

/// Поле ввода листов волны 4 — как в «Связи».
InputDecoration fieldDeco(Tk t, String hint) => InputDecoration(
      hintText: hint,
      hintStyle: ui(t, 12.5, color: t.ink3),
      isDense: true,
      contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
      filled: true,
      fillColor: t.surf2,
      enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.line)),
      focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.acc)),
    );

String shortWhen(int ts) {
  final d = DateTime.fromMillisecondsSinceEpoch(ts * 1000);
  String p(int v) => v.toString().padLeft(2, '0');
  return '${p(d.day)}.${p(d.month)} ${p(d.hour)}:${p(d.minute)}';
}
