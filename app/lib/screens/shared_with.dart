// «У кого есть доступ» — в раскрытой карточке записи: кому её
// передавали через «Поделиться», когда в последний раз и какими каналами.
//
// Данные — история передач службы (`people_list`, people.json); в счёт
// идут только дошедшие (ушло всё или хотя бы файл). Одна строка на
// человека, не больше трёх, остальные — «ещё N». Нажатие ведёт в «Люди».
import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../i18n.dart';
import '../tabs.dart';
import '../theme.dart';
import '../widgets/kit.dart';
import '../widgets/ui.dart';
import 'people_pane.dart';
import 'share_sheet.dart';

/// Человек, у которого есть запись: подпись, когда и как ушло последний раз.
class SharedTo {
  final String person;
  final String label;
  final int ts;
  /// Каналы словами: «Telegram + почта», «почта, одним письмом».
  final String how;
  const SharedTo(this.person, this.label, this.ts, this.how);
}

/// Кому уходила запись [record]: по человеку — последняя дошедшая
/// передача (sent / file_only), свежие первыми. Подпись — из нынешней
/// карточки человека; удалённого — та, что была при передаче.
List<SharedTo> sharedWith(String record, Map<String, dynamic> book) {
  final people = <String, Map<String, dynamic>>{
    for (final p in (book['people'] as List? ?? const []))
      if (p is Map<String, dynamic>) '${p['id']}': p,
  };
  final last = <String, Map<String, dynamic>>{};
  for (final s in (book['shares'] as List? ?? const [])) {
    if (s is! Map<String, dynamic>) continue;
    final st = '${s['status'] ?? ''}';
    if (st != 'sent' && st != 'file_only') continue;
    if (!(s['records'] as List? ?? const []).contains(record)) continue;
    final id = '${s['person'] ?? ''}';
    final key = id.isNotEmpty ? id : 'name:${s['name'] ?? ''}';
    final ts = (s['ts'] as num?)?.toInt() ?? 0;
    final was = last[key];
    if (was == null || ((was['ts'] as num?)?.toInt() ?? 0) < ts) last[key] = s;
  }
  final out = [
    for (final e in last.entries)
      SharedTo(
        '${e.value['person'] ?? ''}',
        people[e.key] != null ? personLabel(people[e.key]!) : '${e.value['name'] ?? ''}',
        (e.value['ts'] as num?)?.toInt() ?? 0,
        shareHow(e.value),
      ),
  ];
  out.sort((a, b) => b.ts.compareTo(a.ts));
  return out;
}

String shareDay(int ts, {DateTime? now}) {
  final d = DateTime.fromMillisecondsSinceEpoch(ts * 1000);
  String p(int v) => v.toString().padLeft(2, '0');
  final y = (now ?? DateTime.now()).year == d.year ? '' : '.${p(d.year % 100)}';
  return '${p(d.day)}.${p(d.month)}$y';
}

/// Блок карточки. Ничего не передавали — блока нет.
class SharedWithBlock extends StatefulWidget {
  final AppModel model;
  final String record;
  const SharedWithBlock({super.key, required this.model, required this.record});

  @override
  State<SharedWithBlock> createState() => _SharedWithBlockState();
}

class _SharedWithBlockState extends State<SharedWithBlock> {
  /// Строк видно сразу; остальные — «ещё N».
  static const _shown = 3;

  @override
  void initState() {
    super.initState();
    // Передать мог и агент — освежаем историю при раскрытии.
    widget.model.peopleTouch().then((_) {
      if (mounted) setState(() {});
    });
  }

  void _open() => widget.model.openTab(Tabs.people);

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final list = sharedWith(widget.record, widget.model.peopleSeen);
    if (list.isEmpty) return const SizedBox.shrink();
    Widget tap(Widget child) => Tooltip(
          message: tr('shw_open'),
          waitDuration: const Duration(milliseconds: 500),
          child: InkWell(onTap: _open, borderRadius: BorderRadius.circular(6), child: child),
        );
    // В узком окне строка не влезает целиком — каналы переносятся, а не
    // обрезаются до «Telegram + по…».
    final lines = MediaQuery.of(context).size.width < 560 ? 2 : 1;
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      SecHead(tr('shw_title'), icon: 'people', count: list.length),
      for (final s in list.take(_shown))
        tap(Padding(
          padding: const EdgeInsets.symmetric(vertical: 3, horizontal: 2),
          child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Padding(padding: const EdgeInsets.only(top: 3), child: Ic('user', 12, t.acc)),
            const SizedBox(width: 7),
            Expanded(
              child: Text.rich(
                TextSpan(children: [
                  TextSpan(text: s.label, style: ui(t, fBody, color: t.ink)),
                  TextSpan(text: ' · ${shareDay(s.ts)} · ${s.how}', style: ui(t, fMeta, color: t.ink3)),
                ]),
                maxLines: lines, overflow: TextOverflow.ellipsis,
              ),
            ),
          ]),
        )),
      if (list.length > _shown)
        tap(Padding(
          padding: const EdgeInsets.fromLTRB(21, 2, 2, 2),
          child: Text(trs('shw_more', '${list.length - _shown}'), style: ui(t, fMeta, color: t.acc)),
        )),
    ]);
  }
}
