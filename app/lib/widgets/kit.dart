import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../i18n.dart';
import '../models.dart';
import '../theme.dart';
import 'ui.dart';

const double kCtlH = 30, kTagH = 20, kLead = 30, kLeadIc = 15, kIcMeta = 12;
const double kMainW = 112;
// Только ступени шкалы приложения (type_scale_test): 10.5/11.5/12.5/15.
const double fTitle = 15, fBody = 12.5, fMeta = 11.5, fTag = 10.5;

/// Порядок типов входа в фильтре.
const kKindOrder = ['web', 'ssh', 'db', 'rdp', 'smb', 'vnc', 'winbox', 'token', 'other', 'none'];

String kindIcon(String k) => switch (k) {
      'ssh' => 'term',
      'rdp' || 'vnc' || 'winbox' => 'monitor',
      'smb' => 'folder',
      'db' => 'db',
      'token' => 'key',
      // «Другое» — значение без входа: пароль BIOS, ключ управления.
      'other' => 'shield',
      'none' => 'lock',
      _ => 'globe',
    };

/// Тип входа доступа: его метод, а без адреса — «без адреса».
String accKind(VaultRecord r, Access a) {
  if (a.kind == 'token') return 'token';
  final addr = a.addr.trim().isNotEmpty ? a.addr : r.addr;
  if (addr.trim().isEmpty && a.kind == 'web') return 'none';
  return a.kind;
}

/// Тип входа плоской записи (без доступов карточки).
String flatKind(VaultRecord r) {
  if (r.auth.contains('ssh') || r.category == 'srv') return 'ssh';
  if (r.addr.trim().isEmpty) return 'none';
  return 'web';
}

/// Какие типы входа есть у записи.
Set<String> recKinds(VaultRecord r) =>
    r.creds.isEmpty ? {flatKind(r)} : {for (final a in r.creds) accKind(r, a)};

/// Место записи — первая часть метки «Работа/Серверы».
String recPlace(VaultRecord r) {
  if (r.tag == null) return '';
  final name = tagStore[r.tag]?.name ?? r.tag!;
  return name.contains('/') ? name.split('/').first : name;
}


/// Полный путь папки записи: имя из словаря или сам тег.
String recTagPath(VaultRecord r) =>
    r.tag == null ? '' : (tagStore[r.tag]?.name ?? r.tag!);

/// Части пути без пустых: «Работа//Прод/» → [Работа, Прод].
List<String> tagSegs(String path) =>
    [for (final s in path.split('/')) if (s.trim().isNotEmpty) s.trim()];

/// Лежит ли путь в папке [at] (или это она сама). Пустая [at] — корень.
bool inFolder(String path, List<String> at) {
  final s = tagSegs(path);
  if (s.length < at.length) return false;
  for (var i = 0; i < at.length; i++) {
    if (s[i] != at[i]) return false;
  }
  return true;
}

/// Вложенные папки уровня [at] со счётом записей под каждой.
Map<String, int> folderKids(Iterable<String> paths, List<String> at) {
  final out = <String, int>{};
  for (final p in paths) {
    final s = tagSegs(p);
    if (s.length <= at.length || !inFolder(p, at)) continue;
    out[s[at.length]] = (out[s[at.length]] ?? 0) + 1;
  }
  return out;
}

/// Все известные папки: пути записей, их предки и словарь тегов — чтобы
/// только что заведённая пустая папка тоже была видна в выборе.
Set<String> knownFolders(Iterable<VaultRecord> records) {
  final out = <String>{};
  void add(String p) {
    final s = tagSegs(p);
    for (var i = 1; i <= s.length; i++) {
      out.add(s.take(i).join('/'));
    }
  }
  for (final r in records) {
    add(recTagPath(r));
  }
  for (final m in tagStore.values) {
    add(m.name);
  }
  return out;
}

/// Тег для записи по пути: id словаря, если такое имя там есть (старые
/// записи и так на него ссылаются), иначе сам путь.
String tagForPath(String path) {
  for (final e in tagStore.entries) {
    if (e.value.name == path) return e.key;
  }
  return path;
}

/// Новый путь после переименования папки [from] в [to]: сама папка и всё
/// под ней (граница — только «/», «Работа/СерверыX» не задевается). То же
/// правило, что у агента (daemon `tag_renamed`).
String? tagRenamed(String old, String from, String to) {
  if (from.isEmpty) return null;
  if (old == from) return to;
  if (old.startsWith('$from/')) return '$to${old.substring(from.length)}';
  return null;
}

/// Хост записи — для групп «по общему адресу».
String recHost(VaultRecord r) {
  var a = r.addr.trim();
  if (a.isEmpty && r.creds.isNotEmpty) {
    a = r.creds.firstWhere((c) => c.addr.trim().isNotEmpty, orElse: () => r.creds.first).addr.trim();
  }
  a = a.replaceFirst(RegExp(r'^[a-z][a-z0-9+.\-]*://', caseSensitive: false), '');
  a = a.split('/').first;
  if (a.contains('@')) a = a.split('@').last;
  return a.split(':').first.toLowerCase();
}

/// Имя записи → (заголовок, хвост): эмодзи-приставка снимается, «Plesk ·
/// 198.51.100.15» делится по « · ». Хвост показывается приглушённым.
(String, String) splitTitle(String name) {
  var n = name.trim();
  if (n.isNotEmpty && n.runes.first > 0x2000 && n.contains(' ')) n = n.substring(n.indexOf(' ') + 1);
  final i = n.indexOf(' · ');
  return i < 0 ? (n, '') : (n.substring(0, i), n.substring(i + 3));
}

/// Что с записью не так: итог проверки паролей за сеанс + «давно не
/// менялся» (больше полугода — то же правило, что у напоминаний).
Set<String> recFlags(AppModel m, VaultRecord r) {
  final f = <String>{...?m.pwFlags[r.name]};
  if (r.hasPass && r.changed > 0) {
    final days = DateTime.now().difference(DateTime.fromMillisecondsSinceEpoch(r.changed * 1000)).inDays;
    if (days >= 180) f.add('old');
  }
  return f;
}

/// Стекло строки/карточки. `on` — выбранная/раскрытая (тёплый отсвет).
BoxDecoration glassDeco(Tk t, {bool on = false, bool hover = false, double radius = 12}) => BoxDecoration(
      borderRadius: BorderRadius.circular(radius),
      gradient: LinearGradient(
        begin: Alignment.topCenter,
        end: Alignment.bottomCenter,
        colors: on
            ? [t.acc.withValues(alpha: .09), t.surf.withValues(alpha: .46)]
            : [
                (t.light ? Colors.black : Colors.white).withValues(alpha: hover ? .06 : .035),
                t.surf.withValues(alpha: hover ? .48 : .34),
              ],
      ),
      border: Border.all(
          color: on
              ? t.acc.withValues(alpha: .36)
              : (t.light ? Colors.black : Colors.white).withValues(alpha: hover ? .12 : .07)),
    );

/// Фильтр — той же высоты, шрифта, значка и скругления, что Btn sm.
/// `quiet` — второстепенный (место): без рамки, пока не выбран.
class FChip extends StatelessWidget {
  final String text;
  final String? icon;
  final bool on, warn, quiet, clear;
  final VoidCallback onTap;
  const FChip(this.text, this.on,
      {super.key, this.icon, this.warn = false, this.quiet = false, this.clear = false, required this.onTap});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final c = warn ? t.warn : t.acc;
    final fg = on ? (quiet ? t.ink : c) : (warn ? c : (quiet ? t.ink3 : t.ink2));
    final bg = on
        ? (quiet ? t.surf3 : c.withValues(alpha: .16))
        : (quiet ? Colors.transparent : t.surf2.withValues(alpha: .6));
    final br = on
        ? (quiet ? t.surf3 : c.withValues(alpha: .6))
        : (quiet ? Colors.transparent : (warn ? c.withValues(alpha: .35) : t.lineSoft));
    return MouseRegion(
      cursor: SystemMouseCursors.click,
      child: GestureDetector(
        onTap: onTap,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 180),
          height: kCtlH,
          padding: const EdgeInsets.symmetric(horizontal: chipPadH),
          decoration: BoxDecoration(
            color: bg,
            borderRadius: BorderRadius.circular(chipRadius),
            border: Border.all(color: br),
          ),
          child: Row(mainAxisSize: MainAxisSize.min, children: [
            if (icon != null) ...[Ic(icon!, chipIcon, fg), const SizedBox(width: 6)],
            Text(text, style: ui(t, chipFont, weight: on ? 600 : 400, color: fg)),
            if (clear) ...[const SizedBox(width: 6), Ic('x', kIcMeta, fg)],
          ]),
        ),
      ),
    );
  }
}

/// Шапка раздела: значок 12, подпись капсом, счётчик, справа пояснение.
class SecHead extends StatelessWidget {
  final String label;
  final String? icon, note;
  final int? count;
  final double? chev;
  final bool warnNote;
  const SecHead(this.label,
      {super.key, this.icon, this.count, this.note, this.chev, this.warnNote = false});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Padding(
      padding: const EdgeInsets.fromLTRB(2, 16, 2, 8),
      child: Row(children: [
        if (chev != null) ...[
          AnimatedRotation(turns: chev!, duration: const Duration(milliseconds: 220),
              child: Ic('chev', kIcMeta, t.ink3)),
          const SizedBox(width: 7),
        ],
        if (icon == 'star')
          Text('★', style: TextStyle(fontSize: 12, color: t.acc))
        else if (icon != null)
          Ic(icon!, kIcMeta, t.ink3),
        if (icon != null) const SizedBox(width: 7),
        Text(label.toUpperCase(), style: lbl(t)),
        if (count != null) ...[
          const SizedBox(width: 7),
          Text('$count', style: ui(t, fMeta, color: t.ink3)),
        ],
        const Spacer(),
        if (note != null)
          Flexible(
            flex: 3,
            child: Text(note!, maxLines: 1, overflow: TextOverflow.ellipsis, textAlign: TextAlign.right,
                style: ui(t, fTag, color: warnNote ? t.warn : t.ink3)),
          ),
      ]),
    );
  }
}

/// Значок в начале строки — в плашке одного размера везде.
class Lead extends StatelessWidget {
  final String icon;
  final bool on;
  final Color? tint;
  final bool big;
  const Lead(this.icon, {super.key, this.on = false, this.tint, this.big = false});
  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final c = tint ?? (on ? t.acc : null);
    return Container(
      width: big ? 38 : kLead, height: big ? 38 : kLead,
      decoration: BoxDecoration(
        color: c != null ? c.withValues(alpha: tint != null ? .24 : .14) : t.surf3.withValues(alpha: .8),
        borderRadius: BorderRadius.circular(big ? chipRadius + 2 : chipRadius),
        border: tint != null ? Border.all(color: tint!.withValues(alpha: .7), width: 1.2) : null,
      ),
      alignment: Alignment.center,
      child: Ic(icon, big ? 20 : kLeadIc, c ?? t.ink2),
    );
  }
}

/// Метка — один вид на всё: «основной», «2FA», «в работе».
class Tag extends StatelessWidget {
  final String text;
  final Color c;
  final bool strong;
  const Tag(this.text, this.c, {super.key, this.strong = false});
  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Container(
      height: kTagH,
      padding: const EdgeInsets.symmetric(horizontal: 7),
      decoration: BoxDecoration(
        color: strong ? c.withValues(alpha: .13) : t.surf3.withValues(alpha: .7),
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: strong ? c.withValues(alpha: .35) : Colors.transparent),
      ),
      child: Row(mainAxisSize: MainAxisSize.min, children: [
        Text(text, style: ui(t, fTag, weight: strong ? 600 : 400, color: c)),
      ]),
    );
  }
}

/// Подпись проблемы записи для второй строки: цвет и слово.
(Color, String)? flagLine(Tk t, Set<String> f) {
  if (f.contains('pwned')) return (t.crit, tr('v2_f_pwned'));
  if (f.contains('weak')) return (t.warn, tr('v2_f_weak'));
  if (f.contains('reused')) return (t.warn, tr('v2_f_reused'));
  if (f.contains('old')) return (t.ink2, tr('v2_f_old'));
  return null;
}

/// Выбор из двух-трёх — плитка с подписью и пояснением (уровень записи).
class ChoiceTile extends StatelessWidget {
  final String title, why;
  final bool on;
  final VoidCallback onTap;
  const ChoiceTile(this.title, this.why, this.on, {super.key, required this.onTap});
  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return MouseRegion(
      cursor: SystemMouseCursors.click,
      child: GestureDetector(
        onTap: onTap,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 180),
          padding: const EdgeInsets.fromLTRB(11, 9, 11, 9),
          decoration: BoxDecoration(
            color: on ? t.acc.withValues(alpha: .12) : t.surf.withValues(alpha: .45),
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: on ? t.acc.withValues(alpha: .6) : t.lineSoft),
          ),
          child: Row(children: [
            Container(
              width: 14, height: 14,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                border: Border.all(color: on ? t.acc : t.ink3, width: on ? 4.5 : 1.3),
              ),
            ),
            const SizedBox(width: 9),
            Expanded(
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text(title, style: ui(t, fBody, weight: 600, color: on ? t.acc : t.ink)),
                Text(why, maxLines: 2, overflow: TextOverflow.ellipsis, style: ui(t, fMeta, color: t.ink3)),
              ]),
            ),
          ]),
        ),
      ),
    );
  }
}

/// «1 запись / 2 записи / 5 записей» — склонение обязательно.
String recWord(int n) =>
    uiLang == 'ru' ? plural(n, tr('v2_rec_1'), tr('v2_rec_2'), tr('v2_rec_5')) : (n == 1 ? 'record' : 'records');


final ValueNotifier<String?> openCard = ValueNotifier<String?>(null);

/// Метка карточки записи в [openCard]. Раздел «Недавние» (`used`) и общий
/// список держат одну запись дважды — раскрываться должна та, что нажали.
/// Одна функция на всех: «Люди» ставили «rec:имя», а строки ждали
/// «rec:l:имя» — переход из «Людей» не раскрывал ничего.
/// `fav` — строка раздела «Избранное»: третье место, где запись стоит на
/// экране, со своей меткой — иначе раскрывались бы сразу две строки.
String recCardKey(String name, {bool used = false, bool fav = false}) =>
    'rec:${fav ? 'f' : used ? 'u' : 'l'}:$name';

/// Раскрытие «пузырём»: высота растёт мягко, содержимое проявляется и чуть
/// дорастает до своего размера; сворачивание — то же в обратную сторону,
/// содержимое не исчезает рывком до конца анимации.
class Bubble extends StatefulWidget {
  final bool open;
  final Widget Function() builder;
  const Bubble({super.key, required this.open, required this.builder});
  @override
  State<Bubble> createState() => _BubbleState();
}

class _BubbleState extends State<Bubble> with SingleTickerProviderStateMixin {
  late final AnimationController _c = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 460),
      reverseDuration: const Duration(milliseconds: 340),
      value: widget.open ? 1 : 0);
  late final Animation<double> _size = CurvedAnimation(
      parent: _c, curve: const Cubic(.2, .9, .25, 1), reverseCurve: const Cubic(.5, 0, .75, .4));
  late final Animation<double> _fade = CurvedAnimation(
      parent: _c, curve: const Interval(.15, 1, curve: Curves.easeOut),
      reverseCurve: const Interval(0, .7, curve: Curves.easeIn));
  late final Animation<double> _scale = Tween(begin: .96, end: 1.0).animate(CurvedAnimation(
      parent: _c, curve: Curves.easeOutBack, reverseCurve: Curves.easeIn));

  @override
  void didUpdateWidget(Bubble old) {
    super.didUpdateWidget(old);
    if (widget.open != old.open) widget.open ? _c.forward() : _c.reverse();
  }

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => AnimatedBuilder(
        animation: _c,
        builder: (context, _) {
          if (_c.value == 0) return const SizedBox(width: double.infinity);
          return ClipRect(
            child: Align(
              alignment: Alignment.topCenter,
              heightFactor: _size.value.clamp(0, 1),
              child: Opacity(
                opacity: _fade.value.clamp(0, 1),
                child: Transform.scale(
                  scale: _scale.value,
                  alignment: Alignment.topCenter,
                  child: widget.builder(),
                ),
              ),
            ),
          );
        },
      );
}


/// Входы одного типа по всем записям: у карточки — её доступы, у плоской
/// записи — она сама. Тип: web · ssh · rdp (RDP, VNC, WinBox) · smb · api
/// (токены и пароли баз).
List<(VaultRecord, Access?)> accessesOfType(List<VaultRecord> recs, String type) {
  bool fits(String k) => switch (type) {
        'rdp' => k == 'rdp' || k == 'vnc' || k == 'winbox',
        'api' => k == 'token' || k == 'db',
        _ => k == type,
      };
  final out = <(VaultRecord, Access?)>[];
  for (final r in recs) {
    if (r.service) continue;
    if (r.creds.isEmpty) {
      if (fits(flatKind(r))) out.add((r, null));
    } else {
      for (final a in r.creds) {
        if (fits(accKind(r, a))) out.add((r, a));
      }
    }
  }
  return out;
}


bool fuzzyHit(String hay, String q) {
  final h = hay.toLowerCase();
  final s = q.trim().toLowerCase();
  if (s.isEmpty || h.contains(s)) return true;
  // С 3 букв («for» → «Fogejo»), но первая буква слова обязана совпасть:
  // опечатку в первой букве делают редко, а без этого правила короткий
  // запрос цеплял бы половину списка.
  if (s.length < 3) return false;
  final allow = s.length >= 8 ? 2 : 1;
  for (final w in h.split(RegExp(r'[^\p{L}\p{N}]+', unicode: true))) {
    if (w.isEmpty || w[0] != s[0]) continue;
    if (w.length < s.length - allow) continue;
    for (var n = s.length - allow; n <= s.length + allow; n++) {
      if (n <= 0 || n > w.length) continue;
      if (_editDistance(s, w.substring(0, n), allow) <= allow) return true;
    }
  }
  return false;
}

/// Расстояние Левенштейна с ранним выходом, когда уже больше [cap].
int _editDistance(String a, String b, int cap) {
  var prev = List<int>.generate(b.length + 1, (j) => j);
  for (var i = 1; i <= a.length; i++) {
    final cur = List<int>.filled(b.length + 1, 0)..[0] = i;
    var best = cur[0];
    for (var j = 1; j <= b.length; j++) {
      final cost = a.codeUnitAt(i - 1) == b.codeUnitAt(j - 1) ? 0 : 1;
      cur[j] = [prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost].reduce((x, y) => x < y ? x : y);
      if (cur[j] < best) best = cur[j];
    }
    if (best > cap) return cap + 1;
    prev = cur;
  }
  return prev[b.length];
}

/// Путь папки строкой: «Все папки › Проекты › Сервисы». Части до
/// последней — ссылки «подняться сюда». Так человек всегда видит, на каком
/// уровне он стоит; прежний ряд чипов с одиноким «›» этого не говорил.
///
/// [root] — первая часть, которая есть всегда («Все папки» в фильтре);
/// [empty] — что писать, когда путь пуст, а корня нет («Без папки»).
class FolderPath extends StatelessWidget {
  final List<String> path;
  final ValueChanged<List<String>> onUp;
  final String? root;
  final String? empty;
  const FolderPath(this.path, {super.key, required this.onUp, this.root, this.empty});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final crumbs = <(String, List<String>)>[
      if (root != null) (root!, const []),
      for (var i = 0; i < path.length; i++) (path[i], path.take(i + 1).toList()),
    ];
    final sep = Padding(
      padding: const EdgeInsets.symmetric(horizontal: 6),
      child: Text('›', style: ui(t, fBody, color: t.ink3)),
    );
    return Row(children: [
      Ic('folder', chipIcon, path.isEmpty ? t.ink3 : t.acc),
      const SizedBox(width: 7),
      Expanded(
        // Длинный путь прокручивается, а не рвётся; конец — на виду
        // (reverse), а короткий стоит слева (minWidth во всю ширину).
        child: LayoutBuilder(builder: (context, box) => SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          reverse: true,
          child: ConstrainedBox(
            constraints: BoxConstraints(minWidth: box.maxWidth),
            child: Row(children: [
            if (crumbs.isEmpty)
              Text(empty ?? '', style: ui(t, fBody, color: t.ink3)),
            for (final (i, (name, to)) in crumbs.indexed) ...[
              if (i > 0) sep,
              i == crumbs.length - 1
                  ? Text(name, style: ui(t, fBody, weight: 600))
                  : _Crumb(name, () => onUp(to)),
            ],
          ]),
          ),
        )),
      ),
    ]);
  }
}

class _Crumb extends StatefulWidget {
  final String text;
  final VoidCallback onTap;
  const _Crumb(this.text, this.onTap);
  @override
  State<_Crumb> createState() => _CrumbState();
}

class _CrumbState extends State<_Crumb> {
  bool _hover = false;
  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return MouseRegion(
      cursor: SystemMouseCursors.click,
      onEnter: (_) => setState(() => _hover = true),
      onExit: (_) => setState(() => _hover = false),
      child: GestureDetector(
        onTap: widget.onTap,
        child: Text(widget.text,
            style: ui(t, fBody, color: _hover ? t.acc : t.ink2).copyWith(
                decoration: TextDecoration.underline,
                decorationColor: (_hover ? t.acc : t.ink3).withValues(alpha: .6))),
      ),
    );
  }
}
