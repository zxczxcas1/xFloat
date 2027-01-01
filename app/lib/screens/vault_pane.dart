// Ресурсы — главная панель прототипа: поиск, группировка, сортировка,
// фильтр по тегам, раскрывающиеся строки с фактами и лаунчером.
// Функционал настоящий: показ с TTL, копирование демоном, запуск программ.
import 'dart:async';
import 'dart:io';

import '../platform.dart' as plat;
import '../tabs.dart';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import 'bw_import.dart';
import 'pw_change.dart';
import 'record_form.dart';
import '../theme.dart';
import '../widgets/pin_pad.dart';
import '../widgets/reminder.dart';
import '../widgets/token_lead.dart';
import 'setup_pane.dart';
import 'share_sheet.dart';
import 'shared_with.dart';
import '../widgets/kit.dart';
import '../widgets/ui.dart';

/// Нажимать ли Enter после автоввода — привычка одного вечера, а не
/// настройка программы: живёт до закрытия окна и никуда не пишется.
bool _typeEnter = true;

class VaultPane extends StatefulWidget {
  final AppModel model;
  final AppSettings settings;
  final bool compact;
  const VaultPane(
      {super.key, required this.model, required this.settings, required this.compact});

  @override
  State<VaultPane> createState() => _VaultPaneState();
}

class _VaultPaneState extends State<VaultPane> {
  String _q = '';
  final int _sort = 0; // 0 по имени · 1 сначала критичные · 2 недавние сверху
  final Set<String> _tagFilter = {};
  /// Новый вид: фильтр по ТИПУ входа (null — все), месту и «вниманию»,
  /// открытая группа по адресу (null — главный экран).
  String? _kind;
  /// Открытая папка меток: путь по частям, пусто — все записи. Теги —
  /// папки («Работа/Demo/Прод»), фильтр идёт по дереву.
  List<String> _folder = const [];
  bool _attn = false;
  bool _unchecked = false;
  /// Фильтр «Пора сменить»: срок смены пароля прошёл или близко (5A).
  bool _due = false;
  String? _hostGroup;
  final GlobalKey _moreKey = GlobalKey();
  final Set<String> _closed = {};
  /// Группа «Служебные» по умолчанию свёрнута: токены синка и ботов
  /// нужны редко, а среди рабочих сервисов они шумели.
  bool _svcOpen = false;
  /// Якорь кнопки «Бэкап под фразой» — по нему открываем её меню под
  /// кнопкой, чтобы сама кнопка была обычной Btn, как соседи в шапке.
  final GlobalKey _backupBtnKey = GlobalKey();

  final _findCtrl = TextEditingController();
  final _findFocus = FocusNode(debugLabel: 'vault-find');
  final _listCtrl = ScrollController();
  /// Выбранная строка — метка [recCardKey]. Её действия зовут клавиши:
  /// Enter — пароль в буфер, Cmd/Ctrl+Enter — главное действие («Войти»).
  /// null или строка, которой в списке уже нет, — первая в списке.
  String? _sel;
  /// Строки в порядке показа — по ним ходят стрелки. Пересобирается при
  /// каждой отрисовке списка.
  List<String> _order = const [];
  final _rowKeys = <String, GlobalKey<_RowState>>{};

  GlobalKey<_RowState> _gk(String id) =>
      _rowKeys.putIfAbsent(id, () => GlobalKey<_RowState>(debugLabel: id));

  /// Какая строка выбрана сейчас на деле.
  String? get _selNow =>
      _order.contains(_sel) ? _sel : (_order.isEmpty ? null : _order.first);

  @override
  void initState() {
    super.initState();
    HardwareKeyboard.instance.addHandler(_hotkey);
  }

  @override
  void dispose() {
    HardwareKeyboard.instance.removeHandler(_hotkey);
    _findCtrl.dispose();
    _findFocus.dispose();
    _listCtrl.dispose();
    super.dispose();
  }

  /// Cmd+F (macOS) или Ctrl+F — курсор в поиск, где бы он ни был. Ловим
  /// на уровне окна: после щелчка по кнопке фокуса может не быть нигде.
  /// Пока поверх открыта шторка или диалог, сочетание не наше.
  bool _hotkey(KeyEvent e) {
    if (e is! KeyDownEvent || e.logicalKey != LogicalKeyboardKey.keyF) return false;
    final kb = HardwareKeyboard.instance;
    if (!(Platform.isMacOS ? kb.isMetaPressed : kb.isControlPressed)) return false;
    if (!mounted || !(ModalRoute.of(context)?.isCurrent ?? true)) return false;
    _findFocus.requestFocus();
    _findCtrl.selection =
        TextSelection(baseOffset: 0, extentOffset: _findCtrl.text.length);
    return true;
  }

  /// Клавиши списка работают, пока курсор в поиске: стрелки ходят по
  /// строкам, Enter копирует пароль выбранной, с Cmd/Ctrl — входит.
  /// В другом месте (открытое меню, поле шторки) клавиши не трогаем.
  KeyEventResult _onKey(FocusNode node, KeyEvent e) {
    if (e is KeyUpEvent || !_findFocus.hasFocus) return KeyEventResult.ignored;
    final k = e.logicalKey;
    if (k == LogicalKeyboardKey.arrowDown || k == LogicalKeyboardKey.arrowUp) {
      _move(k == LogicalKeyboardKey.arrowDown ? 1 : -1);
      return KeyEventResult.handled;
    }
    if (e is KeyRepeatEvent) return KeyEventResult.ignored;
    if (k == LogicalKeyboardKey.enter || k == LogicalKeyboardKey.numpadEnter) {
      final kb = HardwareKeyboard.instance;
      _rowDo(enter: kb.isMetaPressed || kb.isControlPressed);
      return KeyEventResult.handled;
    }
    if (k == LogicalKeyboardKey.escape && _findCtrl.text.isNotEmpty) {
      _setQuery('');
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  /// Строка целиком в видимой части списка.
  bool _rowSeen(BuildContext c) {
    final box = c.findRenderObject(), view = Scrollable.maybeOf(c)?.context.findRenderObject();
    if (box is! RenderBox || view is! RenderBox || !box.attached || !view.attached) return false;
    final top = box.localToGlobal(Offset.zero, ancestor: view).dy;
    return top > -1 && top + box.size.height < view.size.height + 1;
  }

  void _move(int d) {
    if (_order.isEmpty) return;
    final i = _order.indexOf(_selNow ?? '');
    final j = (i + d).clamp(0, _order.length - 1);
    setState(() => _sel = _order[j]);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      // Первая строка — вместе с шапкой раздела над ней.
      if (j == 0 && _listCtrl.hasClients) {
        _listCtrl.jumpTo(0);
        return;
      }
      final c = _rowKeys[_order[j]]?.currentContext;
      if (c == null) {
        // Выбранную строку увели далеко колесом — она не построена:
        // прыгаем примерно к ней, точно встанет следующим кадром.
        if (!_listCtrl.hasClients) return;
        _listCtrl.jumpTo(_listCtrl.position.maxScrollExtent * j / _order.length);
        WidgetsBinding.instance.addPostFrameCallback((_) {
          final c2 = mounted ? _rowKeys[_order.elementAtOrNull(j)]?.currentContext : null;
          if (c2 != null) Scrollable.ensureVisible(c2, alignment: 0.5);
        });
        return;
      }
      Scrollable.ensureVisible(c,
          duration: const Duration(milliseconds: 120),
          alignmentPolicy: d > 0
              ? ScrollPositionAlignmentPolicy.keepVisibleAtEnd
              : ScrollPositionAlignmentPolicy.keepVisibleAtStart);
    });
  }

  /// Действие выбранной строки с клавиатуры. Строка за краем прокрутки —
  /// сначала показываем её и ничего не делаем: скопировать пароль записи,
  /// которой человек не видит, хуже, чем не скопировать.
  void _rowDo({required bool enter}) {
    final st = _rowKeys[_selNow]?.currentState;
    if (st == null || !_rowSeen(st.context)) {
      _move(0);
      return;
    }
    enter ? st.runMain() : st.copyMain();
  }

  /// Новый запрос поиска: и в поле, и в списке; выбор — снова первая строка.
  void _setQuery(String v) {
    if (_findCtrl.text != v) _findCtrl.text = v;
    setState(() {
      _q = v;
      _sel = null;
    });
    if (_listCtrl.hasClients) _listCtrl.jumpTo(0);
  }

  void refresh() => setState(() {});

  /// Ищем по ВСЕМУ, что человек сам вписал.
  ///
  /// Было: имя, логин, категория. А описание, заметка и метка в поиск не
  /// попадали — при том, что описание видно прямо в строке, а заметку
  /// человек и пишет затем, чтобы потом по ней вспомнить. Он набирал
  /// «бухгалтерия», видел «Ничего не нашлось» и решал, что записи нет.
  bool _matches(VaultRecord r, String q) {
    if (q.isEmpty) return true;
    final tag = r.tag != null ? tagStore[r.tag]?.name ?? '' : '';
    for (final field in [
      r.name, r.username, r.addr, r.desc, r.note, tag, catMeta(r.category).name,
      for (final a in r.creds) ...[a.username, a.addr, a.label],
    ]) {
      if (fuzzyHit(field, q)) return true;
    }
    return false;
  }

  List<VaultRecord> _filtered() {
    final q = _q.trim().toLowerCase();
    final list = [
      for (final r in widget.model.records)
        if (_matches(r, q) &&
            (_tagFilter.isEmpty || _tagFilter.contains(r.tag)) &&
            (_kind == null || recKinds(r).contains(_kind)) &&
            (_folder.isEmpty || inFolder(recTagPath(r), _folder)) &&
            (!_attn || recFlags(widget.model, r).isNotEmpty) &&
            (!_unchecked || (!r.service && !r.verifiedFresh)) &&
            (!_due || r.dueSoon) &&
            (_hostGroup == null || recHost(r) == _hostGroup))
          r
    ];
    list.sort((a, b) {
      if (_sort == 1) {
        final d = (a.crit ? 0 : 1) - (b.crit ? 0 : 1);
        if (d != 0) return d;
      }
      // «Недавние сверху»: чем позже пользовались, тем выше. Те, к
      // которым не обращались ни разу, уходят в конец — но не теряются,
      // и внутри себя остаются по алфавиту, иначе список из «нулей»
      // перемешивался бы на ровном месте.
      if (_sort == 2 && a.used != b.used) return b.used.compareTo(a.used);
      return a.name.compareTo(b.name);
    });
    return list;
  }

  /// Отправить черновик одной транзакцией: одно касание вместо ста.
  bool _committing = false;

  Future<void> _commitEdit() async {
    // Пакет правок идёт на железку не мгновенно, а кнопка оставалась
    // живой: второй тап — вторая транзакция на карту (ревизия).
    if (_committing) return;
    _committing = true;
    try {
      await _commitEditInner();
    } finally {
      _committing = false;
    }
  }

  Future<void> _commitEditInner() async {
    final m = widget.model;
    final n = m.pendingCount;
    if (n == 0) {
      await m.cancelEdit();
      return;
    }
    final res = await m.commitEdit();
    if (!mounted) return;
    // Отказ НЕ выбрасывает черновик: человек только что описал сотню
    // правок, и потерять их из-за сорвавшегося подтверждения было бы
    // худшим, что можно сделать. Остаются в черновике, решает он.
    toast(context,
        res['ok'] == true ? '${tr('em_saved')}: $n' : errFrom(res));
  }

  Future<void> _cancelEdit() async {
    final t = Theme.of(context).extension<Tk>()!;
    final m = widget.model;
    if (m.pendingCount > 0) {
      final ok = await sheet<bool>(context, Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('em_drop_t'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 8),
        Text('${tr('em_drop_s')} · ${m.pendingCount}',
            style: ui(t, 12.5, color: t.ink2)),
        const SizedBox(height: 16),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('cancel'), quiet: true, sm: false,
              onTap: () => Navigator.of(context).pop(false)),
          const SizedBox(width: 8),
          Btn(tr('em_drop_do'), solid: true, sm: false,
              onTap: () => Navigator.of(context).pop(true)),
        ]),
      ]));
      if (ok != true) return;
    }
    await m.cancelEdit();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final all = widget.model.records;
    final list = _filtered();
    // Порядок строк соберёт _rows; пустой список — и ходить не по чему.
    _order = const [];

    // Потолок ширины у всей колонки, а не у карточки.
    //
    // Сначала я ограничил тело карточки — и получил дыру ВНУТРИ рамки:
    // шапка записи шла во всю ширину, а содержимое обрывалось раньше.
    // Ровно то «непонятное пустое место справа», от которого уходили.
    // Ограничивать надо всё разом: поиск, заголовки групп и карточки —
    // тогда лишнее место остаётся ЗА колонкой и читается полем страницы.
    //
    // Влево, а не по центру: слева от панели стоит меню, и колонка,
    // уехавшая от него к середине, распадается на две.
    return LayoutBuilder(builder: (context, cs) {
      final side = widget.compact ? 13.0 : 18.0;
      const extra = 0.0;
      return Focus(
        canRequestFocus: false,
        skipTraversal: true,
        onKeyEvent: _onKey,
        child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Padding(
        padding: EdgeInsets.fromLTRB(side, widget.compact ? 12 : 16, side + extra, 2),
        child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
        // Напоминание — сверху и ОДНО: список предупреждений человек
        // закрывает не читая, и следующее, настоящее, пропустит.
        //
        // Отдельного баннера «Ключ на заводских настройках» здесь больше
        // нет: он говорил ровно то же, что напоминание, только другими
        // словами и с другой кнопкой — два предупреждения об одном
        // стояли стопкой. Заводские креды приходят сюда пунктом
        // готовности, как и всё остальное.
        ReminderBanner(
          model: widget.model,
          onFix: (id) => openSetupWizard(context, widget.model, focus: id),
        ),
        if (_hostGroup != null)
          _HostHead(
            host: _hostGroup!,
            recs: all.where((r) => recHost(r) == _hostGroup).length,
            onBack: () => setState(() => _hostGroup = null),
          )
        else
        Row(crossAxisAlignment: CrossAxisAlignment.center, children: [
          Text(tr('tab_res'), style: ui(t, widget.compact ? 18 : 22, weight: 600)),
          const SizedBox(width: 10),
          Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Text(
                // Любой фильтр сузил список — говорим «N из M».
                list.length == all.length
                    ? '${all.length}'
                    : '${list.length} ${tr('of')} ${all.length}',
                style: ui(t, 12.5, color: t.ink3)),
          ),
          const Spacer(),
          if (widget.model.editing) ...[
            Btn(tr('em_cancel'), quiet: true, onTap: _cancelEdit),
            const SizedBox(width: 7),
            Btn('${tr('em_save')} · ${widget.model.pendingCount}',
                solid: true, onTap: _commitEdit),
          ] else ...[
            // Редкое (импорт, бэкап, проверка паролей, словари, режим
            // правки) — в одном меню «Ещё»: в шапке остаётся одно главное
            // действие. Пять кнопок-значков рядом с заголовком не влезали
            // в узкое окно и обрезались за краем.
            Btn('', key: _moreKey, icon: 'sliders', tip: tr('v2_more'),
                onTap: () => _moreMenu(context, t)),
            const SizedBox(width: 7),
            Btn(tr('add'), icon: 'plus', solid: true,
                onTap: () => openRecordForm(context, widget.model)),
          ],
        ]),
        // Замок съел черновик, пока нас не было. Говорим об этом ЗДЕСЬ:
        // на воротах человеку было не до того, а вернувшись, он первым
        // делом посмотрит на список записей и не увидит своих правок.
        if (widget.model.draftLost) ...[
          const SizedBox(height: 12),
          Container(
            padding: const EdgeInsets.fromLTRB(13, 11, 13, 12),
            decoration: BoxDecoration(
              color: t.crit.withValues(alpha: .12),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: t.crit.withValues(alpha: .4)),
            ),
            child: Row(children: [
              Expanded(child: Text(tr('em_lost'), style: ui(t, 12.5, color: t.ink2))),
              const SizedBox(width: 8),
              _MiniX(onTap: () => setState(() => widget.model.draftLost = false)),
            ]),
          ),
        ],
        // Пока правки в черновике, на железку не ушло НИЧЕГО. Сказать это
        // прямо обязательно: человек, правящий сотню записей, должен
        // понимать, что закрыть окно сейчас — потерять работу.
        if (widget.model.editing) ...[
          const SizedBox(height: 12),
          Container(
            padding: const EdgeInsets.fromLTRB(13, 11, 13, 12),
            decoration: BoxDecoration(
              color: t.accWash,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: t.acc.withValues(alpha: .35)),
            ),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(tr('em_title'), style: ui(t, 12.5, weight: 600, color: t.acc)),
              const SizedBox(height: 4),
              Text(
                  widget.model.pendingCount == 0
                      ? tr('em_note_empty')
                      : '${tr('em_note')} · ${widget.model.pendingCount}',
                  style: ui(t, 12.5, color: t.ink2)),
            ]),
          ),
        ],
        const SizedBox(height: 10),
        // Курсор в поиске сразу, как показали экран: открыл окно — печатай.
        FindField(
            hint: tr('find_hint'),
            controller: _findCtrl,
            focusNode: _findFocus,
            autofocus: true,
            trail: Platform.isMacOS ? 'Cmd+F' : 'Ctrl+F',
            onChanged: _setQuery),
        const SizedBox(height: 8),
        _filters(t, all),
        ]),
      ),
      Expanded(
        child: ListView(
          controller: _listCtrl,
          padding: EdgeInsets.fromLTRB(side, 0, side + extra, 12),
          children: [
        if (all.any((r) => r.legacyPasskey)) ...[
          const SizedBox(height: 12),
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: t.lineSoft),
              color: t.surf2.withValues(alpha: .35),
            ),
            child: Row(children: [
              Ic('shield', 15, t.ink2),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  '${tr('pk_legacy_note')} · ${all.where((r) => r.legacyPasskey).length}',
                  style: ui(t, 12.5, color: t.ink2),
                ),
              ),
              const SizedBox(width: 8),
              Btn(tr('pk_attach_go'), onTap: () => _pkAttach(context)),
            ]),
          ),
        ],
        // ── список ──
        // Пустой Vault и «поиск ничего не дал» — РАЗНЫЕ новости.
        //
        // Раньше обе показывали «Ничего не нашлось». Человеку, который
        // только что завёл ключ и не искал ничего, это читалось как
        // «искали и не нашли»: он ждал своих записей, а ему сообщали,
        // что их нет. Первый экран новой работы обязан звать к первому
        // действию, а не отчитываться о неудачном поиске.
        if (list.isEmpty && all.isEmpty)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 34),
            child: Column(children: [
              Text(tr('v_empty_t'), style: ui(t, 15, weight: 600)),
              const SizedBox(height: 6),
              Text(tr('v_empty_s'),
                  style: ui(t, 12.5, color: t.ink3), textAlign: TextAlign.center),
            ]),
          )
        else if (list.isEmpty)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 34),
            child: Column(children: [
              Text(tr('nothing'), style: ui(t, 12.5, color: t.ink3)),
              const SizedBox(height: 6),
              // Сузить список мог не только поиск, но и метка, про
              // которую человек забыл. Даём и причину, и выход одним
              // нажатием — искать, где это выключается, не надо.
              Text(tr('nothing_s'),
                  style: ui(t, 11.5, color: t.ink3), textAlign: TextAlign.center),
              const SizedBox(height: 10),
              // И само поле поиска: прежде запрос сбрасывался, а текст
              // в поле оставался — список «все», а в поиске ещё слово.
              Btn(tr('nothing_reset'), onTap: () {
                _tagFilter.clear();
                // Кнопка обещает «все» — снимаем и остальные отборы.
                _kind = null;
                _folder = const [];
                _attn = _unchecked = _due = false;
                _hostGroup = null;
                _setQuery('');
              }),
            ]),
          )
        else
          ..._rows(t, all, list),
          ],
        ),
      ),
      // Подсказка клавиш — одной строкой под списком.
      Container(
        margin: EdgeInsets.symmetric(horizontal: side),
        padding: const EdgeInsets.symmetric(vertical: 7),
        decoration: BoxDecoration(border: Border(top: BorderSide(color: t.lineSoft))),
        child: Text(trs('v2_keys_hint', Platform.isMacOS ? 'Cmd' : 'Ctrl'),
            maxLines: 1, overflow: TextOverflow.ellipsis,
            textAlign: TextAlign.center, style: mono(t, 10.5, color: t.ink3)),
      ),
      ]),
      );
    });
  }


  // ── новый вид: фильтры, верх списка, меню «Ещё» ─────────────────────

  Widget _filters(Tk t, List<VaultRecord> all) {
    final counts = <String, int>{};
    final paths = <String>[];
    for (final r in all) {
      if (r.service) continue;
      for (final k in recKinds(r)) {
        counts[k] = (counts[k] ?? 0) + 1;
      }
      final p = recTagPath(r);
      if (p.isNotEmpty) paths.add(p);
    }
    final attn = all.where((r) => !r.service && recFlags(widget.model, r).isNotEmpty).length;
    final unchecked = all.where((r) => !r.service && !r.verifiedFresh).length;
    final due = all.where((r) => !r.service && r.dueSoon).length;
    // Папки — деревом в выпадающем списке. Одна папка на корне без
    // вложенных — фильтр ни о чём, его не показываем.
    final tops = folderKids(paths, const []);
    final showFolders = _folder.isNotEmpty || tops.length > 1 ||
        (tops.length == 1 && folderKids(paths, [tops.keys.single]).isNotEmpty);
    // «Внимание» и «Не проверено» — отметки, а не папки.
    final marks = <Widget>[
      if (attn > 0)
        FChip('${tr('v2_attn')} $attn', _attn, warn: true,
            onTap: () => setState(() => _attn = !_attn)),
      if (unchecked > 0)
        FChip('${tr('ver_unchecked')} $unchecked', _unchecked,
            onTap: () => setState(() => _unchecked = !_unchecked)),
      // Только когда есть что сменить: пустой чип — шум в ряду.
      if (due > 0 || _due)
        FChip('${tr('v_due')} $due', _due, icon: 'rotate', warn: true,
            onTap: () => setState(() => _due = !_due)),
    ];
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Row(children: [
        FChip(tr('v2_all'), _kind == null, onTap: () => setState(() => _kind = null)),
        Expanded(
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Row(children: [
              for (final k in kKindOrder)
                if ((counts[k] ?? 0) > 0)
                  Padding(
                    padding: const EdgeInsets.only(left: 6),
                    child: FChip('${tr('v2_k_$k')} ${counts[k]}', _kind == k,
                        icon: kindIcon(k), clear: _kind == k,
                        onTap: () => setState(() => _kind = _kind == k ? null : k)),
                  ),
            ]),
          ),
        ),
      ]),
      if (showFolders || marks.isNotEmpty) ...[
        const SizedBox(height: 6),
        // Переносом, а не обрезкой: в самом узком окне три отметки и папка
        // в ряд не помещаются, а спрятанная за край — всё равно что её нет.
        Wrap(spacing: 6, runSpacing: 6, children: [
          if (showFolders)
            _FolderDd(
              paths: paths,
              at: _folder,
              onPick: (p) => setState(() {
                _folder = p;
                _sel = null;
              }),
              onRename: _renameFolder,
              compact: widget.compact,
            ),
          ...marks,
        ]),
      ],
    ]);
  }

  /// «Переименовать папку»: новый путь целиком — так папку можно и
  /// переложить в другую («Работа/Серверы» → «Работа/Demo/Прод»).
  /// Все записи под ней получают новый тег одной транзакцией.
  Future<void> _renameFolder(List<String> path) async {
    final from = path.join('/');
    final to0 = await askName(context, tr('fold_rename'), tr('fold_hint'), initial: from);
    if (to0 == null || !mounted) return;
    final to = tagSegs(to0).join('/');
    if (to.isEmpty || to == from) return;
    // Сначала словарь тегов: иначе в выборе остались бы пустые «призраки»
    // со старыми именами. Запись, ссылающаяся на id словаря, следует за
    // ним сама — её в пакет не берём, лишнее касание ни к чему.
    final was = {for (final e in tagStore.entries) e.key: e.value.name};
    for (final m in tagStore.values) {
      final np = tagRenamed(tagSegs(m.name).join('/'), from, to);
      if (np != null) m.name = np;
    }
    final tagOf = <String, String>{
      for (final r in widget.model.records)
        if (tagRenamed(tagSegs(was[r.tag] ?? r.tag ?? '').join('/'), from, to) case final np?)
          if (tagForPath(np) != r.tag) r.name: tagForPath(np),
    };
    final res = await widget.model.retagBatch(tagOf);
    if (!mounted) return;
    if (res['ok'] != true) {
      // Пакет не прошёл — словарь возвращаем, чтобы он не разошёлся с Vault.
      for (final e in was.entries) {
        tagStore[e.key]?.name = e.value;
      }
    }
    liveSettings?.save();
    if (res['ok'] == true) {
      setState(() => _folder = tagSegs(to));
      toast(context, tr('fold_renamed').replaceAll('%n', '${tagOf.length}'));
    } else {
      toast(context, errFrom(res));
    }
  }

  List<Widget> _rows(Tk t, List<VaultRecord> all, List<VaultRecord> list) {
    final order = <String>[];
    final make = <Widget Function(String? sel)>[];
    var n = 0;
    void head(Widget w) => make.add((_) => w);
    // Раздел строк: у последней нет разделительной линии снизу.
    void rows(List<VaultRecord> recs, {bool fav = false, bool used = false, String? kind}) {
      for (final (i, r) in recs.indexed) {
        final id = recCardKey(r.name, used: used, fav: fav);
        final index = n++;
        final last = i == recs.length - 1;
        order.add(id);
        make.add((sel) => _Row(
            key: _gk(id),
            model: widget.model, settings: widget.settings, r: r, index: index,
            compact: widget.compact, fav: fav, showUsed: used, kind: kind, last: last,
            selected: sel == id,
            onSelect: () {
              if (_sel != id) setState(() => _sel = id);
            },
            onFav: () => setState(() {})));
      }
    }

    // Верх главного экрана — только без фильтров и поиска. Папка и «Не
    // проверено» — тоже фильтры: пока «Избранное» было плитками-ярлыками,
    // оно стояло и над открытой папкой; строками оно читалось бы как её
    // содержимое, хотя лежит в других папках.
    if (_kind == null && _q.isEmpty && !_attn && !_due && !_unchecked && _folder.isEmpty &&
        _hostGroup == null && _tagFilter.isEmpty) {
      final favNames = widget.settings.favorites;
      final favs = [for (final r in all) if (favNames.contains(r.name)) r];
      // Избранное стоит строкой выше — в «Недавних» его не повторяем.
      final recent = [
        for (final r in all)
          if (r.used > 0 && !r.service && !favNames.contains(r.name)) r
      ]..sort((a, b) => b.used.compareTo(a.used));
      final groups = <String, int>{};
      for (final r in all) {
        if (r.service) continue;
        final h = recHost(r);
        if (h.isNotEmpty) groups[h] = (groups[h] ?? 0) + 1;
      }
      final gl = groups.keys.where((h) => groups[h]! >= 2).toList()
        ..sort((a, b) => groups[b]!.compareTo(groups[a]!));
      if (favs.isNotEmpty) {
        head(_Sec(tr('v2_fav'), count: favs.length));
        rows(favs, fav: true);
      }
      if (recent.isNotEmpty) {
        final top = recent.take(4).toList();
        head(_Sec(tr('v2_recent'), count: top.length));
        rows(top, used: true);
      }
      if (gl.isNotEmpty) {
        head(_Sec(tr('v2_groups'), count: gl.length));
        head(SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          child: Row(children: [
            for (final h in gl)
              Padding(
                padding: const EdgeInsets.only(right: 8),
                child: _GroupTile(host: h, count: groups[h]!,
                    onTap: () => setState(() => _hostGroup = h)),
              ),
          ]),
        ));
      }
    }

    final (work, svc) = splitService(list);
    // Порядок групп: сперва известные категории, потом — ЧУЖИЕ.
    //
    // Раньше перебирались только ключи справочника, и запись с чужой
    // категорией не попадала никуда. Она есть в Vault, счётчик её
    // считает, поиск её находит — а в списке по категориям её нет.
    // Такое бывает после переноса или синка с машины, где справочники
    // другие: записи приезжают раньше словарей. Молча прятать запись с
    // секретом — худший исход из возможных, поэтому показываем её
    // отдельной группой под тем именем категории, которое в ней
    // записано (catMeta для неизвестного id отдаёт сам id).
    for (final id in groupIdsFor(work)) {
      final items = [for (final r in work) if (r.category == id) r];
      if (items.isEmpty) continue;
      final closed = _closed.contains(id);
      head(GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: () => setState(() => closed ? _closed.remove(id) : _closed.add(id)),
        child: _Sec(catMeta(id).name, count: items.length, chev: closed ? 0 : .25),
      ));
      if (!closed) rows(items, kind: _kind);
    }
    // Служебные — последними и свёрнутыми: токены синка, бота,
    // обновлений. Не спрятаны, а убраны с дороги: секрет, которого нет
    // в списке вовсе, был бы сюрпризом при переносе или конфликте.
    if (svc.isNotEmpty) {
      head(GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: () => setState(() => _svcOpen = !_svcOpen),
        child: _Sec(tr('svc_grp'), count: svc.length, chev: _svcOpen ? .25 : 0),
      ));
      if (_svcOpen) rows(svc, kind: _kind);
    }

    _order = order;
    // Ключи строк, которых больше нет, не копим.
    final live = order.toSet();
    _rowKeys.removeWhere((id, _) => !live.contains(id));
    final sel = _selNow;
    return [for (final f in make) f(sel)];
  }

  /// Меню «Ещё» под кнопкой: всё, что раньше стояло пятью значками.
  Future<void> _moreMenu(BuildContext context, Tk t) async {
    final btn = _moreKey.currentContext?.findRenderObject() as RenderBox?;
    final overlay = Overlay.of(context).context.findRenderObject() as RenderBox;
    if (btn == null) return;
    final at = btn.localToGlobal(Offset(0, btn.size.height + 4), ancestor: overlay);
    PopupMenuItem<String> mi(String v, String icon, String label) => PopupMenuItem<String>(
          value: v, height: 38,
          child: Row(children: [
            Ic(icon, 15, t.ink2),
            const SizedBox(width: 10),
            Text(label, style: ui(t, 12.5, color: t.ink)),
          ]),
        );
    final pick = await showMenu<String>(
      context: context,
      color: t.surf2,
      position: RelativeRect.fromRect(at & const Size(1, 1), Offset.zero & overlay.size),
      items: [
        mi('health', 'shield', tr('ph_tip')),
        const PopupMenuDivider(),
        mi('bw', 'cloud', tr('bw_import')),
        mi('p12', 'doc', tr('ecp_import')),
        mi('backup', 'swap', tr('vex_t')),
        const PopupMenuDivider(),
        if (widget.model.records.isNotEmpty) mi('edit', 'pencil', tr('em_begin')),
        mi('dicts', 'group', tr('v2_dicts')),
      ],
    );
    if (!context.mounted) return;
    switch (pick) {
      case 'health':
        await _checkHealth(context, t);
      case 'bw':
        openBwImport(context, widget.model);
      case 'p12':
        await _importP12();
      case 'backup':
        await _openBackupMenu(context, t);
      case 'edit':
        widget.model.beginEdit();
      case 'dicts':
        await _editDictionaries(context);
    }
  }

  /// Импорт .p12 в Vault: выбираем файл, спрашиваем имя записи и пароль
  /// контейнера. Сам файл читает и шифрует ДЕМОН — байты контейнера
  /// через приложение не проходят, сюда возвращается только результат.
  /// Запись заводится критичной: ЭЦП без касания не выдаётся.
  /// Полный экспорт волта под 24-словной фразой. Предупреждаем: файл —
  /// концентрат ВСЕХ секретов, хранить как саму фразу.
  /// Меню «Бэкап под фразой» под кнопкой-якорем. Раньше это был
  /// PopupMenuButton со своим значком — он выпадал из ряда квадратных
  /// кнопок (крупнее из-за IconButton, без рамки). Теперь кнопка обычная
  /// Btn, а меню показываем showMenu ровно под ней — вид как у соседей.
  Future<void> _openBackupMenu(BuildContext context, Tk t) async {
    final btn = (_backupBtnKey.currentContext ?? _moreKey.currentContext)?.findRenderObject() as RenderBox?;
    final overlay =
        Overlay.of(context).context.findRenderObject() as RenderBox?;
    if (btn == null || overlay == null) return;
    // Нулевой прямоугольник у нижней кромки кнопки — меню раскроется вниз.
    final pos = RelativeRect.fromRect(
      Rect.fromPoints(
        btn.localToGlobal(btn.size.bottomLeft(Offset.zero), ancestor: overlay),
        btn.localToGlobal(btn.size.bottomRight(Offset.zero), ancestor: overlay),
      ),
      Offset.zero & overlay.size,
    );
    final sel = await showMenu<String>(
      context: context,
      position: pos,
      color: t.surf2,
      items: [
        PopupMenuItem(value: 'export', height: 38, child: Row(children: [
          Ic('swap', 15, t.ink2), const SizedBox(width: 10),
          Text(tr('vex_export_full'), style: ui(t, 12.5)),
        ])),
        PopupMenuItem(value: 'import', height: 38, child: Row(children: [
          Ic('rotate', 15, t.ink2), const SizedBox(width: 10),
          Text(tr('vex_import_full'), style: ui(t, 12.5)),
        ])),
        // Черта отделяет ШИФРОВАННЫЙ бэкап от ОТКРЫТОГО экспорта: ниже —
        // пункты «в открытом виде», подкрашены предупреждающим цветом.
        const PopupMenuDivider(),
        PopupMenuItem(value: 'open_csv', height: 38, child: Row(children: [
          Ic('doc', 15, t.warn), const SizedBox(width: 10),
          Text(tr('oex_csv'), style: ui(t, 12.5, color: t.warn)),
        ])),
        PopupMenuItem(value: 'open_json', height: 38, child: Row(children: [
          Ic('doc', 15, t.warn), const SizedBox(width: 10),
          Text(tr('oex_json'), style: ui(t, 12.5, color: t.warn)),
        ])),
      ],
    );
    if (!context.mounted) return;
    if (sel == 'export') _exportVault(context, t);
    if (sel == 'import') _importVault(context, t);
    if (sel == 'open_csv') _exportOpen(context, t, 'csv');
    if (sel == 'open_json') _exportOpen(context, t, 'bwjson');
  }

  /// Читаемый экспорт открытым текстом (CSV | Bitwarden JSON). Сначала —
  /// громкое предупреждение (файл со всеми паролями в открытую), потом
  /// выбор места и выгрузка. Фразу не спрашиваем — файл ничем не закрыт.
  Future<void> _exportOpen(BuildContext context, Tk t, String format) async {
    final go = await sheet<bool>(context, StatefulBuilder(builder: (ctx, _) {
      return Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('oex_warn_t'), style: ui(t, 15, weight: 600, color: t.warn)),
        const SizedBox(height: 8),
        Text(tr('oex_warn'), style: ui(t, 12.5, color: t.ink2)),
        const SizedBox(height: 14),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(ctx).pop(false)),
          const SizedBox(width: 8),
          Btn(tr('oex_go'), solid: true, danger: true, sm: false, onTap: () => Navigator.of(ctx).pop(true)),
        ]),
      ]);
    }));
    if (go != true || !context.mounted) return;
    final suggest = format == 'bwjson' ? 'xfloat-bitwarden.json' : 'xfloat-passwords.csv';
    final path = await plat.saveFile(tr('oex_save_csv'), suggest: suggest);
    if (path == null || !context.mounted) return;
    final r = await widget.model.vaultExportOpen(path, format);
    if (!context.mounted) return;
    toast(context, r['ok'] == true ? trs('oex_done', '${r['records']}') : errOf(r));
  }

  Future<void> _exportVault(BuildContext context, Tk t) async {
    final go = await sheet<bool>(context, StatefulBuilder(builder: (ctx, _) {
      return Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('vex_export_t'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 8),
        Text(tr('vex_export_warn'), style: ui(t, 12.5, color: t.warn)),
        const SizedBox(height: 10),
        Text(tr('vex_gen_hint'), style: ui(t, 11.5, color: t.ink3)),
        const SizedBox(height: 14),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(ctx).pop(false)),
          const SizedBox(width: 8),
          Btn(tr('vex_export_full'), solid: true, sm: false, onTap: () => Navigator.of(ctx).pop(true)),
        ]),
      ]);
    }));
    if (go != true || !context.mounted) return;
    final path = await plat.saveFile(tr('vex_save'), suggest: 'xfloat-vault.xfv');
    if (path == null || !context.mounted) return;
    final r = await widget.model.vaultExportFull(path);
    if (!context.mounted) return;
    if (r['ok'] != true) {
      toast(context, errOf(r));
      return;
    }
    final phrase = r['phrase'] as String? ?? '';
    await plat.revealFile(path);
    if (!context.mounted) return;
    // Код — один раз, крупно, с кнопкой копирования. Дальше он живёт
    // только у человека: без него файл не открыть.
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('sh_done_t'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 7),
      Text(trs('vex_done', '${r['records']}'), style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 12),
      Container(
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color: t.surf,
          borderRadius: BorderRadius.circular(9),
          border: Border.all(color: t.accDim),
        ),
        child: SelectableText(phrase, style: mono(t, 12.5)),
      ),
      const SizedBox(height: 10),
      Text(tr('vex_phrase_save'), style: ui(t, 11.5, color: t.warn)),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('sh_copy_phrase'), onTap: () async {
          await plat.copyText(phrase);
          if (context.mounted) toast(context, tr('sh_phrase_copied'));
        }),
        const Spacer(),
        Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
      ]),
    ]));
  }

  /// Принять полный бэкап под фразой: файл + 24 слова → записи в волт.
  Future<void> _importVault(BuildContext context, Tk t) async {
    final path = await plat.pickFile(tr('vex_pick'), exts: ['xfv']);
    if (path == null || !context.mounted) return;
    final ctrl = TextEditingController();
    final go = await sheet<bool>(context, StatefulBuilder(builder: (ctx, _) {
      return Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('vex_import_t'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 8),
        Text(tr('vex_phrase_hint'), style: ui(t, 11.5, color: t.ink3)),
        const SizedBox(height: 6),
        TextField(controller: ctrl, maxLines: 3, style: mono(t, 12.5, color: t.ink),
          decoration: _phraseDeco(t)),
        const SizedBox(height: 14),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(ctx).pop(false)),
          const SizedBox(width: 8),
          Btn(tr('vex_import_full'), solid: true, sm: false, onTap: () => Navigator.of(ctx).pop(true)),
        ]),
      ]);
    }));
    if (go != true || !context.mounted) return;
    final phrase = ctrl.text.trim();
    if (phrase.isEmpty) return;
    final r = await widget.model.vaultImportFull(path, phrase);
    if (!context.mounted) return;
    toast(context, r['ok'] == true ? trs('vex_imported', '${r['added']}·${r['skipped']}') : errOf(r));
  }

  void _takeFlags(Map<String, dynamic> rep) {
    final m = <String, Set<String>>{};
    for (final i in (rep['issues'] as List? ?? const [])) {
      final x = (i as Map).cast<String, dynamic>();
      final f = <String>{
        if (x['weak'] == true) 'weak',
        if (x['reused'] == true) 'reused',
        if (((x['pwned'] as num?) ?? 0) > 0) 'pwned',
      };
      if (f.isNotEmpty) m[x['name'] as String? ?? ''] = f;
    }
    widget.model.pwFlags = m;
    widget.model.pwChecked = true;
    if (mounted) setState(() {});
  }

  Future<void> _checkHealth(BuildContext context, Tk t) async {
    final r0 = await widget.model.vaultHealth();
    if (!context.mounted) return;
    if (r0['ok'] != true) {
      toast(context, errOf(r0));
      return;
    }
    final rep0 = (r0['report'] as Map).cast<String, dynamic>();
    _takeFlags(rep0);
    if ((rep0['total'] ?? 0) == 0) {
      toast(context, tr('ph_none'));
      return;
    }
    // Состояние окна живёт в области метода — переживает перестройки
    // StatefulBuilder (сетевой до-опрос заменяет отчёт на месте).
    var rep = rep0;
    var busy = false;
    await sheet<void>(context, StatefulBuilder(builder: (ctx, setSt) {
      final issues = (rep['issues'] as List? ?? const [])
          .map((e) => (e as Map).cast<String, dynamic>())
          .toList();
      final total = rep['total'] ?? 0;
      final weak = rep['weak'] ?? 0, reused = rep['reused'] ?? 0, pwned = rep['pwned'] ?? 0;
      final hibpRan = rep['hibp_ran'] == true;
      final hibpErr = rep['hibp_error'] == true;
      return Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Row(children: [
          Ic('shield', 17, t.acc), const SizedBox(width: 8),
          Text(tr('ph_t'), style: ui(t, 15, weight: 600)),
        ]),
        const SizedBox(height: 10),
        Text(trs('ph_scanned', '$total'), style: ui(t, 12.5, color: t.ink3)),
        const SizedBox(height: 8),
        if (issues.isEmpty)
          Row(children: [
            Ic('check', 15, t.acc), const SizedBox(width: 8),
            Text(tr('ph_all_ok'), style: ui(t, 12.5, color: t.acc)),
          ])
        else
          Wrap(spacing: 8, runSpacing: 6, children: [
            if (weak > 0) _hchip(t, '$weak ${tr('ph_weak')}', t.warn),
            if (reused > 0) _hchip(t, '$reused ${tr('ph_reused')}', t.warn),
            if (pwned > 0) _hchip(t, '$pwned ${tr('ph_pwned')}', t.crit),
          ]),
        if (hibpErr) ...[
          const SizedBox(height: 8),
          Text(tr('ph_hibp_err'), style: ui(t, 11.5, color: t.warn)),
        ],
        if (issues.isNotEmpty) ...[
          const SizedBox(height: 12),
          ConstrainedBox(
            constraints: const BoxConstraints(maxHeight: 280),
            child: SingleChildScrollView(
              // stretch — иначе карточки жмутся по своему тексту и едут
              // по центру разной шириной; нужен ровный столбец во всю ширину.
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [for (final i in issues) _issueRow(t, i)],
              ),
            ),
          ),
        ],
        const SizedBox(height: 14),
        if (!hibpRan) ...[
          Text(tr('ph_hibp_note'), style: ui(t, 11.5, color: t.ink3)),
          const SizedBox(height: 8),
        ],
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          if (!hibpRan)
            Btn(busy ? tr('ph_hibp_busy') : tr('ph_hibp_run'), sm: false,
                onTap: busy ? null : () async {
                  setSt(() => busy = true);
                  final r = await widget.model.vaultHealth(hibp: true);
                  if (r['ok'] == true && r['report'] != null) {
                    rep = (r['report'] as Map).cast<String, dynamic>();
                  }
                  setSt(() => busy = false);
                }),
          if (!hibpRan) const SizedBox(width: 8),
          Btn(tr('ph_close'), solid: true, sm: false,
              onTap: () => Navigator.of(ctx).pop()),
        ]),
      ]);
    }));
  }

  /// Счётчик-плашка в сводке: «3 слабых», «2 повторов».
  Widget _hchip(Tk t, String label, Color c) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 4),
        decoration: BoxDecoration(
            color: c.withValues(alpha: .14),
            borderRadius: BorderRadius.circular(7)),
        child: Text(label, style: ui(t, 11.5, color: c)),
      );

  /// Карточка проблемной записи: слева цветная полоса тяжести (красная —
  /// утечка, это срочнее слабости/повтора), справа имя и под ним причина.
  /// Ширина у всех одинаковая — столбец растянут stretch'ем.
  Widget _issueRow(Tk t, Map<String, dynamic> i) {
    final why = ((i['why'] as List?) ?? const []).join(' · ');
    final crit = (i['pwned'] ?? 0) > 0;
    final c = crit ? t.crit : t.warn;
    return Container(
      margin: const EdgeInsets.only(bottom: 6),
      decoration: BoxDecoration(
          color: t.surf, borderRadius: BorderRadius.circular(9),
          border: Border.all(color: t.line)),
      child: Row(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        // Полоса тяжести во всю высоту карточки — читается с одного взгляда.
        Container(
          width: 3,
          decoration: BoxDecoration(
              color: c,
              borderRadius: const BorderRadius.horizontal(left: Radius.circular(9))),
        ),
        Expanded(
          child: Padding(
            padding: const EdgeInsets.fromLTRB(11, 9, 11, 10),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text('${i['name'] ?? ''}', style: ui(t, 12.5, weight: 600)),
              const SizedBox(height: 3),
              Text(why, style: ui(t, 11.5, color: t.ink3)),
            ]),
          ),
        ),
      ]),
    );
  }

  InputDecoration _phraseDeco(Tk t) => InputDecoration(
        hintText: tr('rc_ph'),
        hintStyle: ui(t, 12.5, color: t.ink3),
        isDense: true, contentPadding: const EdgeInsets.all(10),
        filled: true, fillColor: t.surf,
        enabledBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(10),
            borderSide: BorderSide(color: t.line)),
        focusedBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(10),
            borderSide: BorderSide(color: t.acc)),
      );

  Future<void> _importP12() async {
    final path = await plat.pickFile(tr('ecp_pick'), exts: ['p12', 'pfx']);
    if (path == null || !mounted) return;
    final t = Theme.of(context).extension<Tk>()!;
    final name = TextEditingController(
        text: path.split('/').last.replaceAll(RegExp(r'\.(p12|pfx)$'), ''));
    final pass = TextEditingController();
    InputDecoration deco(String h) => InputDecoration(
          hintText: h, hintStyle: ui(t, 12.5, color: t.ink3),
          isDense: true,
          contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
          filled: true, fillColor: t.surf,
          enabledBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(10),
            borderSide: BorderSide(color: t.lineSoft),
          ),
          focusedBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(10),
            borderSide: BorderSide(color: t.acc),
          ),
        );
    // Защита от повторного нажатия: импорт ждёт демона до минуты, и без
    // этого второй тап закрыл бы шторку дважды — а второй pop() снял бы
    // уже экран под ней.
    var busy = false;
    await sheet(context, StatefulBuilder(builder: (sheetCtx, setSheet) {
      return Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('ecp_imp_t'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 4),
      Text(tr('ecp_imp_s'), style: ui(t, 11.5, color: t.ink3)),
      const SizedBox(height: 10),
      Text(path.split('/').last, style: mono(t, 12.5, color: t.ink2)),
      const SizedBox(height: 10),
      TextField(controller: name, style: ui(t, 12.5),
          decoration: deco(tr('ecp_imp_name'))),
      const SizedBox(height: 8),
      TextField(controller: pass, style: ui(t, 12.5), obscureText: true,
          decoration: deco(tr('ecp_imp_pass'))),
      const SizedBox(height: 12),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false,
            onTap: () => Navigator.of(sheetCtx).pop()),
        const SizedBox(width: 8),
        Btn(busy ? tr('rc_busy') : tr('ecp_imp_go'), solid: true, sm: false,
            onTap: busy
                ? null
                : () async {
          final n = name.text.trim();
          if (n.isEmpty) return;
          setSheet(() => busy = true);
          final r = await widget.model.p12Import(n, path, password: pass.text);
          // Сторожим контекст ИМЕННО шторки: `mounted` у State говорит,
          // жив ли экран, а не жив ли этот маршрут. Человек мог закрыть
          // шторку, пока демон читал файл, — и тогда pop() снял бы
          // следующий маршрут, то есть сам экран приложения.
          if (!sheetCtx.mounted) return;
          Navigator.of(sheetCtx).pop();
          // Пароль ГОСТ-контейнера штатным OpenSSL не проверить — его
          // алгоритмы знает только Kalkan. Тогда демон честно отвечает
          // password_checked=false, и молчать об этом нельзя: непроверенный
          // пароль выглядит так же, как проверенный, а разница вскроется
          // через месяцы, когда ЭЦП понадобится.
          toast(sheetCtx, r['ok'] != true
              ? (errOf(r))
              : (r['password_checked'] == true
                  ? tr('ecp_imp_ok')
                  : tr('ecp_imp_unchecked')));
        }),
      ]),
    ]);
    }));
    // Поля с паролем контейнера и именем не должны переживать шторку.
    pass.clear();
    name.clear();
    pass.dispose();
    name.dispose();
  }
}

// ── редактор категорий и тегов (лист прототипа) ─────────────────────────

extension _DictEditor on _VaultPaneState {
  /// Пересадить прежние отдельные пасскей-записи в карточки сайтов.
  /// Итог показываем целиком: что переехало и что пропущено С ПРИЧИНОЙ —
  /// молча не пропускается ничего (стиль import_bw).
  Future<void> _pkAttach(BuildContext context) async {
    final t = Theme.of(context).extension<Tk>()!;
    final r = await widget.model.pkAttach();
    if (!context.mounted) return;
    if (r['ok'] != true) {
      toast(context, errOf(r));
      return;
    }
    final moves = (r['moves'] as List?) ?? const [];
    final skipped = (r['skipped'] as List?) ?? const [];
    await sheet(context, Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text('${tr('pk_attach_done')}: ${moves.length}',
            style: ui(t, 15, weight: 600)),
        const SizedBox(height: 8),
        for (final m in moves)
          Padding(
            padding: const EdgeInsets.only(bottom: 3),
            child: Text('✓ ${(m as Map)['from']} → ${m['to']}',
                style: ui(t, 12.5, color: t.ink2)),
          ),
        if (skipped.isNotEmpty) ...[
          const SizedBox(height: 10),
          Text('${tr('pk_attach_skipped')}: ${skipped.length}',
              style: ui(t, 12.5, weight: 600, color: t.warn)),
          const SizedBox(height: 6),
          for (final sk in skipped)
            Padding(
              padding: const EdgeInsets.only(bottom: 3),
              child: Text('• ${(sk as Map)['name']} — ${sk['why']}',
                  style: ui(t, 12.5, color: t.ink2)),
            ),
        ],
      ],
    ));
  }

  Future<void> _editDictionaries(BuildContext context) async {
    final t = Theme.of(context).extension<Tk>()!;
    // Правим копии; «Сохранить» переносит их в Vault и настройки.
    final cats = {
      for (final e in catStore.entries) e.key: CatMeta(e.value.h, e.value.name)
    };
    final tags = {
      for (final e in tagStore.entries) e.key: CatMeta(e.value.h, e.value.name)
    };
    final usedCats = {for (final r in widget.model.records) r.category};
    final usedTags = {
      for (final r in widget.model.records)
        if (r.tag != null) r.tag!
    };

    final saved = await sheet<bool>(
      context,
      StatefulBuilder(builder: (context, setSheet) {
        Widget rows(Map<String, CatMeta> store, Set<String> used) => Column(
              children: [
                for (final e in store.entries)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 6),
                    child: Row(children: [
                      Container(
                        width: 20, height: 20,
                        decoration: BoxDecoration(
                          color: t.tagDot(e.value.h),
                          borderRadius: BorderRadius.circular(6),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: SizedBox(
                          height: 30,
                          child: TextFormField(
                            initialValue: e.value.name,
                            onChanged: (v) => e.value.name = v,
                            style: ui(t, 12.5),
                            cursorColor: t.acc,
                            decoration: InputDecoration(
                              isDense: true,
                              contentPadding: const EdgeInsets.symmetric(
                                  horizontal: 9, vertical: 7),
                              filled: true,
                              fillColor: t.surf,
                              enabledBorder: OutlineInputBorder(
                                  borderRadius: BorderRadius.circular(8),
                                  borderSide: BorderSide(color: t.line)),
                              focusedBorder: OutlineInputBorder(
                                  borderRadius: BorderRadius.circular(8),
                                  borderSide: BorderSide(color: t.acc)),
                            ),
                          ),
                        ),
                      ),
                      const SizedBox(width: 6),
                      // Мини-ползунок оттенка — материаловский Slider по
                      // умолчанию огромен и раздувал строки вдвое.
                      SizedBox(
                        width: 74, height: 26,
                        child: SliderTheme(
                          data: SliderThemeData(
                            trackHeight: 3,
                            thumbShape: const RoundSliderThumbShape(
                                enabledThumbRadius: 6),
                            overlayShape: SliderComponentShape.noOverlay,
                            activeTrackColor: t.acc,
                            inactiveTrackColor: t.surf3,
                            thumbColor: t.ink2,
                          ),
                          child: Slider(
                            value: e.value.h,
                            min: 0, max: 359,
                            onChanged: (v) => setSheet(() => e.value.h = v),
                          ),
                        ),
                      ),
                      const SizedBox(width: 6),
                      _MiniX(onTap: () {
                        if (used.contains(e.key)) {
                          toast(context, '«${e.value.name}» ${tr('in_use')}');
                          return;
                        }
                        if (store.length < 2) {
                          toast(context, tr('keep_one'));
                          return;
                        }
                        setSheet(() => store.remove(e.key));
                      }),
                    ]),
                  ),
                GestureDetector(
                  onTap: () => setSheet(() {
                    final id = 'n${store.length}${DateTime.now().millisecondsSinceEpoch % 100000}';
                    store[id] = CatMeta(
                        ((store.length * 47) % 360).toDouble(), tr('new_name'));
                  }),
                  child: Container(
                    padding: const EdgeInsets.symmetric(vertical: 7),
                    decoration: BoxDecoration(
                      borderRadius: BorderRadius.circular(9),
                      border: Border.all(color: t.line, style: BorderStyle.solid),
                    ),
                    child: Center(
                        child: Row(mainAxisSize: MainAxisSize.min, children: [
                      Ic('plus', 14, t.ink3),
                      const SizedBox(width: 7),
                      Text(tr('add'), style: ui(t, 12.5, color: t.ink2)),
                    ])),
                  ),
                ),
              ],
            );

        return SingleChildScrollView(
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch,
              mainAxisSize: MainAxisSize.min,
              children: [
            Text(tr('cats_tags'), style: ui(t, 15, weight: 600)),
            const SizedBox(height: 7),
            Text(tr('cats_hint'), style: ui(t, 12.5, color: t.ink2)),
            const SizedBox(height: 12),
            Text(tr('cats_lbl'), style: lbl(t)),
            const SizedBox(height: 8),
            rows(cats, usedCats),
            const SizedBox(height: 12),
            Text(tr('tags_lbl'), style: lbl(t)),
            const SizedBox(height: 8),
            rows(tags, usedTags),
            const SizedBox(height: 12),
            Row(mainAxisAlignment: MainAxisAlignment.end, children: [
              Btn(tr('cancel'), quiet: true, sm: false,
                  onTap: () => Navigator.of(context).pop(false)),
              const SizedBox(width: 8),
              Btn(tr('save'), solid: true, sm: false,
                  onTap: () => Navigator.of(context).pop(true)),
            ]),
          ]),
        );
      }),
    );

    if (saved == true) {
      catStore = cats;
      tagStore = tags;
      widget.settings.save();
      if (context.mounted) toast(context, tr('cats_saved'));
      refresh();
    }
  }
}

class _MiniX extends StatelessWidget {
  final VoidCallback onTap;
  const _MiniX({required this.onTap});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return GestureDetector(
      onTap: onTap,
      child: Container(
        width: 26, height: 26,
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(7),
          border: Border.all(color: t.crit.withValues(alpha: .45)),
        ),
        child: Center(child: Ic('x', 11, t.crit)),
      ),
    );
  }
}

/// Шапка раздела списка: подпись в разрядку и счётчик. Плотнее общей
/// [SecHead] (12 сверху и 4 снизу против 16 и 8) и без значка: в списке
/// их по три-пять на экран, и каждая лишняя строка высоты — это запись,
/// которая не влезла. Стрелка — только у разделов, которые сворачиваются.
class _Sec extends StatelessWidget {
  final String label;
  final int count;
  final double? chev;
  const _Sec(this.label, {required this.count, this.chev});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Padding(
      padding: const EdgeInsets.fromLTRB(2, 12, 2, 4),
      child: Row(children: [
        if (chev != null) ...[
          AnimatedRotation(turns: chev!, duration: const Duration(milliseconds: 220),
              child: Ic('chev', kIcMeta, t.ink3)),
          const SizedBox(width: 6),
        ],
        Flexible(
          child: Text(label.toUpperCase(), maxLines: 1, overflow: TextOverflow.ellipsis,
              style: lbl(t)),
        ),
        const SizedBox(width: 7),
        Text('$count', style: mono(t, 10.5, color: t.ink3)),
      ]),
    );
  }
}

/// Папки выпадающим списком: «Все папки ▾», в меню — дерево со счётом.
///
/// Прежде папки стояли в шапке двумя строками: путь «Все папки › Работа»
/// и ряд «Внутри: …». Теперь одна кнопка в ряду отметок: нажал — видишь
/// всё дерево разом, выбрал — список сузился, кнопка названа папкой.
class _FolderDd extends StatelessWidget {
  /// Пути папок всех записей (с повторами — по ним идёт счёт).
  final List<String> paths;
  /// Открытая папка; пусто — все.
  final List<String> at;
  final ValueChanged<List<String>> onPick;
  final ValueChanged<List<String>> onRename;
  /// Узкое окно: без значка папки — тогда кнопка и обе отметки («Внимание»,
  /// «Не проверено») встают в один ряд при 420 точках, а не в два.
  final bool compact;
  const _FolderDd(
      {required this.paths, required this.at, required this.onPick, required this.onRename,
      this.compact = false});

  /// Дерево папок плоским списком: (путь, сколько записей). На каждом
  /// уровне — по убыванию счёта, как было в ряду «Внутри».
  List<(List<String>, int)> _tree(List<String> from) {
    final kids = folderKids(paths, from);
    final names = kids.keys.toList()..sort((a, b) => kids[b]!.compareTo(kids[a]!));
    return [
      for (final k in names) ...[
        ([...from, k], kids[k]!),
        ..._tree([...from, k]),
      ],
    ];
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final on = at.isNotEmpty;
    final fg = on ? t.acc : t.ink2;
    Widget item(List<String> path, String text, {int? n, String icon = 'folder',
            bool mark = false, VoidCallback? onTap}) =>
        MenuItemButton(
          style: ddItemStyle(t),
          onPressed: onTap ?? () => onPick(path),
          child: Row(children: [
            Ic('check', 13, mark ? t.acc : Colors.transparent),
            SizedBox(width: 9 + 14.0 * (path.isEmpty ? 0 : path.length - 1)),
            Ic(icon, chipIcon, mark ? t.acc : t.ink3),
            const SizedBox(width: 7),
            Text(text, style: ui(t, 12.5, color: mark ? t.acc : t.ink2)),
            if (n != null) ...[
              const SizedBox(width: 7),
              Text('$n', style: ui(t, 11.5, color: t.ink3)),
            ],
          ]),
        );
    return MenuAnchor(
      alignmentOffset: const Offset(0, 6),
      style: ddMenuStyle(t),
      menuChildren: [
        item(const [], tr('fold_all'), mark: !on),
        for (final (path, n) in _tree(const []))
          item(path, path.last, n: n, mark: on && path.join('/') == at.join('/')),
        // Переименовать можно открытую папку — тем же листом, что и раньше.
        if (on) ...[
          Container(height: 1, margin: const EdgeInsets.symmetric(vertical: 4), color: t.lineSoft),
          item(const [], tr('fold_rename'), icon: 'pencil', onTap: () => onRename(at)),
        ],
      ],
      builder: (context, controller, _) => Tooltip(
        message: on ? at.join(' › ') : '',
        child: MouseRegion(
          cursor: SystemMouseCursors.click,
          child: GestureDetector(
            onTap: () => controller.isOpen ? controller.close() : controller.open(),
            child: AnimatedContainer(
              duration: const Duration(milliseconds: 180),
              height: kCtlH,
              padding: const EdgeInsets.symmetric(horizontal: chipPadH),
              decoration: BoxDecoration(
                color: on ? t.acc.withValues(alpha: .16) : t.surf2.withValues(alpha: .6),
                borderRadius: BorderRadius.circular(chipRadius),
                border: Border.all(color: on ? t.acc.withValues(alpha: .6) : t.lineSoft),
              ),
              child: Row(mainAxisSize: MainAxisSize.min, children: [
                if (!compact) ...[
                  Ic('folder', chipIcon, fg),
                  const SizedBox(width: 6),
                ],
                ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 150),
                  child: Text(on ? at.last : tr('fold_all'),
                      maxLines: 1, overflow: TextOverflow.ellipsis,
                      style: ui(t, chipFont, weight: on ? 600 : 400, color: fg)),
                ),
                const SizedBox(width: 5),
                RotatedBox(quarterTurns: 1, child: Ic('chev', 10, on ? fg : t.ink3)),
              ]),
            ),
          ),
        ),
      ),
    );
  }
}

// ── строка ресурса ──────────────────────────────────────────────────────

const _catIcons = {
  'web': 'globe', 'srv': 'server', 'net': 'router',
  'mail': 'mail', 'db': 'db', 'biz': 'doc',
};

String recIcon(VaultRecord r) {
  final hay = '${r.name} ${r.addr} ${r.username} '
      '${r.creds.map((a) => '${a.addr} ${a.username}').join(' ')}'.toLowerCase();
  if (RegExp(r'telegram|\bt\.me\b').hasMatch(hay)) return 'plane';
  if (r.category == 'mail') return mailIconOf(hay);
  return _catIcons[r.category] ?? 'key';
}

class _Row extends StatefulWidget {
  final AppModel model;
  final AppSettings settings;
  final VaultRecord r;
  final int index;
  final bool compact;
  /// Строка раздела «Избранное»: у неё своя метка раскрытой карточки.
  final bool fav;
  /// Показать во второй строке, когда пользовались (раздел «Недавние»).
  final bool showUsed;
  /// Выбранный фильтр типа входа: строка ведёт именно этим входом.
  final String? kind;
  /// Звезду переключили — экрану перерисовать раздел «Избранное».
  final VoidCallback? onFav;
  /// Последняя в своём разделе — без разделительной линии снизу.
  final bool last;
  /// Выбрана (стрелками или щелчком): золотая рамка и золотая «Войти» —
  /// одна на весь экран. Её действия зовут Enter и Cmd/Ctrl+Enter.
  final bool selected;
  /// Строку нажали — экрану запомнить её выбранной.
  final VoidCallback? onSelect;
  const _Row({super.key, required this.model, required this.settings, required this.r,
      required this.index, required this.compact,
      this.fav = false, this.showUsed = false, this.kind, this.onFav,
      this.last = false, this.selected = false, this.onSelect});

  @override
  State<_Row> createState() => _RowState();
}

class _RowState extends State<_Row> {
  bool _open = false, _hover = false;
  /// Код 2FA и сколько ему осталось жить.
  String? _code;
  int _codeLeft = 0;
  Timer? _codeTick;

  /// Своя метка в [openCard]: «Избранное», «Недавние» и общий список
  /// держат одну запись до трёх раз — раскрываться должна та, что нажали.
  String get _cardKey =>
      recCardKey(widget.r.name, used: widget.showUsed, fav: widget.fav);

  void _syncOpen() {
    final mine = openCard.value == _cardKey;
    if (mine != _open && mounted) setState(() => _open = mine);
  }

  void _toggleOpen() {
    final want = _open ? null : _cardKey;
    if (openCard.value == want) {
      setState(() => _open = want != null);
    } else {
      openCard.value = want;
    }
  }

  @override
  void initState() {
    super.initState();
    openCard.addListener(_syncOpen);
    _open = openCard.value == _cardKey;
  }

  /// Состояние строки может достаться ДРУГОЙ записи: список перестроился
  /// (появилось «Избранное» или «Недавние», запись добавили или удалили),
  /// и элемент на этом месте теперь рисует соседа. Раньше `_open` оставался
  /// от прежней: раскрытой показывалась чужая запись, а нажатая — нет, и
  /// клик по ней присваивал метке то же значение — без единого отклика.
  /// Ключи у строк ([recCardKey]) держат состояние за записью; здесь —
  /// страховка: раскрытость всегда сверяем с меткой.
  @override
  void didUpdateWidget(_Row old) {
    super.didUpdateWidget(old);
    if (old.r.name != widget.r.name || old.showUsed != widget.showUsed || old.fav != widget.fav) {
      _codeTick?.cancel();
      _codeTick = null;
      _code = null;
      _note = false;
      _tokens = null;
    }
    _open = openCard.value == _cardKey;
  }

  @override
  void dispose() {
    openCard.removeListener(_syncOpen);
    _codeTick?.cancel();
    super.dispose();
  }

  Future<List<int>?> _pinIfCrit(String what) async {
    if (!widget.r.crit) return const [];
    final d = await askPin(context, tr('crit_rec'),
        '«${widget.r.name}» $what — ${presenceHint(widget.model.status)}',
        token: widget.model.status.isToken);
    return d;
  }

  Future<void> _manage(BuildContext context) async {
    final r = widget.r;
    if (r.addr.trim().isEmpty) {
      // Без адреса «хостом» стало бы название записи — и в «Устройства»
      // тихо заводилась «Бухгалтерия 1С» (ревизия).
      toast(context, tr('mng_need_addr'));
      return;
    }
    final raw = r.target
        .replaceFirst(RegExp(r'^[a-z][a-z0-9+.\-]*://', caseSensitive: false), '')
        .split('/')
        .first;
    final host = raw.split(':').first;
    final port =
        int.tryParse(raw.contains(':') ? raw.split(':').last : '') ?? 22;
    final user = r.username.isEmpty ? 'root' : r.username;
    final servers = widget.settings.servers;
    final exists = servers.any((x) =>
        (x['host'] as String?)?.toLowerCase() == host.toLowerCase() &&
        (x['user'] as String?) == user &&
        ((x['port'] as num?)?.toInt() ?? 22) == port);
    if (!exists) {
      servers.add({'host': host, 'user': user, 'port': port, 'hardened': false});
      widget.settings.save();
    }
    toast(context,
        exists ? tr('mng_already') : trs('mng_added', '$user@$host'));
    widget.model.openTab(Tabs.srv);
  }

  /// Поделиться: лист «что · кому · как» (share_sheet.dart). Эта запись
  /// — первой; ещё записи добавляются в самом листе.
  Future<void> _share(BuildContext context) =>
      shareSheet(context, widget.model, names: [widget.r.name]);

  /// Удаление записи: спрашиваем один раз и называем, что именно
  /// удаляем. Секрет уходит вместе с записью — восстановить его можно
  /// будет только с резервного ключа или из копии под резервным кодом.
  Future<void> _delete(BuildContext context) async {
    final t = Theme.of(context).extension<Tk>()!;
    final name = widget.r.name;
    var yes = false;
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text('${tr('delete')} «$name»?', style: ui(t, 15, weight: 600)),
      const SizedBox(height: 6),
      Text(tr('del_rec_s'), style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false,
            onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn(tr('delete'), danger: true, sm: false, onTap: () {
          yes = true;
          Navigator.of(context).pop();
        }),
      ]),
    ]));
    if (!yes || !context.mounted) return;
    final res = await widget.model.deleteRecord(name);
    if (!context.mounted) return;
    toast(context, res['ok'] == true ? tr('deleted') : errOf(res));
  }

  Future<void> _copy() async {
    final d = await _pinIfCrit(tr('v_copy'));
    if (d == null) return;
    final r = await widget.model.copy(widget.r, digits: d.isEmpty ? null : d);
    if (!mounted) return;
    toast(context, r['ok'] == true
        ? tr('copied')
        : (errFrom(r)));
  }

  // ── v2: действия по КОНКРЕТНОМУ доступу карточки ──────────────────────

  List<(String, String, String, bool)> _accessLaunchers(Access a) {
    // Вход по ключу пароля не требует — он нужен лишь там, где входим
    // паролем: клиент спросит его сам, а мы кладём в буфер.
    final byKey = a.auth.contains('ssh');
    final pass = a.hasPass;
    final list = switch (a.kind) {
      'ssh' => [
          ('term', tr('terminal'), 'ssh', false),
          ('folder', tr('sftp'), 'sftp', false),
          ('pencil', regEffective('pencil') ?? tr('editor'), 'code',
              pass && !byKey),
        ],
      'rdp' => [('monitor', tr('rdp'), 'rdp', pass)],
      'smb' => [('folder', tr('smb'), 'smb', pass)],
      'vnc' => [('monitor', tr('vnc'), 'vnc', pass)],
      'winbox' => [('monitor', tr('winbox'), 'winbox', pass)],
      // Базу открывать нечем: пароль — копированием (кнопка у доступа).
      'db' => const <(String, String, String, bool)>[],
      // Токен не «открывают» — его копируют (кнопка «Копировать» в строке).
      'token' => const <(String, String, String, bool)>[],
      // «Другое» (пароль BIOS, ключ управления) — тоже только копировать.
      'other' => const <(String, String, String, bool)>[],
      _ => a.addr.trim().isEmpty
          ? const <(String, String, String, bool)>[]
          : [('globe', tr('open'), 'web', false)],
    };
    return list.where((l) => regShown(l.$3)).toList();
  }

  /// Запуск клиента ИМЕННО этого доступа: адрес, логин и пароль берутся с
  /// него, а не с карточки. Пароль, как и на карточке, идёт буфером —
  /// печатать в чужие окна мы не умеем и не будем.
  Future<void> _launchViaA(Access a, String kind, bool needPassword) async {
    final r = widget.r;
    // Вход закрытым ключом: критичный ключ служба открывает по PIN.
    List<int>? keyPin;
    if (kind == 'ssh' && a.hasKey) {
      keyPin = await _pinIfCritA(a, tr('terminal'));
      if (keyPin == null) return;
    }
    if (needPassword) {
      final d = await _pinIfCritA(a, tr('v_copy'));
      if (d == null) return;
      final res = await widget.model
          .copy(r, digits: d.isEmpty ? null : d, access: a.id);
      if (!mounted) return;
      if (res['ok'] != true) {
        toast(context, errFrom(res));
        return;
      }
    }
    final ok = await widget.model.launch(r, kind, acc: a, digits: keyPin);
    if (!mounted) return;
    toast(context, !ok
        ? '${r.name} — ${widget.model.launchProblem ?? tr('no_app')}'
        : needPassword
            ? tr('pw_clip')
            : '${r.name} — ${tr('opening')}');
  }

  /// PIN, если ДОСТУП критичный (иначе пусто; null — отмена). Как
  /// `_pinIfCrit`, но по уровню конкретного доступа, а не всей карточки.
  Future<List<int>?> _pinIfCritA(Access a, String what) async {
    if (!a.crit) return const [];
    return askPin(context, tr('crit_rec'),
        '«${widget.r.name}» $what — ${presenceHint(widget.model.status)}',
        token: widget.model.status.isToken);
  }

  /// Скопировать пароль доступа. Критичный — под PIN и касание ИМЕННО
  /// этого доступа (у карточки уровни на каждый доступ свои).
  Future<void> _copyA(Access a) async {
    final d = await _pinIfCritA(a, tr('v_copy'));
    if (d == null) return;
    final r = await widget.model
        .copy(widget.r, digits: d.isEmpty ? null : d, access: a.id);
    if (!mounted) return;
    toast(context, r['ok'] == true ? tr('copied') : errFrom(r));
  }

  /// Код 2FA доступа В БУФЕР (без постоянного показа: доступов много, а
  /// отсчёт один — копируем код, а не держим N таймеров).
  Future<void> _totpCopyA(Access a) async {
    final d = await _pinIfCritA(a, tr('v_copy'));
    if (d == null) return;
    final res = await widget.model
        .totp(widget.r, digits: d.isEmpty ? null : d, access: a.id);
    if (!mounted) return;
    if (res['ok'] != true) {
      toast(context, errFrom(res));
      return;
    }
    final ok = await plat.copyText(res['code'] as String? ?? '');
    if (!mounted) return;
    toast(context, ok ? tr('copied') : tr('login_copy_fail'));
  }

  /// Логин доступа В БУФЕР. Логин не секрет и уже виден на карточке —
  /// кладёт окно готовой строкой, без похода в демон и без чистки через
  /// 25 секунд (как и `_copyLogin` для плоской записи).
  Future<void> _copyLoginA(Access a) async {
    final ok = await plat.copyText(a.username);
    if (!mounted) return;
    toast(context, ok ? tr('login_copied') : tr('login_copy_fail'));
  }

  /// Автоввод. Печатает служба, окно только спрашивает «что» и рисует
  /// отсчёт — те самые секунды, за которые человек ставит курсор в поле.
  ///
  /// Отсчёт нужен не для красоты: секрет уедет туда, где фокус окажется
  /// в конце счёта, и человек обязан видеть, сколько у него времени.
  /// Условие из исследования автоввода, и оно не рекомендация.
  Future<void> _autotype() async {
    final t = Theme.of(context).extension<Tk>()!;
    final hasLogin = widget.r.username.isNotEmpty;
    var what = hasLogin ? 'login_pass' : 'pass';
    var enter = _typeEnter;
    var go = false;
    await sheet(context, StatefulBuilder(
      builder: (context, set) => Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('type_head'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 6),
        Text(tr('type_s'), style: ui(t, 12.5, color: t.ink2)),
        if (hasLogin) ...[
          const SizedBox(height: 12),
          Row(children: [
            Btn(tr('type_both'), solid: what == 'login_pass', sm: true,
                onTap: () => set(() => what = 'login_pass')),
            const SizedBox(width: 8),
            Btn(tr('type_pass'), solid: what == 'pass', sm: true,
                onTap: () => set(() => what = 'pass')),
          ]),
        ],
        const SizedBox(height: 12),
        Row(children: [
          Expanded(child: Text(tr('type_enter'), style: ui(t, 12.5))),
          Sw(enter, (v) => set(() => enter = v)),
        ]),
        const SizedBox(height: 14),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('cancel'), quiet: true, sm: false,
              onTap: () => Navigator.of(context).pop()),
          const SizedBox(width: 8),
          Btn(tr('type_go'), solid: true, sm: false, onTap: () {
            go = true;
            Navigator.of(context).pop();
          }),
        ]),
      ]),
    ));
    if (!go || !mounted) return;
    // Выбор запоминаем на сессию: человек, включивший Enter один раз,
    // почти всегда хочет его и в следующий. Насовсем не пишем — это не
    // настройка программы, а привычка одного вечера.
    _typeEnter = enter;

    final d = await _pinIfCrit(tr('v_type'));
    if (d == null || !mounted) return;

    // Отсчёт: тот же, что держит служба. Рисуем его тостами по секунде —
    // окно к этому моменту человек уже покинул, и полноценный лист он бы
    // всё равно не увидел.
    const delay = 4;
    toast(context, tr('type_now'));
    final res = await widget.model.autotype(widget.r,
        what: what, enter: enter, delay: delay,
        digits: d.isEmpty ? null : d);
    if (!mounted) return;
    if (res['ok'] != true) {
      toast(context, errFrom(res));
      return;
    }
    // Поле пароля защищено вводом — так делают ОБА браузера, и это не
    // наша поломка: система не пускает туда никого, кроме клавиатуры.
    // Пароль тогда уезжает в буфер, вставить его руками система даёт.
    if (res['secure_input'] == true) {
      toast(context, res['typed'] == 'login'
          ? tr('type_secure_login')
          : tr('type_secure'));
      return;
    }
    toast(context, tr('typed'));
  }

  /// Код 2FA: демон копирует в буфер; показываем в том же чипе,
  /// что и показ пароля, с остатком жизни окна.
  Future<void> _totp() async {
    final r = widget.r;
    List<int>? d;
    if (r.crit) {
      d = await askPin(context, token: widget.model.status.isToken, tr('crit_rec'),
          '«${r.name}» — ${tr('pin_touch')}');
      if (d == null) return;
    }
    final res = await widget.model.totp(r, digits: d);
    if (!mounted) return;
    if (res['ok'] != true) {
      toast(context, errFrom(res));
      return;
    }
    _codeTick?.cancel();
    setState(() {
      _code = res['code'] as String? ?? '';
      _codeLeft = (res['left'] as num?)?.toInt() ?? 0;
    });
    _codeTick = Timer.periodic(const Duration(seconds: 1), (t) {
      if (!mounted) return;
      setState(() => _codeLeft -= 1);
      if (_codeLeft > 0) return;
      t.cancel();
      // Протухший код не показываем вовсе: он мусор, и держать его на
      // экране значит предлагать его скопировать.
      setState(() => _code = null);
    });
    toast(context, tr('totp_copied'));
  }

  /// Выдача .p12: PIN + касание, файл ложится с TTL, открываем Finder
  /// на нём; если установлен NCALayer — запускаем и его.
  Future<void> _issueP12() async {
    final r = widget.r;
    final d = await askPin(context, tr('crit_rec'),
        '«${r.name}» — ${presenceHint(widget.model.status)}',
        token: widget.model.status.isToken);
    if (d == null) return;
    final res = await widget.model.p12Issue(r.name, d);
    if (!mounted) return;
    if (res['ok'] != true) {
      toast(context, errFrom(res));
      return;
    }
    final path = res['path'] as String? ?? '';
    await plat.revealFile(path);
    // Запустился ли NCALayer — говорим честно: «NCALayer запущен» при
    // мёртвом бинаре отправлял человека искать окно, которого нет
    // (ревизия).
    var ncaUp = true;
    if (regInstalled('NCALayer')) {
      // macOS — open -a; Linux — .desktop/бинарь через xdg (или PATH).
      if (Platform.isLinux) {
        try {
          await Process.start('ncalayer', const [],
              mode: ProcessStartMode.detached);
        } catch (_) {
          ncaUp = false;
        }
      } else {
        final r = await Process.run('open', ['-a', 'NCALayer']);
        ncaUp = r.exitCode == 0;
      }
    } else {
      ncaUp = false;
    }
    if (!mounted) return;
    // Поводырь простым языком: NCALayer умеет наш файл через Vault
    // «Персональный компьютер» — ведём человека по шагам, файл затем
    // исчезает сам. Это и есть «прикидываемся файлом» без взлома протокола.
    final t = Theme.of(context).extension<Tk>()!;
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('nca_title'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 8),
      for (final (i, k) in [(1, ncaUp ? 'nca_s1' : 'nca_s1_down'),
          (2, 'nca_s2'), (3, 'nca_s3'), (4, 'nca_s4')])
        Padding(
          padding: const EdgeInsets.only(bottom: 6),
          child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text('$i.', style: ui(t, 12.5, weight: 600, color: t.acc)),
            const SizedBox(width: 7),
            Expanded(child: Text(tr(k), style: ui(t, 12.5, color: t.ink2))),
          ]),
        ),
      const SizedBox(height: 4),
      Text('${tr('nca_file')}: ${path.split('/').last}',
          style: mono(t, 10.5, color: t.ink3)),
      const SizedBox(height: 12),
      Row(children: [
        Btn(tr('nca_pass'), onTap: _copy),
        const SizedBox(width: 8),
        Btn(tr('nca_retract'), danger: true, onTap: () async {
          await widget.model.p12Retract(r.name);
          if (!mounted) return;
          Navigator.of(context).pop();
          toast(context, tr('nca_gone'));
        }),
        const Spacer(),
        Btn(tr('close'), solid: true, onTap: () => Navigator.of(context).pop()),
      ]),
    ]));
  }

  /// Открытая часть ключа SSH в буфер — для мест, куда мы дотянуться не
  /// можем: страница SSH-ключей на сайте.
  /// Логин в буфер. Ни PIN, ни службы: логин лежит в открытой части
  /// записи и уже нарисован на экране — просить за него подтверждение
  /// значило бы спрашивать за то, что и так видно.
  Future<void> _copyLogin() async {
    final ok = await plat.copyText(widget.r.username);
    if (!mounted) return;
    toast(context, ok ? tr('login_copied') : tr('login_copy_fail'));
  }

  Future<void> _copySshPub() async {
    final res = await widget.model.sshPub();
    if (!mounted) return;
    final line = res['pub'] as String?;
    if (res['ok'] != true || line == null) {
      toast(context, errOf(res));
      return;
    }
    await plat.copyText(line);
    if (mounted) toast(context, tr('ssh_pub_copied'));
  }

  /// Возраст пароля строкой. «Сменён сегодня» уже содержит глагол,
  /// поэтому второй раз его не приписываем.
  String _passAge(VaultRecord r) {
    if (r.changed == 0) return tr('rot_never');
    final d = DateTime.now()
        .difference(DateTime.fromMillisecondsSinceEpoch(r.changed * 1000))
        .inDays;
    if (d <= 0) return tr('rot_today');
    return '${tr('way_changed')} ${_ago(r.changed)}';
  }

  /// «12 дней назад» — точнее даты, когда важно «давно ли». Склонение
  /// обязательно: «1 назад» читается как поломка программы.
  String _ago(int ts) {
    final d = DateTime.now()
        .difference(DateTime.fromMillisecondsSinceEpoch(ts * 1000))
        .inDays;
    // «сегодня», а не «сменён сегодня»: глагол ставит вызывающий
    // («пользовались сегодня»). Было «пользовались сменён сегодня».
    if (d <= 0) return tr('v2_today');
    if (d >= 60) return '${(d / 30).round()} ${tr('rot_months')}';
    final word = uiLang == 'ru'
        ? plural(d, tr('day2_1'), tr('day2_2'), tr('day2_5'))
        : (d == 1 ? 'day' : 'days');
    return '$d $word ${tr('rot_days')}';
  }

  /// Доступ, которым открывают карточку по умолчанию.
  Access get _primaryAccess => widget.r.creds.firstWhere(
      (a) => a.id == widget.r.primary,
      orElse: () => widget.r.creds.first);

  static String _accAddrShort(String acc, String card) {
    if (acc.isEmpty) return '';
    String bare(String s) =>
        s.replaceFirst(RegExp(r'^[a-z][a-z0-9+.\-]*://', caseSensitive: false), '');
    String host(String s) {
      final b = bare(s);
      final i = b.lastIndexOf(':');
      return i > 0 && RegExp(r'^\d+$').hasMatch(b.substring(i + 1))
          ? b.substring(0, i)
          : b;
    }
    final a = bare(acc);
    // Адрес тот же, что у карточки, — показывать нечего: он уже в шапке,
    // а повторённый занимал всю строку и обрывался многоточием.
    if (a == bare(card)) return '';
    if (host(a) == host(card) && a.length > host(a).length) {
      return a.substring(host(a).length); // ровно «:8443»
    }
    return a;
  }

  List<(String, String, String, bool)> _launchers() {
    final r = widget.r;
    // Есть доступы — в шапке стоят кнопки ОСНОВНОГО: крупные и с
    // подписями, как было до появления доступов. Набор берём по его
    // типу, а не по категории карточки: сервер с единственным RDP иначе
    // показывал бы терминал, файлы и редактор, ведущие не туда.
    //
    // Почему только основного: у доступов разные адреса и логины, и
    // общий ряд кнопок в шапке означал бы кнопки от разных машин рядом,
    // без единого способа понять, которая куда. У остальных доступов
    // кнопки живут компактно в их собственных строках.
    if (r.creds.isNotEmpty) return _accessLaunchers(_primaryAccess);
    final pass = r.auth.contains('pass');
    return [
      if (r.auth.contains('ssh') || r.category == 'srv') ...[
        ('term', tr('terminal'), 'ssh', false),
        ('folder', tr('sftp'), 'sftp', false),
        ('pencil', regEffective('pencil') ?? tr('editor'), 'code',
            pass && !r.auth.contains('ssh')),
      ],
      if (r.category == 'srv' && pass) ('monitor', tr('rdp'), 'rdp', true),
      // VNC: NAS, гипервизоры, экран другого мака — случай обычный. Код
      // запуска (`vnc://логин@адрес`) написан давно, а кнопки, которая бы
      // до него дошла, не было ни у одной категории: до строки нельзя
      // было добраться вовсе. Пароль, как у RDP, идёт буфером — Screen
      // Sharing спросит его сам.
      if (pass && (r.category == 'srv' || r.category == 'net'))
        ('monitor', tr('vnc'), 'vnc', true),
      // Сетевая шара — обычный, а не редкий случай: NAS, файловый сервер,
      // общая папка на роутере. Раньше кнопка стояла ТОЛЬКО у категории
      // «Сеть и доступ» и ТОЛЬКО при способе входа «сертификат» — то есть
      // у шары с обычным паролем её не было вовсе, а условие про
      // сертификат к SMB отношения не имеет.
      //
      // Пароль кладём в буфер, как у RDP: Finder спросит его сам, а
      // печатать в чужие окна мы не умеем и не будем.
      if (pass && (r.category == 'srv' || r.category == 'net'))
        ('folder', tr('smb'), 'smb', true),
      if (r.category == 'net') ...[
        if (pass || r.auth.contains('fido'))
          ('monitor', tr('winbox'), 'winbox', true),
        if (!r.auth.contains('ssh')) ('term', tr('terminal'), 'ssh', false),
      ],
      if (r.category == 'db' && pass) ('monitor', tr('via_rdp'), 'rdp', true),
    ].where((l) => regShown(l.$3)).toList();
  }

  /// Запуск с паролем: демон кладёт значение в буфер (сам сотрётся),
  /// затем открывается клиент — печатать в чужие окна не нужно.
  Future<void> _launchVia(String kind, bool needPassword) async {
    final r = widget.r;
    if (needPassword) {
      final d = await _pinIfCrit(tr('v_copy'));
      if (d == null) return;
      final res = await widget.model.copy(r, digits: d.isEmpty ? null : d);
      if (!mounted) return;
      if (res['ok'] != true) {
        toast(context, errFrom(res));
        return;
      }
    }
    final ok = await widget.model.launch(r, kind);
    if (!mounted) return;
    toast(context, !ok
        ? '${r.name} — ${widget.model.launchProblem ?? tr('no_app')}'
        : needPassword
            ? tr('pw_clip')
            : '${r.name} — ${tr('opening')}');
  }

  /// Частые действия записи для контекстного меню (правый клик): что
  /// человек делает каждый день — копировать, код 2FA, открыть, изменить,
  /// удалить. Специфичное (SSH-ключ, файл ЭЦП) остаётся в раскрытой
  /// карточке, чтобы меню было коротким и одинаковым для всех записей.
  List<PopupMenuEntry<String>> _rowActions(Tk t) {
    final r = widget.r;
    PopupMenuItem<String> mi(String v, String icon, String label,
            {bool danger = false}) =>
        PopupMenuItem<String>(
          value: v, height: 38,
          child: Row(children: [
            Ic(icon, 15, danger ? t.crit : t.ink2),
            const SizedBox(width: 10),
            Text(label, style: ui(t, 12.5, color: danger ? t.crit : t.ink)),
          ]),
        );
    return [
      if (r.hasPass) mi('copy', 'copy', tr('copy')),
      if (r.username.isNotEmpty) mi('login', 'user', tr('ctx_copy_login')),
      if (r.hasCode) mi('totp', 'clock', tr('totp_code')),
      if (r.addr.trim().isNotEmpty) mi('open', 'globe', tr('way_open')),
      mi('share', 'share', tr('sh_btn')),
      const PopupMenuDivider(),
      mi('edit', 'sliders', tr('edit')),
      mi('delete', 'x', tr('delete'), danger: true),
    ];
  }

  void _runRow(String a) {
    switch (a) {
      case 'copy': _copy(); break;
      case 'login': _copyLogin(); break;
      case 'totp': _totp(); break;
      case 'open': _launchVia('web', false); break;
      case 'share': _share(context); break;
      case 'edit': openRecordForm(context, widget.model, edit: widget.r); break;
      case 'delete': _delete(context); break;
    }
  }

  void _rowMenu(BuildContext context, Offset globalPos) async {
    final t = Theme.of(context).extension<Tk>()!;
    final overlay =
        Overlay.of(context).context.findRenderObject() as RenderBox;
    final pick = await showMenu<String>(
      context: context,
      color: t.surf2,
      position: RelativeRect.fromRect(
          globalPos & const Size(1, 1), Offset.zero & overlay.size),
      items: _rowActions(t),
    );
    if (pick != null) _runRow(pick);
  }


  bool _note = false;
  bool? _tokens;

  bool get _fav => widget.settings.favorites.contains(widget.r.name);
  void _toggleFav() {
    final f = widget.settings.favorites;
    _fav ? f.remove(widget.r.name) : f.add(widget.r.name);
    widget.settings.save();
    setState(() {});
    widget.onFav?.call();
  }

  /// Имя без эмодзи-приставки и адреса: «🌐 Keycloak · gate» → Keycloak.
  (String, String) get _titleHost {
    var n = widget.r.name.trim();
    if (n.isNotEmpty && n.runes.first > 0x2000 && n.contains(' ')) n = n.substring(n.indexOf(' ') + 1);
    final i = n.indexOf(' · ');
    return i < 0 ? (n, '') : (n.substring(0, i), n.substring(i + 3));
  }

  /// Главный вход строки: доступ выбранного типа, иначе основной.
  Access? get _mainAcc {
    final r = widget.r;
    if (r.creds.isEmpty) return null;
    if (widget.kind != null) {
      for (final a in r.creds) {
        if (accKind(r, a) == widget.kind) return a;
      }
    }
    return _primaryAccess;
  }

  /// Главное действие доступа (или плоской записи): подпись, значок, что
  /// делать. «Войти» — у всего, куда входят; «Копировать» — у токенов и
  /// паролей без адреса. Одно слово на все типы: чем входить, говорит
  /// значок на кнопке.
  (String, String, VoidCallback?) _mainOf(Access? a) {
    final r = widget.r;
    if (a != null) {
      final k = accKind(r, a);
      if (k == 'token' || k == 'other' || k == 'none' || k == 'db') return (tr('v2_copy'), 'copy', a.hasPass ? () => _copyA(a) : null);
      final l = _accessLaunchers(a);
      if (l.isNotEmpty) return (tr('v2_enter'), kindIcon(k), () => _launchViaA(a, l.first.$3, l.first.$4));
      if (r.addr.trim().isNotEmpty) return (tr('v2_enter'), 'globe', () => _launchViaA(a, 'web', false));
      return (tr('v2_enter'), kindIcon(k), null);
    }
    final k = flatKind(r);
    if (k == 'none') return (tr('v2_copy'), 'copy', r.hasPass ? _copy : null);
    final l = _launchers();
    if (l.isNotEmpty) return (tr('v2_enter'), kindIcon(k), () => _launchVia(l.first.$3, l.first.$4));
    return (tr('v2_enter'), 'globe', () => _launchVia('web', false));
  }

  /// Слово вида входа для строки без назначения и логина.
  String _kindWordV(String k) => k == 'other' ? tr('f_k_other') : tr('f_k_token');

  String _usedAgo() => widget.r.used > 0 ? '${tr('v2_used')} ${_ago(widget.r.used)}' : tr('v2_never');

  /// Есть ли у главного входа пароль, который можно положить в буфер.
  bool get _canCopy => _mainAcc?.hasPass ?? widget.r.hasPass;

  /// Пароль главного входа — в буфер: тихий значок в строке и Enter.
  /// Критичная запись спросит PIN и касание, как и в карточке.
  void copyMain() {
    if (!_canCopy) {
      toast(context, tr('pw_none'));
      return;
    }
    final a = _mainAcc;
    a != null ? _copyA(a) : _copy();
  }

  /// Главное действие строки («Войти» или «Копировать») — кнопка и
  /// Cmd/Ctrl+Enter.
  void runMain() {
    final f = _mainOf(_mainAcc).$3;
    f == null ? toast(context, tr('pw_none')) : f();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return _rowView(t);
  }

  Widget _rowView(Tk t) {
    final r = widget.r;
    final (title, host) = _titleHost;
    final edited = widget.model.editing && widget.model.editedNames.contains(r.name);
    final a = _mainAcc;
    final main = _mainOf(a);
    final user = a?.username ?? r.username;
    final flags = recFlags(widget.model, r);
    final fl = flagLine(t, flags);
    final kindAddr = shortHost(a != null && a.addr.isNotEmpty ? a.addr : r.addr);
    final lead = switch (recKinds(r).length == 1 ? recKinds(r).first : flatKind(r)) {
      'none' => 'lock',
      _ => recIcon(r),
    };
    final boxed = _open || edited;
    final sel = widget.selected && !boxed;
    final tintBase = t.light ? Colors.black : Colors.white;
    return TweenAnimationBuilder<double>(
      tween: Tween(begin: 0, end: 1),
      duration: Duration(milliseconds: 360 + (widget.index.clamp(0, 10)) * 24),
      curve: ease,
      builder: (context, v, child) => Opacity(
          opacity: v, child: Transform.translate(offset: Offset(0, 6 * (1 - v)), child: child)),
      child: MouseRegion(
        onEnter: (_) => setState(() => _hover = true),
        onExit: (_) => setState(() => _hover = false),
        child: GestureDetector(
          // Правый клик — частые действия записи, не раскрывая карточку.
          onSecondaryTapDown: (d) => _rowMenu(context, d.globalPosition),
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            AnimatedContainer(
            duration: const Duration(milliseconds: 180),
            curve: ease,
            margin: EdgeInsets.only(top: boxed ? 3 : 0, bottom: boxed ? 3 : 0),
            decoration: boxed
                ? glassDeco(t, on: true)
                : BoxDecoration(
                    color: sel
                        ? t.acc.withValues(alpha: .09)
                        : tintBase.withValues(alpha: _hover ? .04 : 0),
                    borderRadius: BorderRadius.circular(9),
                    border: Border.all(
                        color: sel ? t.acc.withValues(alpha: .45) : Colors.transparent),
                  ),
            child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              GestureDetector(
                behavior: HitTestBehavior.opaque,
                onTap: () {
                  widget.onSelect?.call();
                  _toggleOpen();
                },
                child: ConstrainedBox(
                  constraints: const BoxConstraints(minHeight: 43),
                  child: Padding(
                  padding: const EdgeInsets.fromLTRB(7, 5, 7, 5),
                  child: Row(children: [
                    Tooltip(
                      message: r.verifiedFresh ? tr('ver_tip') : '',
                      child: Lead(lead, tint: r.verifiedFresh ? t.ok : null),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                          mainAxisAlignment: MainAxisAlignment.center,
                          crossAxisAlignment: CrossAxisAlignment.start, children: [
                        Row(children: [
                          Flexible(child: Text(title, maxLines: 1, overflow: TextOverflow.ellipsis,
                              style: ui(t, fBody, weight: 600))),
                          if (host.isNotEmpty) ...[
                            const SizedBox(width: 6),
                            Flexible(child: Text(host, maxLines: 1, overflow: TextOverflow.ellipsis,
                                style: ui(t, fMeta, color: t.ink3))),
                          ],
                          if (r.crit) ...[
                            const SizedBox(width: 5),
                            Tooltip(message: tr('v2_crit_tip'), child: Ic('touch', kIcMeta, t.acc)),
                          ],
                          // Звезда: у избранной записи видна всегда, у прочих —
                          // под мышью. В самом разделе «Избранное» она и так
                          // сказана шапкой — там только под мышью, чтобы снять.
                          if (_hover || (_fav && !widget.fav))
                            GestureDetector(
                              onTap: _toggleFav,
                              child: Tooltip(
                                message: _fav ? tr('v2_fav_del') : tr('v2_fav_add'),
                                child: Padding(
                                  padding: const EdgeInsets.only(left: 6),
                                  child: Text(_fav ? '★' : '☆',
                                      style: TextStyle(fontSize: 12, height: 1.2,
                                          color: _fav ? t.acc : t.ink3)),
                                ),
                              ),
                            ),
                        ]),
                        Text.rich(
                          TextSpan(children: [
                            TextSpan(
                                text: kindAddr.isNotEmpty
                                    // Логин сам адрес почты — «@» дважды читается
                                    // кашей: разделяем точкой.
                                    ? (user.isEmpty ? kindAddr : user.contains('@') ? '$user · $kindAddr' : '$user@$kindAddr')
                                    : (r.desc.isNotEmpty && user.isEmpty ? r.desc : (user.isEmpty ? '—' : user)),
                                style: mono(t, fTag, color: t.ink3)),
                            if (fl != null) ...[
                              TextSpan(text: '  ·  ', style: ui(t, fTag, color: t.ink3)),
                              TextSpan(text: '● ', style: ui(t, 10.5, color: fl.$1)),
                              TextSpan(text: fl.$2, style: ui(t, fTag, weight: 600, color: fl.$1)),
                            ],
                            if (widget.showUsed)
                              TextSpan(text: '  ·  ${_usedAgo()}', style: ui(t, fTag, color: t.ink3)),
                          ]),
                          maxLines: 1, overflow: TextOverflow.ellipsis,
                        ),
                      ]),
                    ),
                    const SizedBox(width: 6),
                    // Справа — два действия: тихий значок «пароль в буфер» и
                    // главное («Войти»). Золотая кнопка — одна на экран, у
                    // выбранной строки: прежде их было столько же, сколько
                    // строк. В раскрытой карточке у каждого входа свои.
                    if (_open)
                      Padding(
                        padding: const EdgeInsets.symmetric(horizontal: 6),
                        child: AnimatedRotation(turns: .25, duration: const Duration(milliseconds: 220),
                            child: Ic('chev', chipIcon, t.ink3)),
                      )
                    else ...[
                      // «Копировать» главной кнопкой — второй значок не нужен.
                      if (_canCopy && main.$2 != 'copy') ...[
                        Btn('', icon: 'copy', tip: tr('v2_copy_pass'), quiet: true, onTap: copyMain),
                        const SizedBox(width: 2),
                      ],
                      // Чем входить (браузер, терминал), в широком окне
                      // говорит значок на кнопке; в узком место нужнее имени.
                      Btn(main.$1, icon: widget.compact ? null : main.$2,
                          solid: sel, onTap: main.$3),
                    ],
                  ]),
                ),
                ),
              ),
              Bubble(open: _open, builder: () => _card(t)),
            ]),
          ),
            // Линия между строками; у выбранной, раскрытой и последней в
            // разделе её нет.
            Container(height: 1,
                margin: const EdgeInsets.symmetric(horizontal: 8),
                color: boxed || sel || widget.last ? Colors.transparent : t.lineSoft),
          ]),
        ),
      ),
    );
  }

  /// Раскрытая карточка: где / что / уровень одной строкой, что не так —
  /// одним блоком, входы по типам, служебное внизу.
  Widget _card(Tk t) {
    final r = widget.r;
    final flags = recFlags(widget.model, r);
    final place = recPlace(r);
    final groups = <String, List<Access>>{};
    for (final a in r.creds) {
      groups.putIfAbsent(accKind(r, a), () => []).add(a);
    }
    final primaryId = r.creds.isEmpty ? '' : _primaryAccess.id;
    Widget kindBlock(String k, List<Access> list) {
      final isTok = k == 'token';
      // «Другое» (BIOS, ключ диска) называется назначением, как токен:
      // логина у такого значения нет, и «—» заголовком ничего не говорит.
      final byLabel = isTok || k == 'other';
      final tokOpen = _tokens ?? list.length <= 3;
      return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: isTok ? () => setState(() => _tokens = !tokOpen) : null,
          child: SecHead(tr('v2_k_$k'), icon: kindIcon(k), count: list.length,
              chev: isTok ? (tokOpen ? .25 : 0) : null,
              // Свёрнутые токены — по назначению или аккаунту; у токена без
              // того и другого строки нет вовсе, а не «, ,».
              note: isTok && !tokOpen
                  ? [
                      for (final a in list)
                        if ((a.label.isNotEmpty ? a.label : a.username).isNotEmpty)
                          a.label.isNotEmpty ? a.label : a.username
                    ].join(', ')
                  : null),
        ),
        if (!isTok || tokOpen)
          for (final a in list)
            _way(t, k,
                byLabel
                    ? (a.label.isNotEmpty ? a.label : (a.username.isEmpty ? _kindWordV(k) : a.username))
                    : a.username,
                (byLabel && a.label.isNotEmpty
                        ? [a.username, _accAddrShort(a.addr, r.addr)]
                        : [_accAddrShort(a.addr, r.addr), a.label])
                    .where((x) => x.isNotEmpty).join(' · '),
                login: a.username.isNotEmpty && !isTok && k != 'none' ? () => _copyLoginA(a) : null,
                // У «Другого» главная кнопка уже «Копировать» — второй не надо.
                pass: a.hasPass && !isTok && k != 'none' && k != 'other' ? () => _copyA(a) : null,
                code: a.hasCode ? () => _totpCopyA(a) : null,
                main: _mainOf(a),
                primary: a.id == primaryId && r.creds.length > 1,
                totp: a.hasCode,
                crit: a.crit,
                admin: a.auth.contains('admin'),
                jump: a.jump,
                life: a,
                onMenu: (at) => _accMenu(context, a, at)),
      ]);
    }
    return Padding(
      padding: const EdgeInsets.fromLTRB(12, 0, 12, 12),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text.rich(TextSpan(children: [
          TextSpan(text: catMeta(r.category).name, style: ui(t, fMeta, color: t.ink2)),
          if (place.isNotEmpty) ...[
            TextSpan(text: '  ·  ', style: ui(t, fMeta, color: t.ink3)),
            TextSpan(text: place, style: ui(t, fMeta, color: t.ink2)),
          ],
          TextSpan(text: '  ·  ', style: ui(t, fMeta, color: t.ink3)),
          TextSpan(text: tr(r.crit ? 'v2_tier_crit' : 'v2_tier_norm'),
              style: ui(t, fMeta, color: r.crit ? t.acc : t.ink3)),
          if (r.hasPasskey) TextSpan(text: '  ·  ${tr('pk_chip')}', style: ui(t, fMeta, color: t.ink3)),
        ])),
        if (r.desc.isNotEmpty) ...[
          const SizedBox(height: 4),
          Text(r.desc, style: ui(t, fBody, color: t.ink2)),
        ],
        if (flags.isNotEmpty) ...[
          const SizedBox(height: 12),
          _issues(t, flags),
        ],
        if (r.creds.isEmpty) ...[
          SecHead(tr('v2_k_${flatKind(r)}'), icon: kindIcon(flatKind(r)), count: 1),
          _way(t, flatKind(r), r.username, '',
              login: r.username.isNotEmpty && flatKind(r) != 'none' ? _copyLogin : null,
              pass: r.hasPass && flatKind(r) != 'none' ? _copy : null,
              code: r.hasCode ? _totp : null,
              main: _mainOf(null),
              totp: r.hasCode,
              crit: r.crit),
          if (_code != null)
            Padding(
              padding: const EdgeInsets.fromLTRB(41, 2, 0, 6),
              child: Row(children: [
                Text(_code!, style: mono(t, 22, weight: FontWeight.w600, color: t.acc)),
                const SizedBox(width: 10),
                Countdown(left: _codeLeft, total: 30, size: 30),
              ]),
            ),
        ] else
          for (final k in [...kKindOrder.where((k) => k != 'token'), 'token'])
            if (groups[k] != null) kindBlock(k, groups[k]!),
        if (r.note.isNotEmpty) ...[
          GestureDetector(
            behavior: HitTestBehavior.opaque,
            onTap: () => setState(() => _note = !_note),
            child: SecHead(tr('v2_note'), icon: 'doc', chev: _note ? .25 : 0,
                note: _note ? null : r.note.split('\n').first),
          ),
          if (_note) SelectableText(r.note, style: ui(t, fBody, color: t.ink2)),
        ],
        if (r.pending || r.creds.any((a) => a.pending)) ...[
          const SizedBox(height: 12),
          Container(
            padding: const EdgeInsets.fromLTRB(12, 10, 10, 10),
            decoration: BoxDecoration(
              color: t.warn.withValues(alpha: .08),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: t.warn.withValues(alpha: .35)),
            ),
            child: Row(children: [
              Ic('rotate', 14, t.warn),
              const SizedBox(width: 8),
              Expanded(child: Text(tr('pw_pending_short'), style: ui(t, fMeta, weight: 600, color: t.warn))),
              Btn(tr('pw_finish'), onTap: () => pwChangeSheet(context, widget.model, r)),
            ]),
          ),
        ],
        // Кому запись передавали через «Поделиться» — по человеку строкой.
        SharedWithBlock(model: widget.model, record: r.name),
        const SizedBox(height: 12),
        _verified(t, r),
        const SizedBox(height: 10),
        Row(children: [
          Btn(tr('edit'), icon: 'pencil', onTap: () => openRecordForm(context, widget.model, edit: r)),
          const SizedBox(width: 6),
          Btn(tr('sh_btn'), icon: 'share', onTap: () => _share(context)),
          const Spacer(),
          Builder(builder: (bctx) => Btn('', icon: 'sliders', tip: tr('v2_more'),
              onTap: () {
                final box = bctx.findRenderObject() as RenderBox;
                _cardMenu(context, box.localToGlobal(Offset(0, box.size.height + 4)));
              })),
        ]),
        const SizedBox(height: 8),
        Text([if (r.hasPass && r.changed > 0) _passAge(r), _usedAgo()].join(' · '),
            style: ui(t, fMeta, color: t.ink3)),
      ]),
    );
  }

  Widget _verified(Tk t, VaultRecord r) {
    final d = DateTime.fromMillisecondsSinceEpoch(r.verified * 1000);
    String p(int v) => v.toString().padLeft(2, '0');
    final date = '${p(d.day)}.${p(d.month)}.${d.year}';
    final (Color c, String text) = r.verified == 0
        ? (t.ink3, tr('ver_none'))
        : r.verifiedFresh
            ? (t.ok, tr('ver_ok').replaceAll('%s', date))
            : (t.warn, tr('ver_old').replaceAll('%s', date));
    Future<void> mark(bool on) async {
      final res = await widget.model.markVerified(r.name, on: on);
      if (mounted) toast(context, res['ok'] == true ? tr(on ? 'ver_done' : 'ver_undone') : errOf(res));
    }
    return Row(children: [
      Ic(r.verifiedFresh ? 'check' : 'clock', 14, c),
      const SizedBox(width: 6),
      Expanded(child: Text(text, style: ui(t, fMeta, weight: 600, color: c))),
      if (!r.verifiedFresh)
        Btn(tr('ver_mark'), icon: 'check', onTap: () => mark(true))
      else
        Btn(tr('ver_unmark'), quiet: true, onTap: () => mark(false)),
    ]);
  }

  /// Что не так — ОДНИМ блоком, строки через тонкий разделитель; у каждой
  /// беды своя кнопка той же ширины, что «Войти».
  Widget _issues(Tk t, Set<String> f) {
    final items = [
      if (f.contains('pwned')) (t.crit, tr('v2_iss_pwned_t'), tr('v2_iss_pwned_s')),
      if (f.contains('weak')) (t.warn, tr('v2_iss_weak_t'), tr('v2_iss_weak_s')),
      if (f.contains('reused')) (t.warn, tr('v2_iss_reused_t'), tr('v2_iss_reused_s')),
      if (f.contains('old')) (t.ink2, tr('v2_iss_old_t'), tr('v2_iss_old_s')),
    ];
    final c = items.first.$1;
    return Container(
      decoration: BoxDecoration(
        color: c.withValues(alpha: .07),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: c.withValues(alpha: .28)),
      ),
      child: Column(children: [
        for (final (i, it) in items.indexed) ...[
          if (i > 0) Container(height: 1, color: it.$1.withValues(alpha: .18)),
          Padding(
            padding: const EdgeInsets.fromLTRB(11, 6, 6, 6),
            child: Row(children: [
              Text('● ', style: ui(t, 10.5, color: it.$1)),
              Expanded(
                child: Text.rich(TextSpan(children: [
                  TextSpan(text: it.$2, style: ui(t, fBody, weight: 600, color: it.$1)),
                  TextSpan(text: '  ${it.$3}', style: ui(t, fMeta, color: t.ink3)),
                ]), maxLines: 1, overflow: TextOverflow.ellipsis),
              ),
              SizedBox(width: kMainW, child: Btn(tr('v2_change'),
                  onTap: () => openRecordForm(context, widget.model, edit: widget.r, open: 'auth'))),
            ]),
          ),
        ],
      ]),
    );
  }

  /// Строка входа: значок типа, логин и адрес, кнопки логин / пароль /
  /// код, главная — одной ширины во всех строках.
  Widget _way(Tk t, String kind, String user, String addr,
      {VoidCallback? login, VoidCallback? pass, VoidCallback? code,
      (String, String, VoidCallback?)? main, bool primary = false, bool totp = false, bool crit = false,
      bool admin = false, String jump = '', Access? life, ValueChanged<Offset>? onMenu}) {
    // У входа карточки — своё меню (перенести, удалить): правым щелчком по
    // строке и кнопкой рядом. Плоской записи оно не нужно — её вход и
    // есть запись, для неё меню карточки.
    if (jump.isNotEmpty) addr = [addr, tr('way_via').replaceAll('%s', jump)].where((x) => x.isNotEmpty).join(' · ');
    return GestureDetector(
      behavior: HitTestBehavior.translucent,
      onSecondaryTapDown: onMenu == null ? null : (d) => onMenu(d.globalPosition),
      onLongPressStart: onMenu == null ? null : (d) => onMenu(d.globalPosition),
      child: Padding(
      padding: const EdgeInsets.only(bottom: 4),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Row(children: [
        // Токен с известным сервисом — значок говорит, жив ли он, и по
        // нажатию проверяет (как во вкладке API).
        if (life != null && life.isToken && life.checkable)
          TokenLead(widget.model, life, kindIcon(kind), big: false)
        else
          Lead(kindIcon(kind)),
        const SizedBox(width: 11),
        Expanded(
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            // Метки — переносом: в узком окне рядом с четырьмя кнопками на
            // логин остаётся ~70 точек, и ряд «админ · основной · касание»
            // вылезал за край. Логин не длиннее строки — дальше многоточие.
            LayoutBuilder(builder: (context, box) => Wrap(
              spacing: 6, runSpacing: 3, crossAxisAlignment: WrapCrossAlignment.center, children: [
                ConstrainedBox(
                  constraints: BoxConstraints(maxWidth: box.maxWidth),
                  child: Text(user.isEmpty ? (kind == 'none' ? tr('v2_k_none') : '—') : user,
                      maxLines: 1, overflow: TextOverflow.ellipsis,
                      // Назначение токена — словами, а не моноширинным логином.
                      style: kind == 'token' || kind == 'other' ? ui(t, fBody, color: t.ink) : mono(t, fBody, color: t.ink)),
                ),
                if (admin) Tooltip(message: tr('v2_admin_tip'), child: Tag(tr('v2_admin'), t.warn)),
                if (primary) Tag(tr('v2_primary'), t.acc),
                if (totp) Tag(tr('v2_2fa'), t.ok),
                if (crit) Tooltip(message: tr('v2_crit_tip'), child: Ic('touch', kIcMeta, t.acc)),
              ],
            )),
            if (addr.isNotEmpty)
              Text(addr, maxLines: 1, overflow: TextOverflow.ellipsis, style: ui(t, fMeta, color: t.ink3)),
          ]),
        ),
        if (login != null) ...[Btn('', icon: 'user', tip: tr('way_login'), onTap: login), const SizedBox(width: 4)],
        if (pass != null) ...[Btn('', icon: 'copy', tip: tr('way_pass'), onTap: pass), const SizedBox(width: 4)],
        if (code != null) ...[Btn('', icon: 'clock', tip: tr('way_totp'), onTap: code), const SizedBox(width: 4)],
        if (onMenu != null) ...[
          Builder(builder: (bctx) => Btn('', icon: 'sliders', tip: tr('way_menu'), onTap: () {
            final box = bctx.findRenderObject() as RenderBox;
            onMenu(box.localToGlobal(Offset(0, box.size.height + 4)));
          })),
          const SizedBox(width: 4),
        ],
        if (main != null) SizedBox(width: kMainW, child: Btn(main.$1, icon: main.$2, solid: true, onTap: main.$3)),
      ]),
      // Сроки — под всей строкой, от края логина до края карточки: рядом
      // с кнопками в узком окне им досталось бы ~70 точек.
      if (life != null)
        Padding(
          padding: const EdgeInsets.only(left: kLead + 11, top: 1),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: _lifeLines(t, life)),
        ),
      ]),
      ),
    );
  }

  /// Сроки входа (волна 5A) — тихой мета-строкой под адресом: «изменён …
  /// · сменить до …», ниже «Используется: …». Нечего сказать — строк нет,
  /// вход не становится выше. Близкий срок — тёплым, прошедший — красным.
  List<Widget> _lifeLines(Tk t, Access a) {
    final c = a.overdue ? t.crit : (a.dueSoon ? t.warn : t.ink3);
    final parts = <InlineSpan>[
      if (a.isSet && a.changed > 0) TextSpan(text: trs('life_changed', dmy(a.changed))),
      // У токена тот же срок читается «истекает» / «истёк».
      if (a.dueAt > 0)
        TextSpan(
            text: trs(a.isToken ? (a.overdue ? 'life_expired' : 'life_exp') : 'life_due', dmy(a.dueAt)),
            style: ui(t, fMeta, color: c, weight: a.dueSoon ? 600 : 400)),
      if (a.rotateDays > 0)
        TextSpan(text: trs('life_every', '${a.rotateDays} ${pluralKey(a.rotateDays, 'day2')}')),
    ];
    if (a.isToken && a.checkable && a.checkState == 'dead') {
      parts.insert(0, TextSpan(text: tr('tc_dead'), style: ui(t, fMeta, color: t.crit, weight: 600)));
    }
    return [
      if (parts.isNotEmpty)
        Text.rich(
          TextSpan(style: ui(t, fMeta, color: t.ink3), children: [
            for (final (i, p) in parts.indexed) ...[if (i > 0) const TextSpan(text: '  ·  '), p],
          ]),
          maxLines: 1, overflow: TextOverflow.ellipsis,
        ),
      if (a.usedIn.isNotEmpty)
        Tooltip(
          message: a.usedIn.join('\n'),
          child: Text(trs('life_used', a.usedIn.join('; ')),
              maxLines: 1, overflow: TextOverflow.ellipsis, style: ui(t, fMeta, color: t.ink3)),
        ),
    ];
  }

  /// Меню одного входа карточки: перенести в другую карточку, удалить.
  Future<void> _accMenu(BuildContext context, Access a, Offset at) async {
    final t = Theme.of(context).extension<Tk>()!;
    final r = widget.r;
    final overlay = Overlay.of(context).context.findRenderObject() as RenderBox;
    PopupMenuItem<String> mi(String v, String icon, String label, {bool danger = false}) =>
        PopupMenuItem<String>(
          value: v, height: 38,
          child: Row(children: [
            Ic(icon, 15, danger ? t.crit : t.ink2),
            const SizedBox(width: 10),
            Text(label, style: ui(t, 12.5, color: danger ? t.crit : t.ink)),
          ]),
        );
    final pick = await showMenu<String>(
      context: context,
      color: t.surf2,
      position: RelativeRect.fromRect(at & const Size(1, 1), Offset.zero & overlay.size),
      items: [
        mi('move', 'swap', tr('way_move')),
        // Единственный вход так не снять — это удаление записи целиком,
        // для него есть «Удалить» карточки.
        if (r.creds.length > 1) mi('drop', 'x', tr('way_drop'), danger: true),
      ],
    );
    if (!mounted || !context.mounted) return;
    switch (pick) {
      case 'move':
        await _moveAccess(context, a);
      case 'drop':
        await _dropAccess(context, a);
    }
  }

  /// Подпись входа в вопросах: логин и тип, а без логина — тип.
  String _accWords(Access a) {
    final k = tr('v2_k_${accKind(widget.r, a)}');
    return a.username.isEmpty ? k : '${a.username} · $k';
  }

  /// Да/нет перед необратимым. Возвращает true только на явное «да».
  Future<bool> _yes(BuildContext context, String title, String body, String ok,
      {bool danger = false}) async {
    final t = Theme.of(context).extension<Tk>()!;
    final r = await sheet<bool>(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(title, style: ui(t, 15, weight: 600)),
      const SizedBox(height: 6),
      Text(body, style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop(false)),
        const SizedBox(width: 8),
        Btn(ok, danger: danger, solid: !danger, sm: false, onTap: () => Navigator.of(context).pop(true)),
      ]),
    ]));
    return r == true;
  }

  /// «Перенести в…»: выбрать карточку, подтвердить, служба переносит вход
  /// вместе с паролем и 2FA (их ключ — id входа, от карточки не зависит).
  Future<void> _moveAccess(BuildContext context, Access a) async {
    final r = widget.r;
    final into = await _pickRecord(context, r.name);
    if (into == null || !context.mounted) return;
    final body = [
      tr('way_move_s'),
      if (r.creds.length == 1) tr('way_move_last'),
    ].join(' ');
    final ok = await _yes(context,
        tr('way_move_q').replaceAll('%a', _accWords(a)).replaceAll('%r', into), body, tr('way_move_go'));
    if (!ok || !context.mounted) return;
    final res = await widget.model.credMove(r.name, a.id, into);
    if (!context.mounted) return;
    toast(context, res['ok'] == true ? tr('way_moved').replaceAll('%r', into) : errFrom(res));
  }

  Future<void> _dropAccess(BuildContext context, Access a) async {
    final ok = await _yes(context, tr('way_drop_q').replaceAll('%a', _accWords(a)),
        tr('way_drop_s'), tr('delete'), danger: true);
    if (!ok || !context.mounted) return;
    final res = await widget.model.credDelete(widget.r.name, a.id);
    if (!context.mounted) return;
    toast(context, res['ok'] == true ? tr('deleted') : errFrom(res));
  }

  /// Выбор карточки, куда переносить: поиск и список, без прокрутки на
  /// весь Vault — показываем первые совпадения.
  Future<String?> _pickRecord(BuildContext context, String exclude) {
    final t = Theme.of(context).extension<Tk>()!;
    var q = '';
    return sheet<String>(context, StatefulBuilder(builder: (context, set) {
      final list = [
        for (final r in widget.model.records)
          if (r.name != exclude && !r.service && (q.trim().isEmpty || fuzzyHit(r.name, q.trim().toLowerCase()))) r
      ]..sort((a, b) => a.name.compareTo(b.name));
      return Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('way_move_pick'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 10),
        FindField(hint: tr('find_hint'), onChanged: (v) => set(() => q = v)),
        const SizedBox(height: 8),
        Flexible(
          child: ListView(shrinkWrap: true, children: [
            for (final r in list.take(40))
              InkWell(
                borderRadius: BorderRadius.circular(8),
                onTap: () => Navigator.of(context).pop(r.name),
                child: Padding(
                  padding: const EdgeInsets.symmetric(vertical: 5, horizontal: 2),
                  child: Row(children: [
                    Lead(kindIcon(recKinds(r).first)),
                    const SizedBox(width: 10),
                    Expanded(child: Text(r.name, maxLines: 1, overflow: TextOverflow.ellipsis,
                        style: ui(t, fBody))),
                  ]),
                ),
              ),
            if (list.isEmpty)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 10),
                child: Text(tr('nothing'), style: ui(t, 12.5, color: t.ink3)),
              ),
          ]),
        ),
        const SizedBox(height: 10),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop()),
        ]),
      ]);
    }));
  }

  /// «Ещё» карточки: редкое — добавить вход, автоввод, SSH-ключ, сделать
  /// устройством, выпустить ЭЦП, удалить.
  Future<void> _cardMenu(BuildContext context, Offset at) async {
    final t = Theme.of(context).extension<Tk>()!;
    final r = widget.r;
    final overlay = Overlay.of(context).context.findRenderObject() as RenderBox;
    PopupMenuItem<String> mi(String v, String icon, String label, {bool danger = false}) =>
        PopupMenuItem<String>(
          value: v, height: 38,
          child: Row(children: [
            Ic(icon, 15, danger ? t.crit : t.ink2),
            const SizedBox(width: 10),
            Text(label, style: ui(t, 12.5, color: danger ? t.crit : t.ink)),
          ]),
        );
    final pick = await showMenu<String>(
      context: context,
      color: t.surf2,
      position: RelativeRect.fromRect(at & const Size(1, 1), Offset.zero & overlay.size),
      items: [
        mi('add', 'plus', tr('way_add')),
        if (r.hasPass || r.creds.any((a) => a.hasPass)) mi('pw', 'rotate', tr('pw_t')),
        if (r.hasPass && Platform.isMacOS) mi('type', 'keyboard', tr('type_btn')),
        if (r.auth.contains('ssh')) mi('pub', 'doc', tr('ssh_pub_btn')),
        if (r.addr.trim().isNotEmpty && (r.category == 'srv' || r.auth.contains('ssh')))
          mi('manage', 'server', tr('srv_manage')),
        if (r.hasFile) mi('p12', 'doc', tr('ecp_issue')),
        mi('share', 'share', tr('sh_btn')),
        const PopupMenuDivider(),
        mi('delete', 'x', tr('delete'), danger: true),
      ],
    );
    if (!mounted || !context.mounted) return;
    switch (pick) {
      case 'add':
        openRecordForm(context, widget.model, edit: r, open: 'auth');
      case 'pw':
        pwChangeSheet(context, widget.model, r);
      case 'type':
        _autotype();
      case 'pub':
        _copySshPub();
      case 'manage':
        _manage(context);
      case 'p12':
        _issueP12();
      case 'share':
        _share(context);
      case 'delete':
        _delete(context);
    }
  }
}

/// .lb прототипа: вертикальная кнопка лаунчера.
class _Lb extends StatefulWidget {
  final String icon;
  final String label;
  final VoidCallback onTap;
  const _Lb(this.icon, this.label, this.onTap);

  @override
  State<_Lb> createState() => _LbState();
}

class _LbState extends State<_Lb> {
  bool _hover = false;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return MouseRegion(
      onEnter: (_) => setState(() => _hover = true),
      onExit: (_) => setState(() => _hover = false),
      child: GestureDetector(
        onTap: widget.onTap,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 180),
          curve: spring,
          // Размер задаёт ячейка сетки — плитка подстраивается.
          padding: uiDense >= 2
              ? const EdgeInsets.symmetric(
                  horizontal: chipPadH, vertical: chipPadV)
              : const EdgeInsets.fromLTRB(6, 7, 6, 6),
          transform: Matrix4.translationValues(0, _hover ? -2 : 0, 0)
            ..scaleByDouble(_hover ? 1.05 : 1.0, _hover ? 1.05 : 1.0, 1, 1),
          transformAlignment: Alignment.center,
          decoration: BoxDecoration(
            color: _hover
                ? t.accWash
                : uiDense >= 2
                    ? t.acc.withValues(alpha: .07)
                    : t.surf3.withValues(alpha: .84),
            borderRadius: BorderRadius.circular(
                uiDense >= 2 ? chipRadius : 10),
            border: Border.all(
                color: _hover
                    ? t.acc
                    : uiDense >= 2
                        ? t.accDim.withValues(alpha: .55)
                        : t.lineSoft),
            boxShadow: _hover
                ? [BoxShadow(color: t.acc.withValues(alpha: .22),
                    blurRadius: 14, offset: const Offset(0, 4))]
                : null,
          ),
          child: uiDense >= 2
              // Строкой: значок и подпись рядом. Двух строк текста здесь
              // уже не нужно — подписи короткие, а высота дороже.
              ? Row(mainAxisSize: MainAxisSize.min, children: [
                  Ic(widget.icon, chipIcon, _hover ? t.acc : t.accDim),
                  const SizedBox(width: 6),
                  Text(widget.label.replaceAll('\n', ' '),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: ui(t, chipFont, color: _hover ? t.acc : t.ink)),
                ])
              : Column(mainAxisSize: MainAxisSize.min,
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: [
                  Ic(widget.icon, uiDense >= 1 ? 16 : 18, _hover ? t.acc : t.ink2),
                  SizedBox(height: dens(5)),
                  SizedBox(
                    width: 74,
                    child: Text(widget.label,
                        textAlign: TextAlign.center,
                        // На средней ступени подпись в одну строку: там
                        // и сжимаем — не полями, а тем, что подписи наши
                        // короткие и второй строки не просят.
                        maxLines: uiDense >= 1 ? 1 : 2,
                        overflow: TextOverflow.ellipsis,
                        style: ui(t, 10.5,
                            color: _hover ? t.ink : t.ink3, height: 1.15)),
                  ),
                ]),
        ),
      ),
    );
  }
}

/// Адрес записи строкой, которая САМА открывает.
///
/// Прежде адрес показывался трижды: в шапке карточки, отдельной строкой и
/// ещё плиткой «Браузер» в разделе «Открыть» — три места про одно и то
/// же, и около сотни точек высоты на них. Теперь строка и есть кнопка, а
/// заголовок с плиткой убраны. У записи, которую браузером не открывают
/// (сервер, сеть), строка остаётся просто строкой: обещать нажатие там,
/// где ничего не произойдёт, нельзя.
class _AddrRow extends StatefulWidget {
  final String addr;
  final bool web;
  final VoidCallback onOpen;
  const _AddrRow({required this.addr, required this.web, required this.onOpen});

  @override
  State<_AddrRow> createState() => _AddrRowState();
}

class _AddrRowState extends State<_AddrRow> {
  bool _hover = false;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final on = widget.web && _hover;
    final row = Row(children: [
      Icon(Icons.link, size: 13, color: on ? t.acc : t.ink3),
      const SizedBox(width: 6),
      Expanded(
        child: Text(widget.addr,
            style: mono(t, 12.5, color: on ? t.acc : t.ink2),
            overflow: TextOverflow.ellipsis),
      ),
      // Слово, а не только курсор-рука: значок с подсказкой человек не
      // читает, а нажатие вслепую по адресу — не то, что предлагают.
      if (widget.web) ...[
        const SizedBox(width: 8),
        Text(tr('open'),
            style: ui(t, 11.5, weight: 600, color: on ? t.acc : t.ink3)),
      ],
    ]);
    if (!widget.web) return row;
    return MouseRegion(
      cursor: SystemMouseCursors.click,
      onEnter: (_) => setState(() => _hover = true),
      onExit: (_) => setState(() => _hover = false),
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: widget.onOpen,
        child: row,
      ),
    );
  }
}

/// Шапка открытой группы «по общему адресу»: назад, адрес, сколько записей.
class _HostHead extends StatelessWidget {
  final String host;
  final int recs;
  final VoidCallback onBack;
  const _HostHead({required this.host, required this.recs, required this.onBack});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      MouseRegion(
        cursor: SystemMouseCursors.click,
        child: GestureDetector(
          onTap: onBack,
          child: Row(mainAxisSize: MainAxisSize.min, children: [
            RotatedBox(quarterTurns: 2, child: Ic('chev', kIcMeta, t.acc)),
            const SizedBox(width: 6),
            Text(tr('v2_back'), style: ui(t, fBody, color: t.acc)),
          ]),
        ),
      ),
      const SizedBox(height: 8),
      Row(children: [
        const Lead('router', on: true),
        const SizedBox(width: 11),
        Expanded(
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(host, maxLines: 1, overflow: TextOverflow.ellipsis, style: mono(t, 18, color: t.ink)),
            Text('${tr('v2_group_host')} · $recs ${recWord(recs)}', style: ui(t, fMeta, color: t.ink3)),
          ]),
        ),
      ]),
    ]);
  }
}

/// Плитка группы на главном: адрес и сколько записей. Ширина — как у
/// плиток избранного, чтобы ряды стояли одной сеткой.
class _GroupTile extends StatefulWidget {
  final String host;
  final int count;
  final VoidCallback onTap;
  const _GroupTile({required this.host, required this.count, required this.onTap});
  @override
  State<_GroupTile> createState() => _GroupTileState();
}

class _GroupTileState extends State<_GroupTile> {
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
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 160),
          width: 150,
          padding: const EdgeInsets.fromLTRB(11, 10, 11, 10),
          decoration: glassDeco(t, hover: _hover),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Row(children: [
              Ic('router', chipIcon, t.ink3),
              const SizedBox(width: 7),
              Expanded(child: Text(widget.host, maxLines: 1, overflow: TextOverflow.ellipsis,
                  style: mono(t, fBody, color: t.ink))),
            ]),
            const SizedBox(height: 5),
            Text('${widget.count} ${recWord(widget.count)}', style: ui(t, fMeta, color: t.ink3)),
          ]),
        ),
      ),
    );
  }
}

/// Адрес для строки списка: без схемы и пути — «mail.example.org»,
/// «10.0.0.1:8443». Строка — чтобы узнать, куда вход, а не ссылка.
String shortHost(String addr) {
  var h = addr.trim().replaceFirst(RegExp(r'^[a-zA-Z][a-zA-Z0-9+.-]*://'), '');
  final slash = h.indexOf('/');
  if (slash >= 0) h = h.substring(0, slash);
  return h;
}
