// Плейбуки: библиотека плейбуков Ansible, устроенная как секреты — та же
// строка, раскрытие, действия внутри карточки. Переменные плейбука
// берутся из Vault (демон разрешает их сам, секреты в Dart не заходят).
// Сухой прогон ничего не меняет; применение подтверждается отдельно.
import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../platform.dart' as plat;
import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import '../theme.dart';
import '../widgets/pin_pad.dart';
import '../widgets/ui.dart';
import 'ai_claude.dart';

class PlaybooksPane extends StatefulWidget {
  final AppModel model;
  final AppSettings settings;
  final bool compact;
  const PlaybooksPane(
      {super.key, required this.model, required this.settings, required this.compact});

  @override
  State<PlaybooksPane> createState() => _PlaybooksPaneState();
}

class _PlaybooksPaneState extends State<PlaybooksPane> {
  List<Map<String, dynamic>>? _items;
  String? _error;
  List<String> _added = const [];
  List<String> _updated = const [];
  List<String> _outdated = const [];
  /// Сообщение «обновили» гасится крестиком: оно про уже случившееся.
  bool _noticeHidden = false;
  /// Раскрытый плейбук занимает ВСЮ панель — со своей прокруткой.
  /// Какой раскрыт — помнит модель: смена вкладки его не теряет.
  String? get _openId => widget.model.pbOpenId;

  /// Шаг подтверждения при живом родителе. Родителя нет — показываем
  /// как обычный плейбук: прятать сироту значило бы потерять её совсем.
  bool _isFollowUp(String id) =>
      id.endsWith('-confirm') &&
      (_items ?? const []).any(
          (x) => x['id'] == id.substring(0, id.length - '-confirm'.length));

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final r = await widget.model.playbooks();
    if (!mounted) return;
    setState(() {
      if (r['ok'] == true) {
        _items = (r['playbooks'] as List? ?? const []).cast<Map<String, dynamic>>();
        // added/updated демон сообщает ровно один раз — после выхода
        // новой версии; при повторном заходе списки пустые.
        final added = (r['added'] as List? ?? const []).cast<String>();
        final updated = (r['updated'] as List? ?? const []).cast<String>();
        if (added.isNotEmpty || updated.isNotEmpty) {
          _added = added;
          _updated = updated;
          _noticeHidden = false;
        }
        _outdated = (r['edited'] as List? ?? const []).cast<String>();
        _error = null;
      } else {
        _error = errOf(r);
      }
    });
  }

  /// Новый плейбук: id латиницей, имя, описание — и шаблонный YAML,
  /// который дальше правится в «Исходнике».
  Future<void> _create() async {
    final t = Theme.of(context).extension<Tk>()!;
    final idc = TextEditingController();
    final namec = TextEditingController();
    final descc = TextEditingController();
    InputDecoration deco(String hint) => InputDecoration(
          hintText: hint, hintStyle: ui(t, 12.5, color: t.ink3),
          isDense: true, filled: true, fillColor: t.surf,
          contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
          enabledBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9),
              borderSide: BorderSide(color: t.line)),
          focusedBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9),
              borderSide: BorderSide(color: t.acc)),
        );
    final ok = await sheet<bool>(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('pb_add_t'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 12),
      Text(tr('pb_add_id').toUpperCase(), style: lbl(t)),
      const SizedBox(height: 5),
      TextField(controller: idc, style: mono(t, 12.5), cursorColor: t.acc,
          decoration: deco('my-playbook')),
      const SizedBox(height: 10),
      Text(tr('pb_add_name').toUpperCase(), style: lbl(t)),
      const SizedBox(height: 5),
      TextField(controller: namec, style: ui(t, 12.5), cursorColor: t.acc,
          decoration: deco('')),
      const SizedBox(height: 10),
      Text(tr('pb_add_desc').toUpperCase(), style: lbl(t)),
      const SizedBox(height: 5),
      TextField(controller: descc, style: ui(t, 12.5), cursorColor: t.acc,
          decoration: deco('')),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false,
            onTap: () => Navigator.of(context).pop(false)),
        const SizedBox(width: 8),
        Btn(tr('add'), solid: true, sm: false,
            onTap: () => Navigator.of(context).pop(true)),
      ]),
    ]));
    if (ok != true || !mounted) return;
    final id = idc.text.trim();
    // Пустой и занятый идентификатор прежде просто выходили из
    // обработчика: человек заполнял имя с описанием, жал «Добавить» и не
    // происходило НИЧЕГО. А занятый вдобавок ушёл бы в службу и переписал
    // существующий плейбук — save по тому же id пишет поверх.
    if (id.isEmpty) {
      toast(context, tr('pb_need_id'));
      return;
    }
    if ((_items ?? const []).any((p) => p['id'] == id)) {
      toast(context, tr('pb_id_taken'));
      return;
    }
    final r = await widget.model.playbookSave(id,
        yaml: '# ${namec.text.trim()}\n---\n- hosts: all\n  become: true\n'
            '  tasks:\n    - name: Пример\n      debug:\n        msg: "привет"\n',
        meta: {
          'name': namec.text.trim().isEmpty ? id : namec.text.trim(),
          'desc': descc.text.trim(),
          'tag': 'infra', 'schedule': 'manual',
          'targets': [], 'vars': {}, 'params': [],
        });
    if (!mounted) return;
    if (r['ok'] == true) {
      widget.model.pbOpenId = id;
      await _load();
    } else {
      toast(context, errOf(r));
    }
  }

  /// Импорт: системный выбор файла .yml; если рядом лежит
  /// одноимённый .meta.json — приезжает и он.
  Future<void> _import() async {
    final path = await plat.pickFile(tr('pb_pick'), exts: ['yml', 'yaml']);
    if (path == null || path.isEmpty) return;
    final f = File(path);
    final base = path.split('/').last;
    if (!base.endsWith('.yml') && !base.endsWith('.yaml')) {
      if (mounted) toast(context, tr('pb_bad_file'));
      return;
    }
    final id = base
        .replaceAll(RegExp(r'\.(yml|yaml)$'), '')
        .replaceAll(RegExp(r'[^A-Za-z0-9_-]'), '-');
    final yaml = await f.readAsString();
    Map<String, dynamic>? meta;
    final metaFile = File(path.replaceAll(RegExp(r'\.(yml|yaml)$'), '.meta.json'));
    if (metaFile.existsSync()) {
      try {
        meta = (jsonDecode(await metaFile.readAsString()) as Map).cast();
      } catch (_) {/* мета битая — везём только YAML */}
    }
    // Тот же id уже есть — save пишет ПОВЕРХ (та же защита стоит в
    // _create; у импорта её не было, и firewall.yml из чужой папки
    // затирал свой firewall молча — ревизия).
    if ((_items ?? const []).any((p) => p['id'] == id)) {
      if (!mounted) return;
      final go = await sheet<bool>(context, Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text('${tr('pb_imp_over_t')} · $id', style: ui(Theme.of(context).extension<Tk>()!, 15, weight: 600)),
        const SizedBox(height: 7),
        Text(tr('pb_imp_over_s'), style: ui(Theme.of(context).extension<Tk>()!, 12.5)),
        const SizedBox(height: 14),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('cancel'), quiet: true, sm: false,
              onTap: () => Navigator.of(context).pop(false)),
          const SizedBox(width: 8),
          Btn(tr('pb_imp_over_go'), solid: true, sm: false,
              onTap: () => Navigator.of(context).pop(true)),
        ]),
      ]));
      if (go != true || !mounted) return;
    }
    final r = await widget.model.playbookSave(id,
        yaml: yaml, meta: meta ?? {'name': id, 'tag': 'infra',
          'schedule': 'manual', 'targets': [], 'vars': {}, 'params': []});
    if (!mounted) return;
    if (r['ok'] == true) {
      toast(context, '${tr('pb_imported')} · $id');
      await _load();
    } else {
      toast(context, errOf(r));
    }
  }

  /// Взять нашу версию плейбука: прежний файл демон кладёт рядом .bak.
  Future<void> _takeBuiltin(String id) async {
    final r = await widget.model.playbookTakeBuiltin(id);
    if (!mounted) return;
    if (r['ok'] == true) {
      toast(context, '$id · ${tr('pb_upd_taken')}');
      await _load();
    } else {
      toast(context, errOf(r));
    }
  }

  Future<void> _takeAll() async {
    for (final id in List<String>.from(_outdated)) {
      final r = await widget.model.playbookTakeBuiltin(id);
      if (!mounted) return;
      if (r['ok'] != true) {
        toast(context, '$id · ${errOf(r)}');
        break;
      }
    }
    if (mounted) await _load();
  }

  String _tagFilter = '';

  /// Теги, встречающиеся в библиотеке, — по алфавиту.
  List<String> _tags() {
    final s = <String>{};
    for (final it in _items ?? const []) {
      final tag = ((it['meta'] as Map?)?['tag'] as String?) ?? '';
      if (tag.isNotEmpty) s.add(tag);
    }
    final out = s.toList()..sort();
    return out;
  }

  Widget _tagChip(Tk t, String value, String label) {
    final on = _tagFilter == value;
    return GestureDetector(
      onTap: () => setState(() => _tagFilter = value),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
        decoration: BoxDecoration(
          color: on ? t.accWash : t.surf3.withValues(alpha: .55),
          borderRadius: BorderRadius.circular(999),
          border: Border.all(color: on ? t.accDim : t.lineSoft),
        ),
        child: Text(label, style: ui(t, 11.5, color: on ? t.acc : t.ink2)),
      ),
    );
  }

  Widget _doneNotice(Tk t) {
    final n = _updated.length + _added.length;
    final what = _updated.isEmpty ? tr('pb_upd_added') : tr('pb_upd_done');
    return Container(
      margin: const EdgeInsets.only(bottom: 10),
      padding: const EdgeInsets.fromLTRB(12, 10, 8, 10),
      decoration: BoxDecoration(
        color: t.ok.withValues(alpha: .08),
        borderRadius: BorderRadius.circular(11),
        border: Border.all(color: t.ok.withValues(alpha: .3)),
      ),
      child: Row(children: [
        Ic('check', 14, t.ok),
        const SizedBox(width: 9),
        Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('$what · $n', style: ui(t, 12.5, weight: 600)),
          const SizedBox(height: 2),
          Text([..._updated, ..._added].join(', '), style: ui(t, 11.5, color: t.ink3)),
        ])),
        GestureDetector(
          onTap: () => setState(() => _noticeHidden = true),
          child: Padding(padding: const EdgeInsets.all(6), child: Ic('x', 12, t.ink3)),
        ),
      ]),
    );
  }

  Widget _editedNotice(Tk t) => Container(
        margin: const EdgeInsets.only(bottom: 10),
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color: t.warn.withValues(alpha: .08),
          borderRadius: BorderRadius.circular(11),
          border: Border.all(color: t.warn.withValues(alpha: .35)),
        ),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Row(children: [
            Ic('diff', 14, t.warn),
            const SizedBox(width: 9),
            Expanded(child: Text('${tr('pb_upd_t')} · ${_outdated.join(', ')}',
                style: ui(t, 12.5, weight: 600))),
          ]),
          const SizedBox(height: 6),
          Text(tr('pb_upd_s'), style: ui(t, 11.5, color: t.ink2)),
          const SizedBox(height: 9),
          Row(children: [
            // Кнопка называет, ЧЕЙ диф покажет: рядом «Обновить все», и без
        // имени человек смотрел один файл, а обновлял все (ревизия).
        Btn('${tr('pb_upd_diff')} · ${_outdated.first}',
            onTap: () => _diffSheet(_outdated.first)),
            const SizedBox(width: 7),
            Btn(tr('pb_upd_take_all'), solid: true, onTap: _takeAll),
          ]),
        ]),
      );

  /// Отличия нашей версии от файла на диске — глазами, до нажатия.
  Future<void> _diffSheet(String id) =>
      showPbDiff(context, widget.model, id, onTake: () => _takeBuiltin(id));

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final compact = widget.compact;

    // Режим развёртки: один плейбук на всю панель.
    if (_openId != null && _items != null) {
      final it = _items!.where((x) => x['id'] == _openId).firstOrNull;
      if (it != null) {
        return _PbDetail(
          key: ValueKey(_openId),
          model: widget.model,
          settings: widget.settings,
          item: it,
          follow: _items!.where((x) => x['id'] == '$_openId-confirm').firstOrNull,
          compact: compact,
          onChanged: _load,
          onBack: () => setState(() => widget.model.pbOpenId = null),
        );
      }
    }

    return ListView(
      padding: EdgeInsets.fromLTRB(compact ? 13 : 18, 18, compact ? 13 : 18, 26),
      children: [
        Row(crossAxisAlignment: CrossAxisAlignment.end, children: [
          Text(tr('tab_play'), style: ui(t, compact ? 15 : 18, weight: 600)),
          if (!compact) ...[
            const SizedBox(width: 11),
            // Expanded, а не Flexible рядом со Spacer: те делили свободную
            // ширину поровну, и пояснение обрывалось многоточием, держа
            // рядом пустоту той же ширины.
            Expanded(
                child: Padding(
                  padding: const EdgeInsets.only(bottom: 2),
                  child: Text(tr('pb_sub'), style: ui(t, 12.5, color: t.ink3),
                      overflow: TextOverflow.ellipsis),
                ),
              ),
            const SizedBox(width: 11),
          ] else
            const Spacer(),
          Btn(tr('pb_import'), onTap: _import),
          const SizedBox(width: 7),
          Btn(tr('add'), solid: true, icon: 'plus', onTap: _create),
        ]),
        const SizedBox(height: 14),
        // Фильтр по тегам — появляется, когда тегов больше одного.
        if (_items != null && _tags().length > 1) ...[
          Wrap(spacing: 6, runSpacing: 6, children: [
            _tagChip(t, '', tr('pb_tag_all')),
            for (final tag in _tags()) _tagChip(t, tag, tag),
          ]),
          const SizedBox(height: 12),
        ],
        // Что случилось с библиотекой при выходе новой версии: сперва
        // «сделано», потом «требует вашего слова».
        if (!_noticeHidden && (_updated.isNotEmpty || _added.isNotEmpty))
          _doneNotice(t),
        if (_outdated.isNotEmpty) _editedNotice(t),
        if (_error != null)
          Text(_error!, style: ui(t, 12.5, color: t.crit))
        else if (_items == null)
          Center(child: Padding(
            padding: const EdgeInsets.all(30),
            child: SizedBox(width: 18, height: 18,
                child: CircularProgressIndicator(strokeWidth: 2, color: t.acc)),
          ))
        else if (_items!.isEmpty)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 30),
            child: Center(child: Text(tr('pb_none'), style: ui(t, 12.5, color: t.ink3))),
          )
        else
          for (final it in _items!.where((x) =>
              (_tagFilter.isEmpty ||
                  ((x['meta'] as Map?)?['tag'] ?? '') == _tagFilter) &&
              !_isFollowUp(x['id'] as String)))
            _PbRow(
              item: it,
              busy: widget.model.pbBusy[it['id']] == true,
              onTap: () =>
                  setState(() => widget.model.pbOpenId = it['id'] as String),
            ),
      ],
    );
  }
}

/// Свёрнутая строка списка: статус, имя, стрелка. Вся логика — в развёртке.
///
class _PbRow extends StatelessWidget {
  final Map<String, dynamic> item;
  final bool busy;
  final VoidCallback onTap;
  const _PbRow({required this.item, required this.busy, required this.onTap});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final meta = (item['meta'] as Map?)?.cast<String, dynamic>() ?? {};
    final (icon, color, label) = pbState(t, item);
    return GestureDetector(
      behavior: HitTestBehavior.opaque,
      onTap: onTap,
      child: Container(
        margin: const EdgeInsets.only(bottom: 8),
        padding: const EdgeInsets.all(13),
        decoration: BoxDecoration(
          color: t.surf2.withValues(alpha: .46),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: t.lineSoft),
        ),
        child: Row(children: [
          Container(width: 32, height: 32,
              decoration: BoxDecoration(
                color: color.withValues(alpha: .13),
                borderRadius: BorderRadius.circular(9),
                border: Border.all(color: color.withValues(alpha: .4)),
              ),
              // 18, а не 15: коробка тут 32, и значок занимал меньше
              // половины — вместе с волосяной линией это и читалось как
              // пустой квадрат.
              child: Center(child: Ic(icon, 18, color))),
          const SizedBox(width: 11),
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start,
              children: [
            Text(meta['name'] as String? ?? item['id'] as String,
                style: ui(t, 12.5, weight: 600)),
            const SizedBox(height: 2),
            Text(
                item['outdated'] == true ? '$label · ${tr('pb_outdated')}' : label,
                style: ui(t, 11.5,
                    color: item['outdated'] == true ? t.warn : color)),
          ])),
          if (busy) ...[
            SizedBox(width: 14, height: 14,
                child: CircularProgressIndicator(strokeWidth: 2, color: t.acc)),
            const SizedBox(width: 9),
          ],
          Ic('chev', 14, t.ink3),
        ]),
      ),
    );
  }
}

/// Статус плейбука: (иконка, цвет, подпись) — одинаково в строке и развёртке.
(String, Color, String) pbState(Tk t, Map<String, dynamic> item) {
  if (item['applied'] != true) return ('dash', t.ink2, tr('pb_never'));
  final drift = item['drift'];
  if (drift is Map) {
    final n = (drift['changed'] as num?)?.toInt() ?? 0;
    final un = (drift['unreachable'] as num?)?.toInt() ?? 0;
    return ('diff', t.warn,
        un > 0 && n == 0 ? tr('pb_drift_unreach') : trs('pb_drift_st', '$n'));
  }
  // «В порядке» без имени сервера не отвечает на главный вопрос: где
  // именно порядок. Берём хосты последнего удачного применения.
  final hosts = (item['hosts'] as List? ?? const []).join(', ');
  final where = hosts.isEmpty ? '' : ' · $hosts';
  if (item['due'] == true) return ('diff', t.warn, '${tr('pb_due')}$where');
  return ('check', t.ok, '${tr('pb_ok')}$where');
}

class _PbDetail extends StatefulWidget {
  final AppModel model;
  final AppSettings settings;
  final Map<String, dynamic> item;
  /// Шаг подтверждения этой же работы («…-confirm»), если он есть.
  /// Своей карточки в списке не имеет — живёт вторым шагом здесь.
  final Map<String, dynamic>? follow;
  final bool compact;
  final VoidCallback onChanged;
  final VoidCallback onBack;
  const _PbDetail(
      {super.key, required this.model, required this.settings,
      required this.item, this.follow, required this.compact,
      required this.onChanged, required this.onBack});

  @override
  State<_PbDetail> createState() => _PbDetailState();
}

class _PbDetailState extends State<_PbDetail> {
  // Ход прогона живёт в модели: уход со вкладки его не теряет,
  // а завершение прогона доедет до интерфейса через notifyListeners.
  bool get _busy => widget.model.pbBusy[id] == true;
  String? get _tail => widget.model.pbTail[id];
  bool? get _tailOk => widget.model.pbTailOk[id];

  String get id => widget.item['id'] as String;
  Map<String, dynamic> get meta =>
      (widget.item['meta'] as Map?)?.cast<String, dynamic>() ?? {};
  List<Map<String, dynamic>> get targets =>
      ((meta['targets'] as List?) ?? const []).cast<Map<String, dynamic>>();

  List<Map<String, dynamic>> get _params =>
      ((meta['params'] as List?) ?? const []).cast<Map<String, dynamic>>();

  /// [runId] — гоним ШАГ ПОДТВЕРЖДЕНИЯ, а не сам плейбук. У него своих
  /// параметров нет и спрашивать нечего: всё, что нужно, уже спросили на
  /// первом шаге. Цели он наследует — свои у него быть не должны, иначе
  /// автооткат снимется не на том сервере.
  Future<void> _run(bool check, {String? runId}) async {
    if (runId != null) {
      final f = widget.follow;
      if (f == null) return;
      final fm = Map<String, dynamic>.from(
          (f['meta'] as Map?)?.cast<String, dynamic>() ?? {});
      if (((fm['targets'] as List?) ?? const []).isEmpty) {
        fm['targets'] = targets;
        await widget.model.playbookSave(runId, meta: fm);
      }
      await _fire(check, runId, const {}, const {});
      return;
    }
    return _runMain(check);
  }

  Future<void> _runMain(bool check) async {
    // Нет устройств — некуда идти, и узнать это можно ЗДЕСЬ, а не по
    // ошибке из службы. Соседний вход (удалённый вход) так и делает;
    // главный путь запуска почему-то отправлял человека за ответом к
    // службе и показывал её отказ в окне вывода.
    if (targets.isEmpty) {
      // Раньше тут была всплывашка «целей нет — добавьте устройства», и
      // на ней путь заканчивался: куда идти добавлять, она не говорила,
      // а раздел «Цели» лежит ниже по развёрнутой карточке. Человек жал
      // «Применить» и оставался ни с чем — все 16 плейбуков так и
      // стояли ни разу не запущенными.
      //
      // Спрашиваем здесь же и ВЫБОРОМ, а не «добавить все скопом»:
      // смена порта SSH, разъехавшаяся разом по всем серверам, — это не
      // удобство, а авария.
      if (!await _pickTargets()) return;
      if (!mounted || targets.isEmpty) return;
    }
    var extra = const <String, String>{};
    var extraRecords = const <String, String>{};
    if (!check) {
      // Мастер прогона: параметры собираются перед применением; его
      // кнопка «Применить» и есть подтверждение. Без параметров —
      // прежний простой вопрос.
      if (_params.isNotEmpty) {
        final res = await _paramsWizard();
        if (res == null) return;
        (extra, extraRecords) = res;
      } else {
        final t = Theme.of(context).extension<Tk>()!;
        final go = await sheet<bool>(context, Column(mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Text(tr('pb_apply_confirm'), style: ui(t, 15, weight: 600)),
          const SizedBox(height: 8),
          Text(tr('pb_apply_warn'), style: ui(t, 12.5, color: t.ink2)),
          const SizedBox(height: 14),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('cancel'), quiet: true, sm: false,
                onTap: () => Navigator.of(context).pop(false)),
            const SizedBox(width: 8),
            Btn(tr('pb_apply'), solid: true, sm: false,
                onTap: () => Navigator.of(context).pop(true)),
          ]),
        ]));
        if (go != true) return;
      }
    }
    await _fire(check, id, extra, extraRecords);
  }

  /// Сам прогон: одинаков и для плейбука, и для его шага подтверждения.
  Future<void> _fire(bool check, String rid, Map<String, String> extra,
      Map<String, String> extraRecords) async {
    final m = widget.model;
    m.pbBusy[rid] = true;
    m.pbTail.remove(rid);
    m.pbNotify();
    var r = await m.playbookRun(rid,
        check: check, extra: extra, extraRecords: extraRecords);
    // Критичные переменные требуют PIN (и касания) — спрашиваем нумпадом.
    if (r['need'] == 'pin' && mounted) {
      final d = await askPin(context, tr('pb_pin_t'), tr('pb_pin_s'));
      if (d == null) {
        m.pbBusy[rid] = false;
        m.pbNotify();
        return;
      }
      r = await m.playbookRun(rid,
          check: check, extra: extra, extraRecords: extraRecords, digits: d);
    }
    m.pbBusy[rid] = false;
    if (r['ok'] == true) {
      m.pbTail[rid] = r['tail'] as String? ?? '';
      m.pbTailOk[rid] = r['run_ok'] == true;
    } else {
      m.pbTail[rid] = errOf(r);
      m.pbTailOk[rid] = false;
    }
    m.pbNotify();
    widget.onChanged();
  }

  /// Спросить, на каких серверах применять, и запомнить ответ.
  ///
  /// Возвращает `false`, если человек отказался или выбирать не из чего.
  Future<bool> _pickTargets() async {
    final t = Theme.of(context).extension<Tk>()!;
    final all = [
      for (final x in widget.settings.servers)
        if (x['hidden'] != true && (x['host'] as String?)?.isNotEmpty == true)
          {
            'host': x['host'],
            'user': x['user'] ?? 'root',
            'port': (x['port'] as num?)?.toInt() ?? 22,
          },
    ];
    if (all.isEmpty) {
      await sheet(context, Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('pb_pick_t'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 8),
        Text(tr('pb_pick_empty'), style: ui(t, 12.5, color: t.ink2)),
        const SizedBox(height: 14),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
        ]),
      ]));
      return false;
    }
    final on = <String>{};
    final chosen = await sheet<List<Map<String, dynamic>>>(context,
        StatefulBuilder(builder: (context, refresh) {
      String key(Map<String, dynamic> x) => '${x['user']}@${x['host']}:${x['port']}';
      return Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('pb_pick_t'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 6),
        Text(tr('pb_pick_s'), style: ui(t, 12.5, color: t.ink2)),
        const SizedBox(height: 10),
        Align(
          alignment: Alignment.centerLeft,
          child: Btn(on.length == all.length ? tr('pb_pick_clear') : tr('pb_pick_all'),
              quiet: true,
              onTap: () => refresh(() {
                    if (on.length == all.length) {
                      on.clear();
                    } else {
                      on.addAll(all.map(key));
                    }
                  })),
        ),
        const SizedBox(height: 8),
        ConstrainedBox(
          constraints: const BoxConstraints(maxHeight: 260),
          child: SingleChildScrollView(
            child: Column(children: [
              for (final srv in all)
                GestureDetector(
                  behavior: HitTestBehavior.opaque,
                  onTap: () => refresh(() =>
                      on.contains(key(srv)) ? on.remove(key(srv)) : on.add(key(srv))),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(vertical: 6),
                    child: Row(children: [
                      Container(
                        width: 18, height: 18,
                        decoration: BoxDecoration(
                          color: on.contains(key(srv)) ? t.acc : Colors.transparent,
                          borderRadius: BorderRadius.circular(5),
                          border: Border.all(
                              color: on.contains(key(srv)) ? t.acc : t.line),
                        ),
                        child: on.contains(key(srv))
                            ? Center(child: Ic('check', 12, t.onAcc))
                            : null,
                      ),
                      const SizedBox(width: 9),
                      Expanded(child: Text(key(srv), style: mono(t, 12.5))),
                    ]),
                  ),
                ),
            ]),
          ),
        ),
        const SizedBox(height: 12),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('cancel'), quiet: true, sm: false,
              onTap: () => Navigator.of(context).pop()),
          const SizedBox(width: 8),
          Btn('${tr('pb_pick_go')}${on.isEmpty ? '' : ' (${on.length})'}',
              solid: true, sm: false,
              onTap: on.isEmpty
                  ? null
                  : () => Navigator.of(context)
                      .pop([for (final s in all) if (on.contains(key(s))) s])),
        ]),
      ]);
    }));
    if (chosen == null || chosen.isEmpty) return false;
    final m = Map<String, dynamic>.from(meta);
    m['targets'] = chosen;
    await _saveMeta(m);
    // Те же серверы — и шагу подтверждения. Разные цели у шагов цепочки
    // это не гибкость: подтверждение снимает автооткат, и снятый не на
    // том сервере он оставит второй с откатом, который вот-вот сработает.
    final f = widget.follow;
    if (f != null) {
      final fm = Map<String, dynamic>.from(
          (f['meta'] as Map?)?.cast<String, dynamic>() ?? {});
      fm['targets'] = chosen;
      await widget.model.playbookSave(f['id'] as String, meta: fm);
    }
    widget.onChanged();
    return true;
  }

  /// Мастер прогона: choice — чипами, text — полем, secret — «демон
  /// сгенерирует и сохранит в секреты», claude_token — статус записи
  /// плюс кнопки авторизации. Возвращает (plain-ответы, ответы-записи).
  Future<(Map<String, String>, Map<String, String>)?> _paramsWizard() async {
    final t = Theme.of(context).extension<Tk>()!;
    final params = _params;
    final host = targets.isNotEmpty ? targets.first['host'] as String : 'server';
    final choices = <String, String>{};
    final texts = <String, TextEditingController>{};
    final secretOn = <String, bool>{};
    for (final p in params) {
      final v = p['var'] as String;
      switch (p['type']) {
        case 'choice':
          choices[v] = (p['default'] as String?) ?? '';
        case 'text':
          texts[v] = TextEditingController(text: (p['default'] as String?) ?? '');
        case 'secret':
          secretOn[v] = true;
      }
    }

    InputDecoration deco() => InputDecoration(
          isDense: true, filled: true, fillColor: t.surf,
          contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
          enabledBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9),
              borderSide: BorderSide(color: t.line)),
          focusedBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9),
              borderSide: BorderSide(color: t.acc)),
        );

    final res = await sheet<(Map<String, String>, Map<String, String>)>(
      context,
      StatefulBuilder(builder: (context, refresh) {
        return SingleChildScrollView(
          child: Column(mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text('${meta['name'] ?? id} · $host', style: ui(t, 15, weight: 600)),
            const SizedBox(height: 6),
            Text(tr('pb_apply_warn'), style: ui(t, 12.5, color: t.ink3)),
            const SizedBox(height: 12),
            for (final p in params) ...[
              Text((p['label'] as String? ?? p['var'] as String),
                  style: ui(t, 12.5, color: t.ink2)),
              const SizedBox(height: 6),
              switch (p['type']) {
                'choice' => Wrap(spacing: 5, runSpacing: 5, children: [
                    for (final o in (p['options'] as List? ?? const []))
                      GestureDetector(
                        onTap: () =>
                            refresh(() => choices[p['var'] as String] = o),
                        child: Container(
                          padding: const EdgeInsets.symmetric(
                              horizontal: 9, vertical: 4),
                          decoration: BoxDecoration(
                            color: choices[p['var']] == o
                                ? t.accWash : t.surf3.withValues(alpha: .6),
                            borderRadius: BorderRadius.circular(7),
                            border: Border.all(
                                color: choices[p['var']] == o ? t.acc : t.lineSoft),
                          ),
                          child: Text(o as String,
                              style: ui(t, 11.5,
                                  weight: choices[p['var']] == o ? 600 : 400,
                                  color: choices[p['var']] == o ? t.acc : t.ink2)),
                        ),
                      ),
                  ]),
                'text' => TextField(
                    controller: texts[p['var']],
                    style: mono(t, 12.5), cursorColor: t.acc,
                    decoration: deco()),
                'secret' => Row(children: [
                    Expanded(
                        child: Text(tr('pb_gen_hint'),
                            style: ui(t, 11.5, color: t.ink3))),
                    Sw(secretOn[p['var']] ?? true,
                        (v) => refresh(() => secretOn[p['var'] as String] = v)),
                  ]),
                'claude_token' => _claudeTokenRow(t, refresh, p),
                _ => const SizedBox.shrink(),
              },
              const SizedBox(height: 12),
            ],
            Row(mainAxisAlignment: MainAxisAlignment.end, children: [
              Btn(tr('cancel'), quiet: true, sm: false,
                  onTap: () => Navigator.of(context).pop()),
              const SizedBox(width: 8),
              Btn(tr('pb_apply'), solid: true, sm: false, onTap: () async {
                final extra = <String, String>{};
                final recs = <String, String>{};
                for (final p in params) {
                  final v = p['var'] as String;
                  switch (p['type']) {
                    case 'choice':
                      if ((choices[v] ?? '').isNotEmpty) extra[v] = choices[v]!;
                    case 'text':
                      final val = texts[v]!.text.trim();
                      if (val.isNotEmpty) extra[v] = val;
                    case 'secret':
                      if (secretOn[v] != true) break;
                      // Имя записи: пользователь@хост. Демон генерирует
                      // секрет сам — в Dart он не заходит.
                      final user = texts['admin_user']?.text.trim() ?? '';
                      if (user.isEmpty) break;
                      final recName = '$user@$host';
                      if (!widget.model.records.any((r) => r.name == recName)) {
                        final res = await widget.model.generateRecord(VaultRecord(
                            recName, 'srv', 'norm', user, 'infra',
                            const ['pass'], tr('pb_gen_desc')));
                        if (res['ok'] != true) {
                          if (context.mounted) {
                            toast(context,
                                errOf(res));
                          }
                          return;
                        }
                      }
                      recs[v] = recName;
                    case 'claude_token':
                      final rec = p['record'] as String? ?? 'claude-oauth';
                      if (widget.model.records.any((r) => r.name == rec)) {
                        recs[v] = rec;
                      }
                  }
                }
                if (context.mounted) Navigator.of(context).pop((extra, recs));
              }),
            ]),
          ]),
        );
      }),
    );
    for (final c in texts.values) {
      c.dispose();
    }
    return res;
  }

  /// Строка токена Claude: статус записи, «Авторизовать…» (вставка
  /// токена от `claude setup-token`) и «Remote Control: первый вход»
  /// (терминал на сервер по нашему ключу — /login делается там).
  Widget _claudeTokenRow(Tk t, StateSetter refresh, Map<String, dynamic> p) {
    final rec = p['record'] as String? ?? 'claude-oauth';
    final have = widget.model.records.any((r) => r.name == rec);
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Row(children: [
        Ic(have ? 'check' : 'dash', 13, have ? t.ok : t.ink3),
        const SizedBox(width: 7),
        Expanded(
            child: Text(have ? '$rec — ${tr('pb_tok_have')}' : tr('pb_tok_none'),
                style: ui(t, 11.5, color: have ? t.ok : t.ink3))),
      ]),
      const SizedBox(height: 7),
      Wrap(spacing: 6, runSpacing: 6, children: [
        Btn(tr('pb_tok_auth'), onTap: () async {
          await authorizeClaude(context, widget.model);
          refresh(() {});
        }),
        Btn(tr('pb_tok_rc'), onTap: _openRemoteLogin),
      ]),
    ]);
  }



  Future<void> _openRemoteLogin() async {
    if (targets.isEmpty) {
      toast(context, tr('pb_targets_none'));
      return;
    }
    final tg = targets.first;
    final user = (tg['user'] as String?) ?? 'root';
    final port = (tg['port'] as num?)?.toInt() ?? 22;
    final sock = plat.sshAgentSocket();
    final remote = r'export XDG_RUNTIME_DIR=/run/user/$(id -u); '
        r'export PATH=$HOME/.local/bin:$PATH; claude; '
        'systemctl --user restart claude-remote';
    final cmd =
        'export SSH_AUTH_SOCK="$sock"; ssh -t -p $port $user@${tg['host']} \'$remote\'';
    // Плейбук НАДО ВЫПОЛНИТЬ, а не просто открыть окно, поэтому терминал
    // берётся из тех, кому мы умеем передать команду (`termRunners`), а не
    // из выбора в «Чем открывать»: выбрав незнакомый терминал, человек
    // молча остался бы без плейбуков. На маке выбор работает как прежде —
    // там команда уходит через AppleScript, а не флагом.
    final ok = await plat.openTerminal(cmd, macTerm: regEffective('term'));
    if (!ok && mounted) {
      // Терминала из реестра может не быть — кнопка молчала (ревизия).
      toast(context, trs('e_open_fail', cmd));
    }
  }

  Future<void> _source() async {
    final t = Theme.of(context).extension<Tk>()!;
    final r = await widget.model.playbookGet(id);
    if (!mounted) return;
    if (r['ok'] != true) {
      // Раньше кнопка молча не открывала ничего (ревизия).
      toast(context, errOf(r));
      return;
    }
    final ctrl = TextEditingController(text: r['yaml'] as String? ?? '');
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text('${tr('pb_source')} · $id.yml', style: ui(t, 15, weight: 600)),
      const SizedBox(height: 10),
      // Ширина с запасом и прокрутка вбок, а не мягкий перенос: в YAML
      // отступ значит смысл, и перенесённое продолжение строки не
      // отличить от новой строки — структура плейбука пропадает.
      ConstrainedBox(
        constraints: const BoxConstraints(maxHeight: 380),
        child: SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        child: SizedBox(
        width: 640,
        child: TextField(
          controller: ctrl, maxLines: null, style: mono(t, 12.5),
          cursorColor: t.acc,
          decoration: InputDecoration(
            filled: true, fillColor: t.surf, isDense: true,
            contentPadding: const EdgeInsets.all(10),
            enabledBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(9),
                borderSide: BorderSide(color: t.line)),
            focusedBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(9),
                borderSide: BorderSide(color: t.acc)),
          ),
        ),
        ),
        ),
      ),
      const SizedBox(height: 14),
      Row(children: [
        Btn(tr('pb_export'), onTap: () => _export(ctrl.text)),
        const Spacer(),
        Btn(tr('cancel'), quiet: true, sm: false,
            onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn(tr('save'), solid: true, sm: false, onTap: () async {
          final nav = Navigator.of(context);
          final r = await widget.model.playbookSave(id, yaml: ctrl.text);
          if (!mounted) return;
          // Отказ закрывал лист ровно как успех — правка тихо терялась
          // (ревизия).
          if (r['ok'] != true) {
            if (!mounted) return;
            toast(context, errOf(r));
            return;
          }
          nav.pop();
        }),
      ]),
    ]));
  }

  /// Экспорт: системный выбор папки; уезжают оба файла — YAML и мета
  /// (без неё плейбук на другой машине потерял бы цели и параметры).
  Future<void> _export(String yaml) async {
    final dir = await plat.pickFolder(tr('pb_export_to'));
    if (dir == null || dir.isEmpty) return;
    final base = dir.endsWith('/') ? dir : '$dir/';
    await File('$base$id.yml').writeAsString(yaml);
    await File('$base$id.meta.json')
        .writeAsString(const JsonEncoder.withIndent('  ').convert(meta));
    if (mounted) toast(context, '${tr('pb_exported')} $dir');
  }

  Future<void> _runsSheet() async {
    final t = Theme.of(context).extension<Tk>()!;
    final r = await widget.model.playbookRuns(id);
    if (!mounted) return;
    final runs = ((r['runs'] as List?) ?? const []).cast<Map<String, dynamic>>();
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text('${tr('pb_runs')} · ${meta['name'] ?? id}', style: ui(t, 15, weight: 600)),
      if (runs.isNotEmpty) ...[
        const SizedBox(height: 4),
        Text(tr('pb_runs_hint'), style: ui(t, 11.5, color: t.ink3)),
      ],
      const SizedBox(height: 10),
      if (runs.isEmpty)
        Text(tr('pb_runs_none'), style: ui(t, 12.5, color: t.ink3))
      else
        ConstrainedBox(
          constraints: const BoxConstraints(maxHeight: 360),
          child: ListView(shrinkWrap: true, children: [
            for (final (i, run) in runs.indexed)
              GestureDetector(
                behavior: HitTestBehavior.opaque,
                onTap: () => _diffSheet(run, i + 1 < runs.length ? runs[i + 1] : null),
                child: Container(
                  padding: const EdgeInsets.symmetric(vertical: 6),
                  decoration: BoxDecoration(
                      border: Border(top: BorderSide(color: t.lineSoft))),
                  child: Row(children: [
                    Ic(run['ok'] == true ? 'check' : 'x', 13,
                        run['ok'] == true ? t.ok : t.crit),
                    const SizedBox(width: 8),
                    Text(_when((run['ts'] as num?)?.toInt() ?? 0),
                        style: mono(t, 10.5, color: t.ink2)),
                    const SizedBox(width: 8),
                    Text(run['check'] == true ? tr('pb_dry') : tr('pb_real'),
                        style: ui(t, 11.5, color: t.ink3)),
                    const Spacer(),
                    Flexible(child: Text(
                        (run['hosts'] as List? ?? const []).join(', '),
                        style: mono(t, 10.5, color: t.ink3),
                        overflow: TextOverflow.ellipsis)),
                    const SizedBox(width: 8),
                    Ic('diff', 12, t.ink3),
                  ]),
                ),
              ),
          ]),
        ),
      const SizedBox(height: 12),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
      ]),
    ]));
  }

  /// Итог прогона из хвоста вывода ansible: суммы PLAY RECAP по хостам
  /// плюс имена задач, доложивших changed. Не парсер формата, а выжимка
  /// для человека — на незнакомом выводе честно вернёт нули и пустоту.
  static ({int ok, int changed, int failed, List<String> tasks}) _digest(String tail) {
    var ok = 0, changed = 0, failed = 0;
    final tasks = <String>[];
    String? task;
    final recap = RegExp(r'ok=(\d+)\s+changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)');
    final taskRe = RegExp(r'TASK \[(.+?)\]');
    for (final line in tail.split('\n')) {
      final tm = taskRe.firstMatch(line);
      if (tm != null) task = tm.group(1);
      if ((line.startsWith('changed:') || line.startsWith('--- before')) &&
          task != null && !tasks.contains(task)) {
        tasks.add(task);
      }
      final m = recap.firstMatch(line);
      if (m != null) {
        ok += int.parse(m.group(1)!);
        changed += int.parse(m.group(2)!);
        failed += int.parse(m.group(3)!) + int.parse(m.group(4)!);
      }
    }
    return (ok: ok, changed: changed, failed: failed, tasks: tasks);
  }

  /// «Что изменилось» простым языком: этот прогон против предыдущего.
  Future<void> _diffSheet(Map<String, dynamic> run, Map<String, dynamic>? prev) async {
    final t = Theme.of(context).extension<Tk>()!;
    final cur = _digest(run['tail'] as String? ?? '');
    final was = prev == null ? null : _digest(prev['tail'] as String? ?? '');
    // Вердикт: сначала ошибки, потом «ничего не менялось», потом динамика.
    final String verdict;
    if (cur.failed > 0) {
      verdict = tr('pbd_failed');
    } else if (cur.changed == 0) {
      verdict = tr('pbd_clean');
    } else if (was != null && was.changed > cur.changed) {
      verdict = tr('pbd_converging');
    } else {
      verdict = tr('pbd_changed');
    }
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text('${tr('pbd_title')} · ${_when((run['ts'] as num?)?.toInt() ?? 0)}',
          style: ui(t, 15, weight: 600)),
      const SizedBox(height: 6),
      Text(verdict, style: ui(t, 12.5,
          color: cur.failed > 0 ? t.crit : (cur.changed == 0 ? t.ok : t.ink2))),
      const SizedBox(height: 10),
      Row(children: [
        _num(t, tr('pbd_ok'), '${cur.ok}'),
        _num(t, tr('pbd_ch'), '${cur.changed}${was != null ? ' (${tr('pbd_was')} ${was.changed})' : ''}'),
        _num(t, tr('pbd_fail'), '${cur.failed}'),
      ]),
      if (cur.tasks.isNotEmpty) ...[
        const SizedBox(height: 10),
        Text(tr('pbd_tasks').toUpperCase(), style: lbl(t)),
        const SizedBox(height: 5),
        for (final name in cur.tasks.take(12))
          Padding(
            padding: const EdgeInsets.only(bottom: 3),
            child: Text('· $name', style: ui(t, 11.5, color: t.ink2)),
          ),
        if (cur.tasks.length > 12)
          Text('… +${cur.tasks.length - 12}', style: ui(t, 11.5, color: t.ink3)),
      ],
      const SizedBox(height: 12),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
      ]),
    ]));
  }

  Widget _num(Tk t, String label, String v) => Expanded(
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(label.toUpperCase(), style: lbl(t)),
          const SizedBox(height: 2),
          Text(v, style: mono(t, 12.5)),
        ]),
      );

  static String _when(int ts) {
    if (ts == 0) return '—';
    final d = DateTime.fromMillisecondsSinceEpoch(ts * 1000);
    String two(int v) => v.toString().padLeft(2, '0');
    return '${two(d.day)}.${two(d.month)} ${two(d.hour)}:${two(d.minute)}';
  }

  Future<void> _saveMeta(Map<String, dynamic> m) async {
    await widget.model.playbookSave(id, meta: m);
    widget.onChanged();
  }

  Future<void> _delete() async {
    final t = Theme.of(context).extension<Tk>()!;
    final go = await sheet<bool>(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('pb_delete_confirm'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 6),
      Text(meta['name'] as String? ?? id, style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false,
            onTap: () => Navigator.of(context).pop(false)),
        const SizedBox(width: 8),
        Btn(tr('delete'), solid: true, danger: true, sm: false,
            onTap: () => Navigator.of(context).pop(true)),
      ]),
    ]));
    if (go != true) return;
    await widget.model.playbookDelete(id);
    widget.model.pbOpenId = null; // развёртка удалённого закрывается
    widget.onChanged();
  }

  Future<void> _takeBuiltin() async {
    final r = await widget.model.playbookTakeBuiltin(id);
    if (!mounted) return;
    if (r['ok'] == true) {
      toast(context, tr('pb_upd_taken'));
      widget.onChanged();
    } else {
      toast(context, errOf(r));
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final (icon, color, label) = pbState(t, widget.item);
    final m = meta;
    final pad = widget.compact ? 13.0 : 18.0;
    // Развёртка на всю панель: шапка с «назад», дальше — своя прокрутка.
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Padding(
        padding: EdgeInsets.fromLTRB(pad, 16, pad, 10),
        child: Row(children: [
          GestureDetector(
            onTap: widget.onBack,
            child: Container(
              width: 32, height: 32,
              decoration: BoxDecoration(
                color: t.surf3.withValues(alpha: .7),
                borderRadius: BorderRadius.circular(9),
                border: Border.all(color: t.lineSoft),
              ),
              // стрелка «назад» — тот же шеврон, развёрнутый влево
              child: Center(
                  child: Transform.rotate(
                      angle: 3.14159, child: Ic('chev', 14, t.ink2))),
            ),
          ),
          const SizedBox(width: 9),
          Container(width: 32, height: 32,
              decoration: BoxDecoration(
                color: color.withValues(alpha: .13),
                borderRadius: BorderRadius.circular(9),
                border: Border.all(color: color.withValues(alpha: .4)),
              ),
              // 18, а не 15: коробка тут 32, и значок занимал меньше
              // половины — вместе с волосяной линией это и читалось как
              // пустой квадрат.
              child: Center(child: Ic(icon, 18, color))),
          const SizedBox(width: 11),
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start,
              children: [
            Text(m['name'] as String? ?? id, style: ui(t, 15, weight: 600)),
            const SizedBox(height: 2),
            Text(label, style: ui(t, 11.5, color: color)),
          ])),
          if (_busy)
            SizedBox(width: 16, height: 16,
                child: CircularProgressIndicator(strokeWidth: 2, color: t.acc)),
        ]),
      ),
      Expanded(
        child: ListView(
          padding: EdgeInsets.fromLTRB(pad, 4, pad, 26),
          children: [
            Text(m['desc'] as String? ?? '', style: ui(t, 12.5, color: t.ink2)),
            const SizedBox(height: 12),
            if (widget.item['drift'] is Map)
              _section(
                  t,
                  tr('pb_drift_t'),
                  Column(crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                    Text(
                        trs('pb_drift_when',
                            _when(((widget.item['drift'] as Map)['ts'] as num?)
                                    ?.toInt() ??
                                0)),
                        style: ui(t, 11.5, color: t.warn)),
                    const SizedBox(height: 6),
                    for (final task in ((widget.item['drift'] as Map)['tasks']
                                as List? ??
                            const [])
                        .take(10))
                      Padding(
                        padding: const EdgeInsets.only(bottom: 3),
                        child:
                            Text('· $task', style: ui(t, 11.5, color: t.ink2)),
                      ),
                    if (((widget.item['drift'] as Map)['unreachable'] as num? ??
                            0) >
                        0)
                      Text(tr('pb_drift_unreach_s'),
                          style: ui(t, 11.5, color: t.crit)),
                    const SizedBox(height: 6),
                    Text(tr('pb_drift_fix'), style: ui(t, 11.5, color: t.ink3)),
                  ])),
            if (widget.item['outdated'] == true)
              _section(
                  t,
                  tr('pb_upd_t'),
                  Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                    Text(tr('pb_upd_s'), style: ui(t, 11.5, color: t.ink2)),
                    const SizedBox(height: 8),
                    Row(children: [
                      Btn(tr('pb_upd_diff'),
                          onTap: () => showPbDiff(context, widget.model, id,
                              onTake: _takeBuiltin)),
                      const SizedBox(width: 7),
                      Btn(tr('pb_upd_take'), solid: true, onTap: _takeBuiltin),
                    ]),
                  ])),
            // Второй шаг — СРАЗУ под целями, до параметров и расписания:
            // это продолжение того же дела, а не настройка. Человек,
            // применивший первый шаг, должен наткнуться на него взглядом,
            // а не искать.
            if (widget.follow != null) _section(t, tr('pb_chain'), _chainBody(t)),
            _section(t, tr('pb_targets'), _targetsBody(t)),
            _section(t, tr('pb_schedule'), _scheduleBody(t)),
            if ((m['vars'] as Map?)?.isNotEmpty == true)
              _section(t, tr('pb_vars'), _varsBody(t)),
            const SizedBox(height: 2),
            // Кнопки: сетка 2×2 одинаковых по ширине и высоте, крестик —
            // в высоту обеих строк, удаление всегда с подтверждением.
            // IntrinsicHeight обязателен: карточка живёт в прокрутке, и
            // растяжка по высоте без него — бесконечная высота и падение.
            IntrinsicHeight(child: Row(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              Expanded(
                child: Column(children: [
                  Row(children: [
                    Expanded(child: Btn(tr('pb_check'), sm: false,
                        onTap: _busy ? null : () => _run(true))),
                    const SizedBox(width: 7),
                    Expanded(child: Btn(tr('pb_apply'), solid: true, sm: false,
                        icon: 'shield',
                        onTap: _busy ? null : () => _run(false))),
                  ]),
                  const SizedBox(height: 7),
                  Row(children: [
                    Expanded(child: Btn(tr('pb_source'), icon: 'sliders', sm: false, onTap: _source)),
                    const SizedBox(width: 7),
                    Expanded(child: Btn(tr('pb_runs'), sm: false, onTap: _runsSheet)),
                  ]),
                ]),
              ),
              const SizedBox(width: 7),
              SizedBox(
                  width: 42,
                  // Подсказка обязательна: кнопка без подписи, да ещё
                  // опасная. Правило записано assert'ом в Btn, но панель
                  // плейбуков не рисовалась ни одним тестом — потому
                  // нарушение и дожило до сюда.
                  child: Btn('', icon: 'x', danger: true, sm: false,
                      tip: tr('delete'), onTap: _delete)),
            ])),
            if (_tail != null) ...[
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                    color: t.surf, borderRadius: BorderRadius.circular(9),
                    border: Border.all(
                        color: _busy
                            ? t.lineSoft
                            : _tailOk == true
                                ? t.ok.withValues(alpha: .35)
                                : t.crit.withValues(alpha: .4))),
                child: Text(_tail!, style: mono(t, 10.5, color: t.ink2)),
              ),
            ],
          ],
        ),
      ),
    ]);
  }

  /// Секция карточки: метка капителью, содержимое во всю ширину,
  /// тонкая линия сверху — одинаково у всех плейбуков.
  Widget _section(Tk t, String label, Widget body) => Container(
        margin: const EdgeInsets.only(bottom: 11),
        padding: const EdgeInsets.only(top: 9),
        decoration: BoxDecoration(
            border: Border(top: BorderSide(color: t.lineSoft))),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(label.toUpperCase(), style: lbl(t)),
          const SizedBox(height: 7),
          body,
        ]),
      );

  /// Второй шаг цепочки: подтверждение.
  ///
  /// Показываем ПОЧЕМУ шагов два — иначе пара читается как дубль, и
  /// первым желанием становится «объединить». Объединение тут убрало бы
  /// страховку: первый шаг ставит автооткат по таймеру, второй его
  /// снимает, и снять его можно, только войдя снаружи — изнутри сервера
  /// доступность нового порта не проверить.
  Widget _chainBody(Tk t) {
    final f = widget.follow!;
    final fid = f['id'] as String;
    final fmeta = (f['meta'] as Map?)?.cast<String, dynamic>() ?? {};
    final ready = widget.item['applied'] == true;
    final done = f['applied'] == true;
    final busy = widget.model.pbBusy[fid] == true;
    final tail = widget.model.pbTail[fid];
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text(fmeta['name'] as String? ?? fid, style: ui(t, 12.5, weight: 600)),
      const SizedBox(height: 4),
      Text(tr('pb_chain_why'), style: ui(t, 11.5, color: t.ink2)),
      const SizedBox(height: 9),
      if (done)
        Row(children: [
          Ic('check', 14, t.ok),
          const SizedBox(width: 7),
          Text(tr('pb_chain_done'), style: ui(t, 12.5, color: t.ok)),
        ])
      else if (!ready)
        // Кнопку не прячем, а гасим: спрятанная читается как «такого
        // шага нет», и человек не узнает, что впереди ещё один.
        Row(children: [
          Btn(tr('pb_chain_go'), onTap: null),
          const SizedBox(width: 9),
          Expanded(child: Text(tr('pb_chain_wait'),
              style: ui(t, 11.5, color: t.ink3))),
        ])
      else
        Btn(busy ? tr('pb_chain_busy') : tr('pb_chain_go'),
            icon: 'check', solid: true,
            onTap: busy ? null : () => _run(false, runId: fid)),
      if (tail != null && tail.isNotEmpty) ...[
        const SizedBox(height: 8),
        Container(
          width: double.infinity,
          padding: const EdgeInsets.all(9),
          decoration: BoxDecoration(
            color: t.surf,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(
                color: widget.model.pbTailOk[fid] == true ? t.ok : t.crit),
          ),
          child: Text(tail, style: mono(t, 10.5, color: t.ink2)),
        ),
      ],
    ]);
  }

  Widget _targetsBody(Tk t) {
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      if (targets.isEmpty)
        Text(tr('pb_targets_none'), style: ui(t, 11.5, color: t.warn))
      else
        Wrap(spacing: 5, runSpacing: 5, children: [
          for (var i = 0; i < targets.length; i++)
            _chip(t,
                '${targets[i]['user'] ?? 'root'}@${targets[i]['host']}:${targets[i]['port'] ?? 22}',
                onX: () {
              final m = Map<String, dynamic>.from(meta);
              final list = List<Map<String, dynamic>>.from(targets)..removeAt(i);
              m['targets'] = list;
              _saveMeta(m);
            }),
        ]),
      const SizedBox(height: 7),
      // Серверы уже описаны на соседней вкладке — цели берутся оттуда,
      // а не вводятся заново.
      Btn(tr('pb_from_servers'), icon: 'server', onTap: () {
        final m = Map<String, dynamic>.from(meta);
        final have = {for (final x in targets) '${x['host']}:${x['port']}'};
        final list = List<Map<String, dynamic>>.from(targets);
        for (final srv in widget.settings.servers) {
          final k = '${srv['host']}:${srv['port']}';
          if (!have.contains(k)) {
            list.add({'host': srv['host'], 'user': srv['user'], 'port': srv['port']});
          }
        }
        m['targets'] = list;
        _saveMeta(m);
      }),
    ]);
  }

  Widget _scheduleBody(Tk t) {
    final cur = (meta['schedule'] as String?) ?? 'manual';
    return Wrap(spacing: 5, runSpacing: 5, children: [
      for (final (v, key) in const [
        ('manual', 'pb_manual'), ('weekly', 'pb_weekly'), ('monthly', 'pb_monthly'),
      ])
        GestureDetector(
          onTap: () {
            final m = Map<String, dynamic>.from(meta);
            m['schedule'] = v;
            _saveMeta(m);
          },
          child: _chip(t, tr(key), active: cur == v),
        ),
      // Слежение за расхождениями — рядом с расписанием: и то и другое
      // про «когда сам», а не про «что делает».
      //
      // Холостой прогон ходит по НАСТОЯЩИМ серверам, поэтому включается
      // руками и по одному плейбуку. Меняет он ноль: ansible --check
      // только считает, сколько задач поменяли бы сервер.
      Padding(
        padding: const EdgeInsets.only(top: 8),
        child: Row(children: [
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start,
              children: [
            Text(tr('pb_watch'), style: ui(t, 12.5)),
            const SizedBox(height: 2),
            Text(tr('pb_watch_s'), style: ui(t, 11.5, color: t.ink3)),
          ])),
          const SizedBox(width: 8),
          Sw(meta['watch'] == true, (v) {
            final m = Map<String, dynamic>.from(meta);
            m['watch'] = v;
            _saveMeta(m);
          }),
        ]),
      ),
      Builder(builder: (context) {
        final can = cur != 'manual' && targets.isNotEmpty && widget.item['applied'] == true;
        final why = cur == 'manual'
            ? tr('pb_auto_need_sched')
            : targets.isEmpty
                ? tr('pb_auto_need_hosts')
                : widget.item['applied'] != true
                    ? tr('pb_auto_need_apply')
                    : tr('pb_auto_s');
        return Padding(
          padding: const EdgeInsets.only(top: 8),
          child: Row(children: [
            Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start,
                children: [
              Text(tr('pb_auto'), style: ui(t, 12.5, color: can ? null : t.ink3)),
              const SizedBox(height: 2),
              Text(why, style: ui(t, 11.5, color: t.ink3)),
            ])),
            const SizedBox(width: 8),
            Sw(can && meta['auto'] == true, (v) {
              if (!can) return;
              final m = Map<String, dynamic>.from(meta);
              m['auto'] = v;
              _saveMeta(m);
            }),
          ]),
        );
      }),
    ]);
  }

  Widget _varsBody(Tk t) {
    final vars = ((meta['vars'] as Map?) ?? const {}).cast<String, dynamic>();
    final records = widget.model.records;
    return Column(children: [
      for (final e in vars.entries)
        Padding(
          padding: const EdgeInsets.only(bottom: 4),
          child: Row(children: [
            Text(e.key, style: mono(t, 12.5, color: t.ink2)),
            const SizedBox(width: 6),
            Text('←', style: ui(t, 11.5, color: t.ink3)),
            const SizedBox(width: 6),
            Expanded(
              child: DropdownButtonHideUnderline(
                child: DropdownButton<String>(
                  value: (e.value as String?)?.isNotEmpty == true &&
                          records.any((r) => r.name == e.value)
                      ? e.value as String
                      : null,
                  hint: Text(tr('pb_var_pick'), style: ui(t, 11.5, color: t.ink3)),
                  isDense: true, isExpanded: true,
                  dropdownColor: t.surf2,
                  style: mono(t, 12.5, color: t.acc),
                  items: [
                    // Критичные тоже можно: прогон спросит PIN и касание.
                    for (final r in records)
                      DropdownMenuItem(value: r.name,
                          child: Text(r.crit ? '${r.name} · crit' : r.name,
                              overflow: TextOverflow.ellipsis)),
                  ],
                  onChanged: (v) {
                    final m = Map<String, dynamic>.from(meta);
                    final nv = Map<String, dynamic>.from(vars);
                    nv[e.key] = v ?? '';
                    m['vars'] = nv;
                    _saveMeta(m);
                  },
                ),
              ),
            ),
          ]),
        ),
    ]);
  }

  Widget _chip(Tk t, String label, {bool active = false, VoidCallback? onX}) =>
      Container(
        padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
        decoration: BoxDecoration(
          color: active ? t.accWash : t.surf3.withValues(alpha: .6),
          borderRadius: BorderRadius.circular(6),
          border: Border.all(color: active ? t.acc : t.lineSoft),
        ),
        child: Row(mainAxisSize: MainAxisSize.min, children: [
          Text(label,
              style: mono(t, 10.5, color: active ? t.acc : t.ink2)),
          if (onX != null) ...[
            const SizedBox(width: 5),
            GestureDetector(onTap: onX, child: Ic('x', 10, t.ink3)),
          ],
        ]),
      );
}

/// Отличия построчно: наибольшая общая подпоследовательность. Плейбуки —
/// сотни строк, точность здесь дороже скорости.
List<(String, String)> pbDiff(String oldText, String newText) {
  final a = oldText.split('\n'), b = newText.split('\n');
  // Таблица длин НОП: lcs[i][j] — сколько общих строк у хвостов a[i:], b[j:].
  final lcs = List.generate(a.length + 1, (_) => List<int>.filled(b.length + 1, 0));
  for (var i = a.length - 1; i >= 0; i--) {
    for (var j = b.length - 1; j >= 0; j--) {
      lcs[i][j] = a[i] == b[j]
          ? lcs[i + 1][j + 1] + 1
          : (lcs[i + 1][j] >= lcs[i][j + 1] ? lcs[i + 1][j] : lcs[i][j + 1]);
    }
  }
  final out = <(String, String)>[];
  var i = 0, j = 0;
  while (i < a.length && j < b.length) {
    if (a[i] == b[j]) {
      out.add((' ', a[i]));
      i++;
      j++;
    } else if (lcs[i + 1][j] >= lcs[i][j + 1]) {
      out.add(('-', a[i++]));
    } else {
      out.add(('+', b[j++]));
    }
  }
  while (i < a.length) { out.add(('-', a[i++])); }
  while (j < b.length) { out.add(('+', b[j++])); }
  // Общие куски сворачиваем: интересны правки, а не весь файл.
  final res = <(String, String)>[];
  for (var k = 0; k < out.length; k++) {
    if (out[k].$1 != ' ') {
      res.add(out[k]);
      continue;
    }
    final nearChange = (k > 0 && out[k - 1].$1 != ' ') ||
        (k + 1 < out.length && out[k + 1].$1 != ' ') ||
        (k > 1 && out[k - 2].$1 != ' ') ||
        (k + 2 < out.length && out[k + 2].$1 != ' ');
    if (nearChange) {
      res.add(out[k]);
    } else if (res.isNotEmpty && res.last.$1 != '~') {
      res.add(('~', '…'));
    }
  }
  return res;
}

/// Лист «что изменится»: слева файл на диске, справа наша версия.
/// Кнопка обновления живёт здесь же — человек решает, глядя на отличия.
Future<void> showPbDiff(BuildContext context, AppModel model, String id,
    {required VoidCallback onTake}) async {
  final mine = await model.playbookBuiltin(id);
  final cur = await model.playbookGet(id);
  if (!context.mounted) return;
  final t = Theme.of(context).extension<Tk>()!;
  if (mine['ok'] != true || cur['ok'] != true) {
    toast(context, errHuman(mine['error'] ?? cur['error']));
    return;
  }
  final lines = pbDiff(cur['yaml'] as String? ?? '', mine['yaml'] as String? ?? '');
  await sheet<void>(
      context,
      Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text('${tr('pb_upd_diff')} · $id.yml', style: ui(t, 15, weight: 600)),
        const SizedBox(height: 4),
        Text(tr('pb_upd_s'), style: ui(t, 11.5, color: t.ink3)),
        const SizedBox(height: 10),
        Flexible(
          child: Container(
            padding: const EdgeInsets.all(9),
            decoration: BoxDecoration(
                color: t.surf,
                borderRadius: BorderRadius.circular(9),
                border: Border.all(color: t.line)),
            child: lines.every((l) => l.$1 == ' ' || l.$1 == '~')
                ? Text(tr('pb_upd_same'), style: ui(t, 12.5, color: t.ink3))
                : ListView.builder(
                    shrinkWrap: true,
                    itemCount: lines.length,
                    itemBuilder: (_, i) {
                      final (mark, text) = lines[i];
                      final color = switch (mark) {
                        '+' => t.ok,
                        '-' => t.crit,
                        '~' => t.ink3,
                        _ => t.ink2,
                      };
                      return Text('$mark $text',
                          style: mono(t, 10.5, color: color));
                    }),
          ),
        ),
        const SizedBox(height: 12),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('close'), quiet: true, sm: false,
              onTap: () => Navigator.of(context).pop()),
          const SizedBox(width: 8),
          Btn(tr('pb_upd_take'), solid: true, sm: false, onTap: () {
            Navigator.of(context).pop();
            onTake();
          }),
        ]),
      ]));
}
