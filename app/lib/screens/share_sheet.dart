import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import '../platform.dart' as plat;
import '../theme.dart';
import '../widgets/blocks.dart';
import '../widgets/kit.dart';
import '../widgets/pin_pad.dart';
import '../widgets/ui.dart';

/// «Иван Петров — бухгалтер».
String personLabel(Map<String, dynamic> p) {
  final name = '${p['name'] ?? ''}';
  final pos = '${p['position'] ?? ''}'.trim();
  return pos.isEmpty ? name : '$name — $pos';
}

/// Контакты строкой: «Telegram: Иван · ivan@example.com».
String personContacts(Map<String, dynamic> p) {
  final tg = p['telegram'] as Map?;
  final parts = [
    if (tg != null) 'Telegram: ${'${tg['title'] ?? ''}'.isNotEmpty ? tg['title'] : tg['chat']}',
    if ('${p['email'] ?? ''}'.isNotEmpty) '${p['email']}',
  ];
  return parts.isEmpty ? tr('ppl_no_contacts') : parts.join(' · ');
}

const shareWays = [
  ('tg_mail', 'tg', 'mail', 'shs_w_tg_mail'),
  ('mail_tg', 'mail', 'tg', 'shs_w_mail_tg'),
  ('tg_two', 'tg', 'tg', 'shs_w_tg_two'),
  ('tg_one', 'tg', 'tg', 'shs_w_tg_one'),
  ('mail_two', 'mail', 'mail', 'shs_w_mail_two'),
  ('mail_one', 'mail', 'mail', 'shs_w_mail_one'),
];

/// Способ шлёт файл и пароль одним каналом — нужно согласие.
bool wayRisky(String mode) => mode != 'tg_mail' && mode != 'mail_tg';

/// Файл и пароль одним сообщением или письмом.
bool wayTogether(String mode) => mode.endsWith('_one');

/// Аккаунты Telegram и ящики, через которые можно отправить сейчас.
class _Channels {
  /// id аккаунта или бота → как назвать.
  final Map<String, String> tg;
  /// Ящики: (id, как назвать).
  final List<(String, String)> mail;
  const _Channels(this.tg, this.mail);

  static Future<_Channels> load(AppModel m) async {
    final a = await m.tgAccounts();
    final mail = await m.mailAccounts();
    final gg = await m.googleStatus();
    final tg = <String, String>{};
    for (final x in [...(a['accounts'] as List? ?? const []), ...(a['bots'] as List? ?? const [])]) {
      if (x is! Map || x['notify'] == true || x['state'] != 'ready') continue;
      final id = '${x['account']}';
      final user = '${x['username'] ?? ''}';
      final title = '${x['title'] ?? ''}';
      tg[id] = x['kind'] == 'bot' && user.isNotEmpty ? '@$user' : (title.isNotEmpty ? title : id);
    }
    return _Channels(tg, [
      for (final b in mail) ('${b['id']}', '${b['title'] ?? ''}'.isNotEmpty ? '${b['title']}' : '${b['email']}'),
      // Gmail через API — тот же канал «почта», ящик «gmail-api:<адрес>».
      for (final a in (gg['accounts'] as List? ?? const []))
        if (a is Map && (a['services'] as List? ?? const []).contains('gmail'))
          ('gmail-api:${a['email']}', '${a['email']} · Gmail API'),
    ]);
  }
}

/// Открыть «Поделиться». [names] — записи с самого начала (карточка, из
/// которой нажали); [personId] — человек («Поделиться» из «Людей»);
/// [only] — «только этот вход» (имя записи → id входа): из списка входов
/// лист открывается с выбранным входом, вся карточка — одним нажатием.
Future<void> shareSheet(BuildContext context, AppModel model,
    {List<String> names = const [], String? personId, Map<String, String> only = const {}}) async {
  final res = await sheet<Map<String, dynamic>>(
      context, _ShareBody(model: model, names: names, personId: personId, only: only));
  if (res == null || !context.mounted) return;
  if (res['file'] == true) {
    await shareToFile(context, model, [for (final n in (res['names'] as List)) '$n'],
        only: (res['only'] as Map?)?.cast<String, String>() ?? const {});
    return;
  }
  // Файл ушёл, а пароль нет: служба вернула его окну — передать руками.
  if (res['phrase'] is String) {
    await _phraseSheet(context, '${res['phrase']}', tr('shs_phrase_left_t'), '${res['error'] ?? ''}', const []);
    return;
  }
  toast(context, tr('shs_sent').replaceAll('%s', '${res['to'] ?? ''}'));
}

class _ShareBody extends StatefulWidget {
  final AppModel model;
  final List<String> names;
  final String? personId;
  final Map<String, String> only;
  const _ShareBody({required this.model, required this.names, this.personId, this.only = const {}});

  @override
  State<_ShareBody> createState() => _ShareBodyState();
}

class _ShareBodyState extends State<_ShareBody> {
  late final List<String> _names = [...widget.names];
  /// «Только этот вход»: имя записи → id входа. Нет имени — вся карточка.
  late final Map<String, String> _only = {...widget.only};
  List<Map<String, dynamic>> _people = const [];
  Map<String, dynamic>? _person;
  _Channels? _ch;
  String _q = '';
  /// Как отправить: mode из [shareWays] или null (не выбран).
  String? _way;
  String? _mailFrom;
  /// Согласие на один канал для файла и пароля.
  bool _consent = false;
  bool _busy = false;
  String? _err;
  /// Сообщение к файлу (инструкция получателю): уходит с ФАЙЛОМ, не с паролем.
  final _msg = TextEditingController();
  bool _msgOpen = false;

  AppModel get m => widget.model;

  @override
  void dispose() {
    _msg.dispose();
    super.dispose();
  }

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final r = await m.peopleList();
    final ch = await _Channels.load(m);
    if (!mounted) return;
    setState(() {
      _people = [for (final p in (r['people'] as List? ?? const [])) if (p is Map<String, dynamic>) p];
      _ch = ch;
      _mailFrom = ch.mail.isEmpty ? null : ch.mail.first.$1;
      final want = widget.personId;
      if (want != null) _pick(_people.where((p) => p['id'] == want).firstOrNull);
    });
  }

  bool _tgOk(Map<String, dynamic>? p) {
    final tg = p?['telegram'] as Map?;
    return tg != null && (_ch?.tg.containsKey('${tg['account']}') ?? false);
  }

  bool _mailOk(Map<String, dynamic>? p) =>
      '${p?['email'] ?? ''}'.isNotEmpty && (_ch?.mail.isNotEmpty ?? false);

  /// Выбрать человека и способ по умолчанию: файл — Telegram, пароль —
  /// почта; есть один канал — двумя сообщениями им, но только с явным
  /// согласием.
  void _pick(Map<String, dynamic>? p) {
    _person = p;
    _err = null;
    _consent = false;
    final tg = _tgOk(p), mail = _mailOk(p);
    _way = tg && mail ? 'tg_mail' : (tg ? 'tg_two' : (mail ? 'mail_two' : null));
  }

  (String, String, String, String) _wayOf(String mode) => shareWays.firstWhere((w) => w.$1 == mode);

  bool get _usesMail {
    final w = _way == null ? null : _wayOf(_way!);
    return w != null && (w.$2 == 'mail' || w.$3 == 'mail');
  }

  /// Способ недоступен — почему, иначе null.
  String? _whyWay((String, String, String, String) w) => _why(w.$2) ?? _why(w.$3);

  /// Канал недоступен — почему (для подсказки), иначе null.
  String? _why(String kind) {
    final p = _person;
    if (p == null) return tr('shs_pick_person');
    if (kind == 'tg') {
      if (p['telegram'] == null) return tr('shs_no_tg');
      if (!_tgOk(p)) return tr('shs_tg_off');
    } else {
      if ('${p['email'] ?? ''}'.isEmpty) return tr('shs_no_mail');
      if (!_mailOk(p)) return tr('shs_mail_off');
    }
    return null;
  }

  Map<String, dynamic> _via(String kind) {
    final p = _person!;
    if (kind == 'tg') {
      final tg = p['telegram'] as Map;
      return {'kind': 'tg', 'account': '${tg['account']}', 'chat': '${tg['chat']}'};
    }
    return {'kind': 'mail', 'account': ?_mailFrom, 'to': '${p['email']}'};
  }

  /// Куда уйдёт словами: «Иван (main)», «ivan@example.com».
  String _dest(String? kind) {
    final p = _person;
    if (p == null || kind == null) return '';
    if (kind == 'tg') {
      final tg = p['telegram'] as Map?;
      if (tg == null) return '';
      final title = '${tg['title'] ?? ''}'.isNotEmpty ? '${tg['title']}' : '${tg['chat']}';
      return '$title · ${_ch?.tg['${tg['account']}'] ?? tg['account']}';
    }
    return '${p['email'] ?? ''}';
  }

  bool get _crit => m.records.any((r) => _names.contains(r.name) && shareCrit(r, _only[r.name]));

  /// Что едет из записи: «только этот вход» — если он ещё есть у записи.
  Map<String, String> get _onlySent => {
        for (final e in _only.entries)
          if (_names.contains(e.key)) e.key: e.value,
      };

  bool get _ready {
    final w = _way;
    return _names.isNotEmpty && _person != null && w != null && _whyWay(_wayOf(w)) == null &&
        (!wayRisky(w) || _consent);
  }

  Future<void> _send() async {
    if (!_ready || _busy) return;
    List<int>? digits;
    if (_crit) {
      digits = await askPin(context, tr('crit_rec'), tr('sh_pin_s'), token: m.status.isToken);
      if (digits == null || !mounted) return;
    }
    setState(() {
      _busy = true;
      _err = null;
    });
    final w = _wayOf(_way!);
    final r = await m.shareSend(_names, '${_person!['id']}', _via(w.$2), _via(w.$3),
        sameChannel: wayRisky(w.$1), together: wayTogether(w.$1), mode: w.$1, digits: digits, only: _onlySent,
        message: _msg.text.trim());
    if (!mounted) return;
    if (r['ok'] == true) {
      Navigator.of(context).pop({'to': personLabel(_person!)});
      return;
    }
    if (r['status'] == 'file_only' && r['phrase'] is String) {
      Navigator.of(context).pop({'phrase': r['phrase'], 'error': errOf(r)});
      return;
    }
    setState(() {
      _busy = false;
      _err = errOf(r);
    });
  }

  Future<void> _addRecords() async {
    final got = await pickRecords(context, m, _names);
    if (got != null && mounted) {
      setState(() {
        _names
          ..clear()
          ..addAll(got);
      });
    }
  }

  Future<void> _newPerson() async {
    final p = await personSheet(context, m);
    if (p == null || !mounted) return;
    setState(() {
      _people = [..._people, p];
      _pick(p);
    });
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final narrow = MediaQuery.of(context).size.width < 560;
    return Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('sh_title'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 4),
      Text(tr('shs_sub'), style: ui(t, fMeta, color: t.ink3)),
      Flexible(
        child: SingleChildScrollView(
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            _label(t, tr('shs_what'), trail: Btn(tr('shs_more'), icon: 'plus', onTap: _busy ? null : _addRecords)),
            if (_names.isEmpty) Text(tr('shs_none'), style: ui(t, fMeta, color: t.ink3)),
            ConstrainedBox(
              // Карточка со входами — строкой на вход: что и чем уедет.
              constraints: const BoxConstraints(maxHeight: 176),
              child: ListView(shrinkWrap: true, padding: EdgeInsets.zero, children: [
                for (final n in _names) _recRow(t, n),
              ]),
            ),
            _label(t, tr('shs_to'),
                trail: _person == null
                    ? Btn(tr('ppl_new'), icon: 'plus', onTap: _busy ? null : _newPerson)
                    : Btn(tr('shs_other'), icon: 'swap', onTap: _busy ? null : () => setState(() => _pick(null)))),
            if (_person != null) _personRow(t, _person!, on: true) else _picker(t),
            _label(t, tr('shs_how')),
            for (final w in shareWays) _wayRow(t, w),
            ..._offNotes(t),
            if (_way != null && _person != null && _whyWay(_wayOf(_way!)) == null) _dests(t, _wayOf(_way!), narrow),
            if (_usesMail && (_ch?.mail.length ?? 0) > 1) ...[
              const SizedBox(height: 6),
              Row(children: [
                SizedBox(width: 64, child: Text(tr('shs_from'), style: ui(t, fMeta, color: t.ink3))),
                PickDd(
                  label: _ch!.mail.firstWhere((b) => b.$1 == _mailFrom, orElse: () => _ch!.mail.first).$2,
                  icon: 'mail',
                  items: [for (final b in _ch!.mail) b.$2],
                  current: _ch!.mail.indexWhere((b) => b.$1 == _mailFrom).clamp(0, 99),
                  onPick: (i) => setState(() => _mailFrom = _ch!.mail[i].$1),
                ),
              ]),
            ],
            if (_way != null && wayRisky(_way!) && _whyWay(_wayOf(_way!)) == null) ...[
              const SizedBox(height: 8),
              Row(children: [
                Expanded(
                  child: Text(
                      tr(_way == 'mail_one' ? 'shs_one_warn' : (_way == 'tg_one' ? 'shs_one_tg_warn' : 'shs_same_warn')),
                      style: ui(t, fMeta, color: t.warn)),
                ),
                const SizedBox(width: 8),
                Sw(_consent, (v) => setState(() => _consent = v)),
              ]),
            ],
            if (!_msgOpen)
              Padding(
                padding: const EdgeInsets.only(top: 10),
                child: Align(
                  alignment: Alignment.centerLeft,
                  child: Btn(tr('shs_msg_add'), icon: 'plus', quiet: true,
                      onTap: _busy ? null : () => setState(() => _msgOpen = true)),
                ),
              )
            else ...[
              _label(t, tr('shs_msg')),
              TextField(controller: _msg, autofocus: true, enabled: !_busy, minLines: 2, maxLines: 5,
                  maxLength: 500, style: ui(t, 12.5), cursorColor: t.acc,
                  decoration: fieldDeco(t, tr('shs_msg_hint')).copyWith(counterText: '')),
            ],
            if (_err != null) ...[
              const SizedBox(height: 8),
              Text(_err!, style: ui(t, 12.5, color: t.crit)),
            ],
          ]),
        ),
      ),
      const SizedBox(height: 14),
      Row(children: [
        Expanded(
          child: Align(
            alignment: Alignment.centerLeft,
            child: Btn(tr('shs_to_file'), icon: 'doc', quiet: true, tip: tr('shs_to_file_tip'),
                onTap: _busy || _names.isEmpty
                    ? null
                    : () => Navigator.of(context).pop({'file': true, 'names': _names, 'only': _onlySent})),
          ),
        ),
        const SizedBox(width: 8),
        Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn(_busy ? tr('shs_sending') : tr('shs_send'), icon: 'share', solid: true, sm: false,
            onTap: _ready && !_busy ? _send : null),
      ]),
    ]);
  }

  Widget _label(Tk t, String text, {Widget? trail}) => Padding(
        padding: const EdgeInsets.only(top: 12, bottom: 6),
        child: Row(children: [
          Text(text.toUpperCase(), style: lbl(t)),
          const Spacer(),
          ?trail,
        ]),
      );

  Widget _recRow(Tk t, String name) {
    final r = m.records.where((x) => x.name == name).firstOrNull;
    final crit = r != null && shareCrit(r, _only[name]);
    final accs = r?.creds ?? const <Access>[];
    final one = _only[name];
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Row(children: [
          Ic(r == null ? 'lock' : kindIcon(flatKind(r)), 14, t.ink2),
          const SizedBox(width: 8),
          Expanded(child: Text(name, maxLines: 1, overflow: TextOverflow.ellipsis, style: ui(t, 12.5))),
          if (crit) ...[Tag(tr('sh_crit_mark'), t.warn, strong: true), const SizedBox(width: 6)],
          Btn('', icon: 'x', tip: tr('shs_drop'), quiet: true,
              onTap: _busy ? null : () => setState(() {
                    _names.remove(name);
                    _only.remove(name);
                  })),
        ]),
        // Карточка с несколькими входами: вся или один вход.
        if (accs.length > 1)
          Padding(
            padding: const EdgeInsets.only(left: 22, top: 3, bottom: 2),
            child: Wrap(spacing: 6, runSpacing: 4, children: [
              FChip(trs('shs_all', accs.length), one == null, quiet: true,
                  onTap: () => setState(() => _only.remove(name))),
              FChip(tr('shs_one'), one != null, quiet: true,
                  onTap: () => setState(() => _only[name] = one ?? (r!.primaryAccess ?? accs.first).id)),
            ]),
          ),
        for (final a in accs) _accRow(t, r!, a, one),
      ]),
    );
  }

  /// Вход карточки строкой: вид, подпись, логин@адрес и что едет с ним —
  /// закрытый ключ, код 2FA, касание. В режиме «один вход» строка
  /// выбирается нажатием, невыбранные — приглушены.
  Widget _accRow(Tk t, VaultRecord r, Access a, String? one) {
    final on = one == null || one == a.id;
    final addr = a.addr.trim().isNotEmpty ? a.addr.trim() : r.addr.trim();
    final who = a.username.isEmpty ? addr : (addr.isEmpty ? a.username : '${a.username}@$addr');
    final title = [if (a.label.isNotEmpty) a.label, if (who.isNotEmpty) who].join(' · ');
    final row = Padding(
      padding: const EdgeInsets.only(left: 22, top: 2, bottom: 2),
      child: Row(children: [
        Ic(one == null ? kindIcon(accKind(r, a)) : (on ? 'check' : 'dash'), 12, on ? t.acc : t.ink3),
        const SizedBox(width: 7),
        Expanded(child: Text(title.isEmpty ? a.kind : title, maxLines: 1, overflow: TextOverflow.ellipsis,
            style: mono(t, 10.5, color: on ? t.ink2 : t.ink3))),
        if (a.hasKey) ...[const SizedBox(width: 5), Tooltip(message: tr('shs_has_key'), child: Ic('key', 12, t.ink3))],
        if (a.hasCode) ...[const SizedBox(width: 5), Tooltip(message: tr('shs_has_code'), child: Ic('clock', 12, t.ink3))],
        if (a.crit) ...[const SizedBox(width: 5), Tooltip(message: tr('sh_crit_mark'), child: Ic('touch', 12, t.warn))],
      ]),
    );
    if (one == null) return row;
    return InkWell(onTap: () => setState(() => _only[r.name] = a.id), borderRadius: BorderRadius.circular(6),
        child: Opacity(opacity: on ? 1 : .5, child: row));
  }

  Widget _personRow(Tk t, Map<String, dynamic> p, {bool on = false, VoidCallback? onTap}) {
    final row = Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(children: [
        Lead('user', on: on),
        const SizedBox(width: 10),
        Expanded(
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(personLabel(p), maxLines: 1, overflow: TextOverflow.ellipsis, style: ui(t, fBody, weight: 600)),
            Text(personContacts(p), maxLines: 1, overflow: TextOverflow.ellipsis,
                style: ui(t, fMeta, color: t.ink3)),
          ]),
        ),
      ]),
    );
    if (onTap == null) return row;
    return InkWell(onTap: onTap, borderRadius: BorderRadius.circular(8), child: row);
  }

  /// Список людей с поиском: ищем по ФИО, должности и контактам.
  Widget _picker(Tk t) {
    final q = _q.trim().toLowerCase();
    final list = [
      for (final p in _people)
        if (q.isEmpty || '${personLabel(p)} ${personContacts(p)}'.toLowerCase().contains(q)) p,
    ];
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      if (_people.length > 3) ...[
        FindField(hint: tr('ppl_find'), onChanged: (v) => setState(() => _q = v)),
        const SizedBox(height: 4),
      ],
      if (_people.isEmpty)
        Text(tr('ppl_empty_short'), style: ui(t, fMeta, color: t.ink3))
      else
        ConstrainedBox(
          constraints: const BoxConstraints(maxHeight: 132),
          child: ListView(shrinkWrap: true, padding: EdgeInsets.zero, children: [
            for (final p in list) _personRow(t, p, onTap: () => setState(() => _pick(p))),
          ]),
        ),
    ]);
  }

  /// Способ строкой: кружок выбора, подпись, «рекомендуется». Недоступный
  /// — приглушён, причина в подсказке и строкой под списком.
  Widget _wayRow(Tk t, (String, String, String, String) w) {
    final why = _whyWay(w);
    final on = _way == w.$1 && why == null;
    final row = Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(children: [
        AnimatedContainer(
          duration: const Duration(milliseconds: 160),
          width: 14, height: 14,
          decoration: BoxDecoration(
            shape: BoxShape.circle,
            border: Border.all(color: on ? t.acc : t.ink3, width: on ? 4.5 : 1.3),
          ),
        ),
        const SizedBox(width: 9),
        Flexible(
          // В узком окне рядом с «рекомендуется» подпись — в две строки.
          child: Text(tr(w.$4), maxLines: 2, overflow: TextOverflow.ellipsis,
              style: ui(t, fBody, weight: on ? 600 : 400, color: on ? t.ink : t.ink2)),
        ),
        if (w.$1 == 'tg_mail') ...[const SizedBox(width: 8), Tag(tr('shs_w_rec'), t.ok, strong: true)],
      ]),
    );
    return Tooltip(
      message: why ?? '',
      waitDuration: const Duration(milliseconds: 400),
      child: why != null
          ? Opacity(opacity: .4, child: row)
          : InkWell(
              onTap: _busy ? null : () => setState(() {
                    if (_way != w.$1) _consent = false;
                    _way = w.$1;
                  }),
              borderRadius: BorderRadius.circular(6),
              child: row),
    );
  }

  /// Почему часть способов недоступна — каждая причина один раз.
  List<Widget> _offNotes(Tk t) {
    if (_person == null) return const [];
    final whys = <String>{for (final w in shareWays) ?_whyWay(w)};
    return [
      for (final why in whys)
        Padding(
          padding: const EdgeInsets.only(left: 23, top: 2),
          child: Text(trs('shs_off', '${why[0].toLowerCase()}${why.substring(1)}'), maxLines: 2,
              style: ui(t, fMeta, color: t.ink3)),
        ),
    ];
  }

  /// Куда уйдёт: «Файл · Иван П. · main», «Пароль · ivan@…»; одним
  /// сообщением — одна строка.
  Widget _dests(Tk t, (String, String, String, String) w, bool narrow) {
    Widget line(String label, String kind) => Padding(
          padding: const EdgeInsets.only(left: 23, top: 3),
          child: Text.rich(
            TextSpan(children: [
              TextSpan(text: '$label  ', style: ui(t, fMeta, color: t.ink3)),
              TextSpan(text: _dest(kind), style: ui(t, fMeta, color: t.ink2)),
            ]),
            maxLines: narrow ? 2 : 1, overflow: TextOverflow.ellipsis,
          ),
        );
    return Padding(
      padding: const EdgeInsets.only(top: 4),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        if (wayTogether(w.$1))
          line(tr('shs_both'), w.$2)
        else ...[
          line(tr('shs_file'), w.$2),
          line(tr('shs_phrase'), w.$3),
        ],
      ]),
    );
  }
}

/// Выбор записей для передачи: поиск и отметки. Служебные (токены ботов,
/// пароли ящиков) в список не идут — их не передают людям.
Future<List<String>?> pickRecords(BuildContext context, AppModel model, List<String> already) {
  final t = Theme.of(context).extension<Tk>()!;
  final picked = <String>{...already};
  var q = '';
  return sheet<List<String>>(context, StatefulBuilder(builder: (context, set) {
    final all = [
      for (final r in model.records)
        if (!r.service && (q.isEmpty || fuzzyHit('${r.name} ${r.username} ${r.addr}'.toLowerCase(), q))) r,
    ];
    return Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('shs_pick_t'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 10),
      FindField(hint: tr('shs_pick_find'), onChanged: (v) => set(() => q = v.trim().toLowerCase())),
      const SizedBox(height: 6),
      Flexible(
        child: ListView(shrinkWrap: true, children: [
          for (final r in all)
            InkWell(
              onTap: () => set(() {
                if (!picked.remove(r.name)) picked.add(r.name);
              }),
              borderRadius: BorderRadius.circular(7),
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 5, horizontal: 4),
                child: Row(children: [
                  Ic(picked.contains(r.name) ? 'check' : 'dash', 13, picked.contains(r.name) ? t.acc : t.ink3),
                  const SizedBox(width: 8),
                  Expanded(child: Text(r.name, style: ui(t, 12.5), overflow: TextOverflow.ellipsis)),
                  if (r.crit) Text(tr('sh_crit_mark'), style: ui(t, 10.5, color: t.warn)),
                ]),
              ),
            ),
        ]),
      ),
      const SizedBox(height: 12),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn('${tr('shs_pick_go')} · ${picked.length}', solid: true, sm: false,
            onTap: () => Navigator.of(context).pop([
                  for (final r in model.records) if (picked.contains(r.name)) r.name,
                ])),
      ]),
    ]);
  }));
}

/// Карточка человека: новая или правка. Ответ — сохранённая карточка.
Future<Map<String, dynamic>?> personSheet(BuildContext context, AppModel model,
    {Map<String, dynamic>? person}) =>
    sheet<Map<String, dynamic>>(context, _PersonBody(model: model, person: person));

class _PersonBody extends StatefulWidget {
  final AppModel model;
  final Map<String, dynamic>? person;
  const _PersonBody({required this.model, this.person});

  @override
  State<_PersonBody> createState() => _PersonBodyState();
}

class _PersonBodyState extends State<_PersonBody> {
  late final _name = TextEditingController(text: '${widget.person?['name'] ?? ''}');
  late final _pos = TextEditingController(text: '${widget.person?['position'] ?? ''}');
  late final _mail = TextEditingController(text: '${widget.person?['email'] ?? ''}');
  late final _note = TextEditingController(text: '${widget.person?['note'] ?? ''}');
  late final _git = TextEditingController(text: '${widget.person?['git_login'] ?? ''}');
  late final _ssh = TextEditingController(text: '${widget.person?['ssh_pubkey'] ?? ''}');
  late Map<String, dynamic>? _tg =
      (widget.person?['telegram'] as Map?)?.cast<String, dynamic>();
  _Channels? _ch;
  bool _busy = false;
  /// «Удалить» нажали один раз — второй удаляет.
  bool _delAsk = false;
  String? _err;

  Future<void> _delete() async {
    if (!_delAsk) {
      setState(() => _delAsk = true);
      return;
    }
    setState(() => _busy = true);
    final r = await widget.model.personDelete('${widget.person!['id']}');
    if (!mounted) return;
    if (r['ok'] == true) {
      Navigator.of(context).pop({'deleted': true});
      return;
    }
    setState(() {
      _busy = false;
      _err = errOf(r);
    });
  }

  @override
  void initState() {
    super.initState();
    _Channels.load(widget.model).then((c) {
      if (mounted) setState(() => _ch = c);
    });
  }

  @override
  void dispose() {
    for (final c in [_name, _pos, _mail, _note, _git, _ssh]) {
      c.dispose();
    }
    super.dispose();
  }

  Future<void> _pickChat(String account) async {
    final c = await pickChat(context, widget.model, account);
    if (c == null || !mounted) return;
    setState(() => _tg = {'account': account, 'chat': '${c['id']}', 'title': '${c['title'] ?? ''}'});
  }

  Future<void> _save() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _err = null;
    });
    final r = await widget.model.personSave({
      'id': widget.person?['id'] ?? '',
      'name': _name.text.trim(),
      'position': _pos.text.trim(),
      'email': _mail.text.trim(),
      'note': _note.text.trim(),
      // Логин в Git и открытые ключи SSH — справочно: раздача ключа
      // сотрудника на серверы будет отдельным шагом и возьмёт их отсюда.
      'git_login': _git.text.trim(),
      'ssh_pubkey': _ssh.text.trim(),
      'telegram': ?_tg,
    });
    if (!mounted) return;
    if (r['ok'] == true) {
      Navigator.of(context).pop((r['person'] as Map).cast<String, dynamic>());
      return;
    }
    setState(() {
      _busy = false;
      _err = errOf(r);
    });
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final ch = _ch;
    Widget field(String label, TextEditingController c, String hint, {bool focus = false, bool mono_ = false,
            int lines = 1}) =>
        Padding(
          padding: const EdgeInsets.only(top: 8),
          child: Row(crossAxisAlignment: lines > 1 ? CrossAxisAlignment.start : CrossAxisAlignment.center,
              children: [
            SizedBox(
                width: 84,
                child: Padding(
                  padding: EdgeInsets.only(top: lines > 1 ? 9 : 0),
                  child: Text(label, style: ui(t, fMeta, color: t.ink2)),
                )),
            Expanded(
              child: TextField(controller: c, autofocus: focus, enabled: !_busy,
                  minLines: lines > 1 ? 2 : 1, maxLines: lines,
                  style: mono_ ? mono(t, 10.5) : ui(t, 12.5),
                  cursorColor: t.acc, decoration: fieldDeco(t, hint)),
            ),
          ]),
        );
    return Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(widget.person == null ? tr('ppl_new') : tr('ppl_edit_t'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 4),
      Text(tr('ppl_edit_s'), style: ui(t, fMeta, color: t.ink3)),
      Flexible(
        child: SingleChildScrollView(
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            field(tr('ppl_f_name'), _name, tr('ppl_f_name_h'), focus: widget.person == null),
            field(tr('acc_pos'), _pos, tr('acc_pos_hint')),
            field(tr('acc_mail'), _mail, tr('ppl_f_mail_h')),
            Padding(
              padding: const EdgeInsets.only(top: 10),
              child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                SizedBox(
                    width: 84,
                    child: Padding(
                      padding: const EdgeInsets.only(top: 6),
                      child: Text(tr('acc_tg'), style: ui(t, fMeta, color: t.ink2)),
                    )),
                Expanded(
                  child: _tg != null
                      ? Row(children: [
                          Ic('plane', 14, t.acc),
                          const SizedBox(width: 6),
                          Expanded(
                            child: Text(
                                '${'${_tg!['title'] ?? ''}'.isNotEmpty ? _tg!['title'] : _tg!['chat']} · ${ch?.tg['${_tg!['account']}'] ?? _tg!['account']}',
                                maxLines: 1, overflow: TextOverflow.ellipsis, style: ui(t, 12.5)),
                          ),
                          Btn('', icon: 'x', tip: tr('ppl_tg_drop'), quiet: true,
                              onTap: _busy ? null : () => setState(() => _tg = null)),
                        ])
                      : ch == null
                          ? Text('…', style: ui(t, fMeta, color: t.ink3))
                          : ch.tg.isEmpty
                              ? Text(tr('acc_tg_none'), style: ui(t, fMeta, color: t.ink3))
                              : Wrap(spacing: 6, runSpacing: 6, children: [
                                  for (final e in ch.tg.entries)
                                    Btn(ch.tg.length == 1 ? tr('ppl_tg_pick') : e.value, icon: 'plane',
                                        onTap: _busy ? null : () => _pickChat(e.key)),
                                ]),
                ),
              ]),
            ),
            field(tr('ppl_f_git'), _git, tr('acc_pos_hint')),
            field(tr('ppl_f_ssh'), _ssh, tr('ppl_f_ssh_h'), mono_: true, lines: 4),
            field(tr('ppl_f_note'), _note, tr('acc_pos_hint')),
            if (_err != null) ...[
              const SizedBox(height: 8),
              Text(_err!, style: ui(t, 12.5, color: t.crit)),
            ],
          ]),
        ),
      ),
      if (_delAsk) ...[
        const SizedBox(height: 8),
        Text(tr('ppl_del_q'), style: ui(t, fMeta, color: t.ink2)),
      ],
      const SizedBox(height: 14),
      Row(children: [
        if (widget.person != null)
          Btn(_delAsk ? tr('ppl_del_yes') : tr('delete'), danger: true, sm: false, onTap: _busy ? null : _delete),
        const Spacer(),
        Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn(tr('save'), icon: 'check', solid: true, sm: false, onTap: _busy ? null : _save),
      ]),
    ]);
  }
}

/// Выбрать чат аккаунта (или бота): поиск по названию.
Future<Map<String, dynamic>?> pickChat(BuildContext context, AppModel model, String account) async {
  final t = Theme.of(context).extension<Tk>()!;
  final chats = await model.tgChats(account: account, limit: 200);
  if (!context.mounted) return null;
  var q = '';
  return sheet<Map<String, dynamic>>(context, StatefulBuilder(builder: (context, set) {
    final list = [
      for (final c in chats)
        if (q.isEmpty || '${c['title'] ?? ''}'.toLowerCase().contains(q)) c,
    ];
    return Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('ppl_chat_t'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 10),
      FindField(hint: tr('ppl_chat_find'), onChanged: (v) => set(() => q = v.trim().toLowerCase())),
      const SizedBox(height: 6),
      if (chats.isEmpty)
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 10),
          child: Text(tr('ppl_chat_none'), style: ui(t, fMeta, color: t.ink3)),
        )
      else
        Flexible(
          child: ListView(shrinkWrap: true, children: [
            for (final c in list)
              InkWell(
                onTap: () => Navigator.of(context).pop(c),
                borderRadius: BorderRadius.circular(7),
                child: Padding(
                  padding: const EdgeInsets.symmetric(vertical: 6, horizontal: 4),
                  child: Row(children: [
                    Ic(c['kind'] == 'private' ? 'user' : 'group', 13, t.ink2),
                    const SizedBox(width: 8),
                    Expanded(child: Text('${c['title'] ?? c['id']}', style: ui(t, 12.5), overflow: TextOverflow.ellipsis)),
                  ]),
                ),
              ),
          ]),
        ),
      const SizedBox(height: 12),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop()),
      ]),
    ]);
  }));
}

/// Есть ли в передаче записи критичное: вся карточка — любой критичный
/// вход; «только этот вход» ([only]) — он сам.
bool shareCrit(VaultRecord r, String? only) {
  if (only != null) {
    final a = r.creds.where((x) => x.id == only).firstOrNull;
    if (a != null) return a.crit;
  }
  return r.crit || r.creds.any((a) => a.crit);
}

/// Прежний путь: файл на диск, пароль один раз на экран. Критичные
/// записи распечатываются как «Показать» — по PIN (и касанию).
Future<void> shareToFile(BuildContext context, AppModel model, List<String> names,
    {Map<String, String> only = const {}}) async {
  if (names.isEmpty) return;
  List<int> digits = const [];
  if (model.records.any((r) => names.contains(r.name) && shareCrit(r, only[r.name]))) {
    final d = await askPin(context, tr('crit_rec'), tr('sh_pin_s'), token: model.status.isToken);
    if (d == null || !context.mounted) return;
    digits = d;
  }
  final dir = await plat.pickFolder(tr('sh_where'));
  if (dir == null || !context.mounted) return;
  final path = '$dir/xfloat-peredacha.xfs';
  final r = await model.shareExport(names, path, digits: digits.isEmpty ? null : digits, only: only);
  if (!context.mounted) return;
  if (r['ok'] != true) {
    toast(context, errOf(r));
    return;
  }
  await plat.revealFile(path);
  if (!context.mounted) return;
  await _phraseSheet(context, r['phrase'] as String? ?? '', tr('sh_done_t'),
      trs('sh_done_s', '${r['records']}'), (r['skipped_files'] as List?)?.cast<String>() ?? const []);
}

/// Фраза — один раз, крупно. Дальше она живёт только у человека.
Future<void> _phraseSheet(BuildContext context, String phrase, String title, String sub,
    List<String> skipped) {
  final t = Theme.of(context).extension<Tk>()!;
  return sheet(context, Column(mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    Text(title, style: ui(t, 15, weight: 600)),
    const SizedBox(height: 7),
    Text(sub, style: ui(t, 12.5, color: t.ink2)),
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
    Text(tr('sh_warn'), style: ui(t, 11.5, color: t.warn)),
    if (skipped.isNotEmpty) ...[
      const SizedBox(height: 6),
      Text('${tr('sh_skipped')}: ${skipped.join(', ')}', style: ui(t, 11.5, color: t.ink3)),
    ],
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
