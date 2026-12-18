import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../tabs.dart';
import '../theme.dart';
import '../widgets/kit.dart';
import '../widgets/ui.dart';
import 'google_connect.dart';
import 'mail_connect.dart';
import 'mail_rules.dart';
import 'tg_connect.dart';

class CommPane extends StatefulWidget {
  final AppModel model;
  final bool compact;
  const CommPane({super.key, required this.model, required this.compact});

  @override
  State<CommPane> createState() => _CommPaneState();
}

/// Задевает ли выдача аккаунт: «*», «id», «id/…», а у аккаунта по
/// умолчанию — и старые пункты без «/». Та же логика, что у службы
/// (tg_user::list_touches) — иначе карточка и шлюз разошлись бы.
bool commTouches(List items, String id, {bool bare = false}) {
  final a = id.toLowerCase();
  return items.any((x) {
    final s = x.toString().trim().toLowerCase();
    return s == '*' || s == a || s.startsWith('$a/') || (bare && s.isNotEmpty && !s.contains('/'));
  });
}

class _CommPaneState extends State<CommPane> {
  Map<String, dynamic>? _tg;
  List<Map<String, dynamic>>? _mail;
  Map<String, dynamic>? _gg;
  /// Раздел узкого окна: tg | mail | google.
  String _seg = 'tg';
  final Map<String, int> _chats = {};
  /// Что переспрашиваем: `off:id`, `del:id`, `bot:id`, `mail:id`.
  String? _ask;
  final Map<String, (bool, String)> _mailRes = {};
  final Set<String> _testing = {};

  AppModel get m => widget.model;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final tg = await m.tgAccounts();
    final mail = await m.mailAccounts();
    final gg = await m.googleStatus();
    if (!mounted) return;
    setState(() {
      _tg = tg;
      _mail = mail;
      _gg = gg;
    });
    // Сколько чатов — только у подключённых: за этим служба ходит в сеть.
    for (final a in _list(tg, 'accounts')) {
      if (a['state'] != 'ready') continue;
      final id = '${a['account']}';
      final n = (await m.tgChats(account: id, limit: 200)).length;
      if (!mounted) return;
      setState(() => _chats[id] = n);
    }
  }

  static List<Map<String, dynamic>> _list(Map<String, dynamic>? v, String k) =>
      [for (final x in (v?[k] as List? ?? const [])) if (x is Map<String, dynamic>) x];

  /// Агенты, которым сейчас открыт ресурс: имя или «любой агент».
  List<String> _agents(String res, String id, {bool bare = false}) {
    final grants = (m.aiGrant?['grants'] as List? ?? const []).whereType<Map>();
    return [
      for (final g in grants)
        if (commTouches(g[res] as List? ?? const [], id, bare: bare))
          ((g['who'] as String?) ?? '').isEmpty ? tr('cm_any_agent') : g['who'] as String,
    ];
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return ListenableBuilder(
      listenable: m,
      builder: (context, _) {
        final users = _list(_tg, 'accounts');
        final bots = _list(_tg, 'bots');
        final mail = _mail ?? const <Map<String, dynamic>>[];
        final gg = _list(_gg, 'accounts');
        final pad = widget.compact ? 14.0 : 22.0;
        // Каждый раздел — один блок-стекло, как группы в Настройках и
        // карточки в «Доступах»: заголовок с пояснением и «Добавить»
        // внутри, строки — через тонкий разделитель. Пустой раздел —
        // тот же блок с одной строкой, а не голый текст на фоне.
        final tgUsers = _block(t,
            icon: 'plane',
            title: tr('cm_users'),
            hint: tr('cm_users_s'),
            n: users.length,
            onAdd: _addAccount,
            empty: _tg == null
                ? null
                : _tg!['installed'] == false
                    ? _note(t, (_tg!['error'] as String?) ?? '', t.warn)
                    : users.isEmpty
                        ? _note(t, tr('cm_users_none'), t.ink3)
                        : null,
            rows: [for (final (i, a) in users.indexed) _user(t, a, i == 0)]);
        final tgBots = _block(t,
            icon: 'prompt',
            title: tr('cm_bots'),
            hint: tr('cm_bots_s'),
            n: bots.where((b) => b['notify'] != true).length,
            onAdd: _addBot,
            empty: _tg != null && !bots.any((b) => b['notify'] != true)
                ? _note(t, tr('cm_bots_none'), t.ink3)
                : null,
            rows: [for (final b in bots) _bot(t, b)]);
        final boxes = _block(t,
            icon: 'mail',
            title: tr('acc_mail'),
            hint: tr('cm_mail_s'),
            n: mail.length,
            onAdd: () => _sheetThenLoad(() => mailAccountsSheet(context, m, add: true)),
            empty: _mail != null && mail.isEmpty ? _note(t, tr('ml_empty'), t.ink3) : null,
            rows: [for (final a in mail) _box(t, a)]);
        final google = _block(t,
            icon: 'cloud',
            title: tr('gg_title'),
            hint: tr('gg_block_s'),
            n: gg.length,
            onAdd: () => _sheetThenLoad(() => googleConnectSheet(context, m)),
            empty: _gg != null && gg.isEmpty ? _note(t, tr('gg_none'), t.ink3) : null,
            rows: [for (final a in gg) _google(t, a)]);
        final head = Row(children: [
          Text(tr('tab_comm'), style: ui(t, 22, weight: 600)),
          const Spacer(),
          Btn('', icon: 'rotate', tip: tr('acc_reload'), onTap: _load),
        ]);
        if (widget.compact) {
          Widget seg(String id, String label, String icon) =>
              FChip(label, _seg == id, icon: icon, onTap: () => setState(() => _seg = id));
          return ListView(
            padding: EdgeInsets.fromLTRB(pad, 14, pad, 24),
            children: [
              head,
              const SizedBox(height: 8),
              Wrap(spacing: 6, runSpacing: 6, children: [
                seg('tg', tr('acc_tg'), 'plane'),
                seg('mail', tr('acc_mail'), 'mail'),
                seg('google', tr('gg_title'), 'cloud'),
              ]),
              ...switch (_seg) {
                'mail' => [boxes],
                'google' => [google],
                _ => [tgUsers, tgBots],
              },
            ],
          );
        }
        return ListView(
          padding: EdgeInsets.fromLTRB(pad, 14, pad, 24),
          children: [
            head,
            const SizedBox(height: 4),
            Text(tr('cm_sub'), style: ui(t, fMeta, color: t.ink3)),
            Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [tgUsers, tgBots])),
              const SizedBox(width: 14),
              Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [boxes, google])),
            ]),
          ],
        );
      },
    );
  }

  /// Раздел-блок: значок, название со счётом и пояснением, «Добавить»;
  /// ниже — строки или одна строка «пока пусто».
  Widget _block(Tk t,
      {required String icon,
      required String title,
      required String hint,
      required int n,
      required VoidCallback onAdd,
      Widget? empty,
      required List<Widget> rows}) {
    final compact = widget.compact;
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
              if (!compact)
                Text(hint, maxLines: 1, overflow: TextOverflow.ellipsis,
                    style: ui(t, fMeta, color: t.ink3)),
            ]),
          ),
          const SizedBox(width: 8),
          // В узком окне — только «+»: название раздела важнее подписи.
          compact
              ? Btn('', icon: 'plus', tip: tr('add'), onTap: onAdd)
              : Btn(tr('add'), icon: 'plus', onTap: onAdd),
        ]),
        if (body.isNotEmpty) const SizedBox(height: 8),
        for (final w in body) ...[
          Container(height: 1, color: t.lineSoft),
          w,
        ],
      ]),
    );
  }

  Widget _note(Tk t, String text, Color c) => Padding(
        padding: const EdgeInsets.fromLTRB(kLead + 10, 9, 0, 5),
        child: Text(text, style: ui(t, fMeta, color: c)),
      );

  /// Карточка: значок, имя, строка подробностей, агенты, действия. Если
  /// её переспрашивают — вместо действий «Отмена» и опасная кнопка.
  Widget _card(Tk t,
      {required String icon,
      required bool on,
      required String title,
      required String meta,
      Color? metaColor,
      String? metaTip,
      List<String> agents = const [],
      bool showClosed = true,
      required List<Widget> actions,
      String? askKey,
      String? askText,
      String? askYes,
      VoidCallback? onYes}) {
    final asking = askKey != null && _ask == askKey;
    final compact = widget.compact;
    final who = agents.isEmpty
        ? (showClosed ? TextSpan(text: '${tr('cm_closed')} · ', style: ui(t, fMeta, color: t.ink3)) : null)
        : TextSpan(text: '${agents.join(', ')} · ', style: ui(t, fMeta, weight: 600, color: t.acc));
    Widget metaLine({bool withWho = false}) {
      final w = Text.rich(
          TextSpan(children: [
            if (withWho && who != null) who,
            TextSpan(text: meta, style: ui(t, fMeta, color: metaColor ?? t.ink3)),
          ]),
          maxLines: 1,
          overflow: TextOverflow.ellipsis);
      return metaTip == null ? w : Tooltip(message: metaTip, waitDuration: const Duration(milliseconds: 400), child: w);
    }
    final titleText = Text(title, maxLines: 1, overflow: TextOverflow.ellipsis,
        style: ui(t, fBody, weight: 600));
    return Padding(
      padding: EdgeInsets.symmetric(vertical: compact ? 6 : 8),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Row(children: [
          Lead(icon, on: on),
          const SizedBox(width: 10),
          Expanded(
            child: compact
                ? titleText
                : Column(crossAxisAlignment: CrossAxisAlignment.start, children: [titleText, metaLine()]),
          ),
          const SizedBox(width: 6),
          if (asking) ...[
            Btn(tr('cancel'), quiet: true, onTap: () => setState(() => _ask = null)),
            const SizedBox(width: 6),
            Btn(askYes ?? tr('delete'), danger: true, onTap: () {
              setState(() => _ask = null);
              onYes?.call();
            }),
          ] else
            for (final (i, a) in actions.indexed) ...[
              if (i > 0) const SizedBox(width: 6),
              a,
            ],
        ]),
        if (asking && askText != null)
          Padding(
            padding: const EdgeInsets.only(top: 6, left: kLead + 10),
            child: Text(askText, style: ui(t, fMeta, color: t.ink2)),
          )
        else if (compact)
          Padding(
            padding: const EdgeInsets.only(top: 3),
            child: metaLine(withWho: true),
          )
        else if (agents.isNotEmpty || showClosed)
          Padding(
            padding: const EdgeInsets.only(top: 6, left: kLead + 10),
            child: Wrap(spacing: 5, runSpacing: 4, children: [
              if (agents.isEmpty) Tag(tr('cm_closed'), t.ink3),
              for (final a in agents) Tag(a, t.acc, strong: true),
            ]),
          ),
      ]),
    );
  }

  // ── Telegram: аккаунты ──

  Widget _user(Tk t, Map<String, dynamic> a, bool isDefault) {
    final id = '${a['account']}';
    final st = (a['state'] as String?) ?? 'off';
    final ready = st == 'ready';
    final me = (a['me'] as Map?) ?? const {};
    final name = ((a['title'] as String?) ?? '').isNotEmpty
        ? a['title'] as String
        : ((me['name'] as String?) ?? '').isNotEmpty
            ? me['name'] as String
            : id;
    final err = (a['error'] as String?) ?? '';
    // Переспрашиваем ли эту карточку — и о чём: отключить или удалить.
    final mode = _ask == 'off:$id' ? 'off' : _ask == 'del:$id' ? 'del' : null;
    final meta = [
      id,
      if ((me['username'] as String?)?.isNotEmpty == true) '@${me['username']}',
      if ((me['phone_masked'] as String?)?.isNotEmpty == true) me['phone_masked'] as String,
      switch (st) {
        'ready' => tr('cm_st_ready'),
        'need_phone' || 'need_code' || 'need_password' => tr('cm_st_wait'),
        'error' => err.isEmpty ? tr('tgu_off') : err,
        _ => tr('tgu_off').toLowerCase(),
      },
      if (ready && _chats[id] != null) tr('cm_chats').replaceAll('%n', '${_chats[id]}'),
    ].join(' · ');
    return _card(t,
        icon: 'user',
        on: ready,
        title: name,
        meta: meta,
        metaColor: st == 'error' ? t.crit : null,
        agents: _agents('tg', id, bare: isDefault),
        askKey: mode == null ? null : _ask,
        askText: mode == 'off' ? tr('cm_off_q') : tr('cm_del_q'),
        askYes: mode == 'off' ? tr('cm_off') : tr('delete'),
        onYes: () async {
          final r = mode == 'off' ? await m.tgLogout(account: id) : await m.tgRemove(id);
          if (mounted && r['ok'] != true) toast(context, errOf(r));
          if (mounted && r['warning'] is String) toast(context, r['warning'] as String);
          _load();
        },
        actions: [
          if (ready)
            Btn(tr('cm_off'), onTap: () => setState(() => _ask = 'off:$id'))
          else
            Btn(tr('tgu_connect'), solid: true,
                onTap: () => _sheetThenLoad(() => tgConnectSheet(context, m, account: id))),
          Btn('', icon: 'x', tip: tr('delete'), onTap: () => setState(() => _ask = 'del:$id')),
        ]);
  }

  Future<void> _sheetThenLoad(Future<void> Function() open) async {
    await open();
    if (mounted) _load();
  }

  InputDecoration _deco(Tk t, String hint) => InputDecoration(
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

  Future<void> _addAccount() async {
    final t = Theme.of(context).extension<Tk>()!;
    final ctrl = TextEditingController();
    final title = await sheet<String>(context, Builder(builder: (context) => Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('cm_acc_new'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 4),
      Text(tr('cm_acc_new_s'), style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 12),
      TextField(controller: ctrl, autofocus: true, style: ui(t, 12.5), cursorColor: t.acc,
          onSubmitted: (v) => Navigator.of(context).pop(v), decoration: _deco(t, tr('cm_acc_title'))),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn(tr('next'), icon: 'check', solid: true, sm: false,
            onTap: () => Navigator.of(context).pop(ctrl.text)),
      ]),
    ])));
    ctrl.dispose();
    if (title == null || !mounted) return;
    final r = await m.tgAdd(title.trim());
    if (!mounted) return;
    final id = r['account'] as String?;
    if (id == null) {
      toast(context, errOf(r));
      return;
    }
    await _sheetThenLoad(() => tgConnectSheet(context, m, account: id));
  }

  // ── Telegram: боты ──

  Widget _bot(Tk t, Map<String, dynamic> b) {
    final id = '${b['account']}';
    final user = (b['username'] as String?) ?? '';
    final notify = b['notify'] == true;
    final title = user.isNotEmpty ? '@$user' : ((b['title'] as String?) ?? id);
    if (notify) {
      return _card(t,
          icon: 'shield',
          on: true,
          title: title,
          meta: tr('cm_notify'),
          metaTip: tr('cm_notify_tip'),
          showClosed: false,
          actions: [Btn(tr('open'), onTap: () => m.openTab(Tabs.set))]);
    }
    final n = (b['chats'] as num?)?.toInt() ?? 0;
    return _card(t,
        icon: 'prompt',
        on: true,
        title: title,
        meta: [id, if (((b['title'] as String?) ?? '').isNotEmpty) b['title'] as String,
            tr('cm_chats').replaceAll('%n', '$n')].join(' · '),
        agents: _agents('tg', id),
        askKey: _ask == 'bot:$id' ? _ask : null,
        askText: tr('cm_bot_del_q'),
        onYes: () async {
          final r = await m.tgBotRemove(id);
          if (mounted && r['ok'] != true) toast(context, errOf(r));
          _load();
        },
        actions: [
          Btn('', icon: 'x', tip: tr('delete'), onTap: () => setState(() => _ask = 'bot:$id')),
        ]);
  }

  Future<void> _addBot() async {
    final t = Theme.of(context).extension<Tk>()!;
    final ctrl = TextEditingController();
    var busy = false;
    String? err;
    await sheet(context, StatefulBuilder(builder: (context, set) {
      Future<void> go() async {
        if (busy || ctrl.text.trim().isEmpty) return;
        set(() {
          busy = true;
          err = null;
        });
        final r = await m.tgBotAdd(ctrl.text);
        if (!context.mounted) return;
        if (r['ok'] == true) {
          ctrl.clear();
          toast(context, tr('cm_bot_added'));
          Navigator.of(context).pop();
          return;
        }
        set(() {
          busy = false;
          err = errOf(r);
        });
      }

      return Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('cm_bot_new'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 4),
        Text(tr('cm_bot_new_s'), style: ui(t, 12.5, color: t.ink2)),
        const SizedBox(height: 12),
        TextField(controller: ctrl, autofocus: true, obscureText: true, enabled: !busy,
            style: mono(t, 12.5), cursorColor: t.acc, onSubmitted: (_) => go(),
            decoration: _deco(t, tr('cm_bot_tok'))),
        if (err != null) ...[
          const SizedBox(height: 8),
          Text(err!, style: ui(t, 12.5, color: t.crit)),
        ],
        const SizedBox(height: 14),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop()),
          const SizedBox(width: 8),
          Btn(busy ? tr('tgu_busy') : tr('add'), icon: 'plus', solid: true, sm: false,
              onTap: busy ? null : go),
        ]),
      ]);
    }));
    ctrl.dispose();
    if (mounted) _load();
  }

  // ── Почта ──

  Widget _box(Tk t, Map<String, dynamic> a) {
    final id = '${a['id'] ?? ''}';
    final email = '${a['email'] ?? ''}';
    final title = '${a['title'] ?? ''}'.isNotEmpty ? '${a['title']}' : email;
    final res = _mailRes[id];
    // Сервер: у ящика EWS — хост из адреса веб-службы.
    final server = a['protocol'] == 'ews'
        ? '${a['ews_url'] ?? ''}'.replaceFirst(RegExp(r'^https?://'), '').split('/').first
        : '${a['imap_host'] ?? ''}';
    final meta = res?.$2 ?? [id, email, server].where((x) => x.isNotEmpty).join(' · ');
    final rules = (a['rules'] as List? ?? const []).length;
    return _card(t,
        icon: mailIconOf('$email $server'),
        on: res?.$1 == true,
        title: title,
        meta: meta,
        metaColor: res == null ? null : (res.$1 ? t.ok : t.crit),
        agents: _agents('mail', id),
        askKey: _ask == 'mail:$id' ? _ask : null,
        askText: tr('ml_del_q'),
        onYes: () async {
          final r = await m.mailDelete(id);
          if (mounted && r['ok'] != true) toast(context, errOf(r));
          _load();
        },
        actions: [
          // Правила уборки: число на кнопке. В узком окне «Проверить» —
          // значком, иначе четыре кнопки съедали имя ящика целиком.
          if (widget.compact)
            Btn(rules > 0 ? '$rules' : '', icon: 'sliders', tip: tr('mr_rules'),
                onTap: () => _sheetThenLoad(() => mailRulesSheet(context, m, a)))
          else
            Btn(rules > 0 ? '${tr('mr_rules')} $rules' : tr('mr_rules'), icon: 'sliders',
                onTap: () => _sheetThenLoad(() => mailRulesSheet(context, m, a))),
          if (widget.compact)
            Btn(_testing.contains(id) ? '…' : '', icon: _testing.contains(id) ? null : 'check',
                tip: tr('tok_verify'), onTap: _testing.contains(id) ? null : () => _test(id))
          else
            Btn(_testing.contains(id) ? '…' : tr('tok_verify'),
                onTap: _testing.contains(id) ? null : () => _test(id)),
          Btn('', icon: 'pencil', tip: tr('edit'),
              onTap: () => _sheetThenLoad(() => mailAccountsSheet(context, m, edit: a))),
          Btn('', icon: 'x', tip: tr('delete'), onTap: () => setState(() => _ask = 'mail:$id')),
        ]);
  }

  // ── Google ──

  Widget _google(Tk t, Map<String, dynamic> a) {
    final email = '${a['email'] ?? ''}';
    final key = 'gg:$email';
    final res = _mailRes[key];
    final svc = [for (final c in (a['services'] as List? ?? const [])) ggServiceName('$c')];
    final meta = res?.$2 ?? [svc.join(', '), if (a['crit'] == true) tr('gg_crit')].where((x) => x.isNotEmpty).join(' · ');
    return _card(t,
        icon: 'cloud',
        on: res?.$1 ?? true,
        title: email,
        meta: meta,
        metaColor: res == null ? null : (res.$1 ? t.ok : t.crit),
        agents: _agents('google', email),
        askKey: _ask == key ? _ask : null,
        askText: tr('gg_del_q'),
        onYes: () async {
          final r = await m.googleRemove(email);
          if (mounted && r['ok'] != true) toast(context, errOf(r));
          _load();
        },
        actions: [
          Btn('', icon: 'rotate', tip: tr('gg_relogin'),
              onTap: () => _sheetThenLoad(() => googleConnectSheet(context, m, step: 5))),
          if (widget.compact)
            Btn(_testing.contains(key) ? '…' : '', icon: _testing.contains(key) ? null : 'check',
                tip: tr('tok_verify'), onTap: _testing.contains(key) ? null : () => _ggTest(email))
          else
            Btn(_testing.contains(key) ? '…' : tr('tok_verify'),
                onTap: _testing.contains(key) ? null : () => _ggTest(email)),
          Btn('', icon: 'x', tip: tr('delete'), onTap: () => setState(() => _ask = key)),
        ]);
  }

  Future<void> _ggTest(String email) async {
    final key = 'gg:$email';
    setState(() {
      _testing.add(key);
      _mailRes.remove(key);
    });
    final r = await m.googleTest(email);
    if (!mounted) return;
    setState(() {
      _testing.remove(key);
      _mailRes[key] = r['ok'] == true ? (true, tr('gg_ok')) : (false, errOf(r));
    });
  }

  Future<void> _test(String id) async {
    setState(() {
      _testing.add(id);
      _mailRes.remove(id);
    });
    final r = await m.mailTest(id);
    if (!mounted) return;
    setState(() {
      _testing.remove(id);
      _mailRes[id] = r['ok'] == true ? (true, tr('ml_ok')) : (false, errOf(r));
    });
  }
}
