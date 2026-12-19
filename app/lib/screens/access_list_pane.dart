import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import '../theme.dart';
import '../widgets/kit.dart';
import '../widgets/pin_pad.dart';
import '../widgets/token_lead.dart';
import '../widgets/ui.dart';
import 'record_form.dart';
import 'share_sheet.dart';

class AccessListPane extends StatefulWidget {
  final AppModel model;
  final String type; // web · rdp · smb · api
  final bool compact;
  const AccessListPane({super.key, required this.model, required this.type, required this.compact});

  @override
  State<AccessListPane> createState() => _AccessListPaneState();
}

class _AccessListPaneState extends State<AccessListPane> {
  String _q = '';

  @override
  void initState() {
    super.initState();
    widget.model.addListener(_tick);
  }

  @override
  void dispose() {
    widget.model.removeListener(_tick);
    super.dispose();
  }

  void _tick() {
    if (mounted) setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final all = accessesOfType(widget.model.records, widget.type);
    final q = _q.trim().toLowerCase();
    final list = [
      for (final e in all)
        if (q.isEmpty ||
            fuzzyHit('${e.$1.name} ${e.$2?.username ?? e.$1.username} ${e.$2?.addr ?? e.$1.addr} '
                '${e.$2?.label ?? ''} ${e.$2?.usedIn.join(' ') ?? ''} ${e.$1.tag ?? ''}', q))
          e
    ];
    final groups = <String, List<(VaultRecord, Access?)>>{};
    for (final e in list) {
      final p = recPlace(e.$1);
      groups.putIfAbsent(p.isEmpty ? tr('acl_noplace') : p, () => []).add(e);
    }
    return ListView(
      padding: EdgeInsets.fromLTRB(widget.compact ? 14 : 22, 14, widget.compact ? 14 : 22, 24),
      children: [
        Row(crossAxisAlignment: CrossAxisAlignment.baseline, textBaseline: TextBaseline.alphabetic, children: [
          Text(tr(switch (widget.type) {
            'rdp' => 'tab_rdp',
            'smb' => 'tab_smb',
            'api' => 'tab_api',
            _ => 'tab_web',
          }), style: ui(t, 22, weight: 600)),
          const SizedBox(width: 8),
          Text('${all.length}', style: ui(t, 15, color: t.ink3)),
        ]),
        const SizedBox(height: 4),
        Text(tr('acl_sub'), style: ui(t, fMeta, color: t.ink3)),
        const SizedBox(height: 12),
        FindField(hint: tr('find_hint'), onChanged: (v) => setState(() => _q = v)),
        if (list.isEmpty)
          Padding(
            padding: const EdgeInsets.only(top: 24),
            child: Text(tr('nothing'), style: ui(t, 12.5, color: t.ink3)),
          ),
        for (final g in groups.entries) ...[
          SecHead(g.key, count: g.value.length),
          for (final e in g.value) _AccessRow(model: widget.model, r: e.$1, a: e.$2, compact: widget.compact),
        ],
      ],
    );
  }
}

class _AccessRow extends StatelessWidget {
  final AppModel model;
  final VaultRecord r;
  final Access? a;
  /// Узкое окно: вместо двух значков — одна кнопка «Ещё» с тем же меню,
  /// иначе имя входа обрезается до двух слогов.
  final bool compact;
  const _AccessRow({required this.model, required this.r, required this.a, this.compact = false});

  String get _kind => a == null ? flatKind(r) : accKind(r, a!);
  bool get _crit => a?.crit ?? r.crit;
  bool get _hasPass => a?.hasPass ?? r.hasPass;

  Future<List<int>?> _pin(BuildContext context) async {
    if (!_crit) return const [];
    return askPin(context, tr('crit_rec'),
        '«${r.name}» ${tr('v_copy')} — ${presenceHint(model.status)}',
        token: model.status.isToken);
  }

  Future<bool> _copy(BuildContext context, {bool quiet = false}) async {
    final d = await _pin(context);
    if (d == null) return false;
    final res = await model.copy(r, digits: d.isEmpty ? null : d, access: a?.id);
    if (!context.mounted) return false;
    if (res['ok'] != true) {
      toast(context, errFrom(res));
      return false;
    }
    if (!quiet) toast(context, tr('copied'));
    return true;
  }

  /// Войти: сайт — браузером (пароль подставит расширение); удалённый
  /// стол и папка — пароль в буфер, потом клиент, как в карточке.
  Future<void> _enter(BuildContext context) async {
    final kind = _kind;
    final needPass = kind != 'web' && _hasPass;
    if (needPass && !await _copy(context, quiet: true)) return;
    final ok = await model.launch(r, kind, acc: a);
    if (!context.mounted) return;
    toast(context, !ok
        ? '${r.name} — ${model.launchProblem ?? tr('no_app')}'
        : needPass
            ? tr('pw_clip')
            : '${r.name} — ${tr('opening')}');
  }

  /// «Поделиться» этим входом: лист «Поделиться» с карточкой, где заранее
  /// выбран «только этот вход» — переключить на всю карточку можно там же.
  void _share(BuildContext context) => shareSheet(context, model,
      names: [r.name], only: a == null ? const {} : {r.name: a!.id});

  /// Карточка записи целиком — та же форма, что «Изменить» в «Секретах»:
  /// здесь строка — один вход, но правят его вместе с карточкой.
  void _edit(BuildContext context) => openRecordForm(context, model, edit: r);

  /// Правый клик — те же действия меню: войти, пароль, поделиться и,
  /// как в «Секретах», «Изменить» отдельно под чертой.
  Future<void> _menu(BuildContext context, Offset at, {required bool copyOnly, bool enter = true}) async {
    final t = Theme.of(context).extension<Tk>()!;
    final overlay = Overlay.of(context).context.findRenderObject() as RenderBox;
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
        if (!copyOnly && enter) mi('enter', kindIcon(_kind), tr('v2_enter')),
        if (_hasPass) mi('copy', 'copy', tr('way_pass')),
        mi('share', 'share', tr('sh_btn')),
        const PopupMenuDivider(),
        mi('edit', 'pencil', tr('edit')),
      ],
    );
    if (!context.mounted) return;
    switch (pick) {
      case 'enter': _enter(context);
      case 'copy': _copy(context);
      case 'share': _share(context);
      case 'edit': _edit(context);
    }
  }

  /// Срок и места токена — тихой строкой под той же строкой списка, а не
  /// отдельной карточкой: «истекает через 10 дней · Используется: CI +2».
  /// Срок в пределах двух недель — цветом предупреждения, истёкший —
  /// красным; дальний — серым, как прочая мета. Нечего сказать — строки нет.
  Widget? _tokenMeta(Tk t, Access a) {
    final exp = a.expWords;
    final used = a.usedIn.isEmpty
        ? ''
        : trs('life_used', a.usedIn.length > 1 ? '${a.usedIn.first} +${a.usedIn.length - 1}' : a.usedIn.first);
    if (exp.isEmpty && used.isEmpty) return null;
    final gone = a.changeBy > 0 && a.changeBy <= nowSecs();
    final c = gone ? t.crit : (a.expSoon ? t.warn : t.ink3);
    return Tooltip(
      // Полный список мест — по наведению: в строке только первое.
      message: a.usedIn.length > 1 ? a.usedIn.join('\n') : '',
      child: Text.rich(
        TextSpan(style: ui(t, fMeta, color: t.ink3), children: [
          if (exp.isNotEmpty)
            TextSpan(text: exp, style: ui(t, fMeta, color: c, weight: a.expSoon ? 600 : 400)),
          if (exp.isNotEmpty && used.isNotEmpty) const TextSpan(text: '  ·  '),
          if (used.isNotEmpty) TextSpan(text: used),
        ]),
        maxLines: 1, overflow: TextOverflow.ellipsis,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final (base, _) = splitTitle(r.name);
    // Назначение входа — главнее имени карточки: «сервер сборки (Fogejo)».
    final title = (a?.label ?? '').isNotEmpty ? '${a!.label} · $base' : base;
    final user = a?.username ?? r.username;
    final addr = (a != null && a!.addr.trim().isNotEmpty) ? a!.addr.trim() : r.addr.trim();
    final kind = _kind;
    final copyOnly = kind == 'token' || kind == 'db' || addr.isEmpty;
    // Логин и адрес: пустой логин (у токена «Аккаунт» необязателен) не
    // даёт ни «@адрес», ни висячего разделителя.
    final who = user.isEmpty ? (addr.isEmpty ? '—' : addr) : (addr.isEmpty ? user : '$user @ $addr');
    final life = a != null && a!.isToken ? _tokenMeta(t, a!) : null;
    final tok = a != null && a!.isToken && a!.checkable ? a! : null;
    final dead = tok != null && tok.checkState == 'dead';
    final Widget? meta = !dead
        ? life
        : Row(children: [
            Text(tr('tc_dead'), style: ui(t, fMeta, color: t.crit, weight: 600)),
            if (life != null) ...[
              Text.rich(const TextSpan(text: '  ·  '), style: ui(t, fMeta, color: t.ink3)),
              Flexible(child: life),
            ],
          ]);
    return GestureDetector(
      onSecondaryTapDown: (d) => _menu(context, d.globalPosition, copyOnly: copyOnly),
      child: Container(
      margin: const EdgeInsets.only(bottom: 6),
      padding: const EdgeInsets.fromLTRB(10, 9, 10, 9),
      decoration: glassDeco(t),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Row(children: [
        if (tok != null)
          TokenLead(model, tok, kindIcon(kind))
        else
          Tooltip(
            message: r.verifiedFresh ? tr('ver_tip') : '',
            child: Lead(kindIcon(kind), big: true, tint: r.verifiedFresh ? t.ok : null),
          ),
        const SizedBox(width: 11),
        Expanded(
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Row(children: [
              Flexible(child: Text(title, maxLines: 1, overflow: TextOverflow.ellipsis,
                  style: ui(t, fTitle, weight: 600))),
              if (_crit) ...[const SizedBox(width: 6), Ic('touch', kIcMeta, t.acc)],
            ]),
            const SizedBox(height: 2),
            Text(who, maxLines: 1, overflow: TextOverflow.ellipsis, style: mono(t, fMeta, color: t.ink3)),
          ]),
        ),
        const SizedBox(width: 8),
        // Видимая замена правому клику: «Поделиться» и «Изменить». В узком
        // окне — кнопкой «Ещё» с тем же меню (пароль, «Поделиться»,
        // «Изменить»).
        if (compact)
          Builder(builder: (bctx) => Btn('', icon: 'sliders', tip: tr('srv_more'), onTap: () {
                final box = bctx.findRenderObject() as RenderBox;
                final overlay = Overlay.of(bctx).context.findRenderObject() as RenderBox;
                _menu(bctx, box.localToGlobal(Offset(0, box.size.height + 4), ancestor: overlay),
                    copyOnly: copyOnly, enter: false);
              }))
        else ...[
          Btn('', icon: 'pencil', tip: tr('edit'), onTap: () => _edit(context)),
          const SizedBox(width: 6),
          Btn('', icon: 'share', tip: tr('sh_btn'), onTap: () => _share(context)),
        ],
        const SizedBox(width: 6),
        if (_hasPass && !copyOnly && !compact) ...[
          Btn('', icon: 'copy', tip: tr('way_pass'), onTap: () => _copy(context)),
          const SizedBox(width: 6),
        ],
        SizedBox(
          width: kMainW,
          child: copyOnly
              ? Btn(tr('v2_copy'), icon: 'copy', solid: true, onTap: _hasPass ? () => _copy(context) : null)
              : Btn(tr('v2_enter'), icon: kindIcon(kind), solid: true, onTap: () => _enter(context)),
        ),
      ]),
      // Срок и места токена — под всей строкой, от края текста до края
      // строки: рядом с кнопками в узком окне им оставалось ~150 точек, и
      // «истекает через 10 дней» обрезалось на числе (снимок 380 px).
      if (meta != null)
        Padding(padding: const EdgeInsets.only(left: 38 + 11, top: 3), child: meta),
      ]),
      ),
    );
  }
}
