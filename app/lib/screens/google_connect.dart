import 'dart:async';
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../platform.dart' as plat;
import '../theme.dart';
import '../widgets/kit.dart';
import '../widgets/ui.dart';

/// Службы Google: код, ключ подписи, значок, имя API в библиотеке консоли.
const googleServices = [
  ('gmail', 'gg_gmail', 'mail', 'gmail.googleapis.com'),
  ('drive', 'gg_drive', 'folder', 'drive.googleapis.com'),
  ('docs', 'gg_docs', 'doc', 'docs.googleapis.com'),
  ('sheets', 'gg_sheets', 'dash', 'sheets.googleapis.com'),
  ('calendar', 'gg_cal', 'clock', 'calendar-json.googleapis.com'),
];

/// Подпись службы по коду: «Gmail», «Диск»…
String ggServiceName(String code) =>
    tr(googleServices.firstWhere((s) => s.$1 == code, orElse: () => (code, code, '', '')).$2);

/// Страница консоли Google Cloud — сразу в проекте, если он известен.
String ggConsole(String path, String project) =>
    'https://console.cloud.google.com/$path${project.isEmpty ? '' : '?project=${Uri.encodeQueryComponent(project)}'}';

/// Свежайший client_secret_….json в загрузках или null.
Future<File?> findClientSecret() async {
  final dir = Directory(await plat.downloadsDir());
  if (!dir.existsSync()) return null;
  final list = <(File, DateTime)>[];
  for (final f in dir.listSync().whereType<File>()) {
    final n = f.uri.pathSegments.last;
    if (n.startsWith('client_secret_') && n.endsWith('.json')) list.add((f, f.statSync().modified));
  }
  list.sort((a, b) => b.$2.compareTo(a.$2));
  return list.firstOrNull?.$1;
}

Future<bool?> googleConnectSheet(BuildContext context, AppModel model, {int? step}) =>
    sheet<bool>(context, GoogleWizard(model: model, start: step));

class GoogleWizard extends StatefulWidget {
  final AppModel model;
  /// С какого шага начать; null — по состоянию службы (клиент уже есть —
  /// сразу ко входу).
  final int? start;
  /// Поиск файла клиента — подменяется в тестах.
  final Future<File?> Function() finder;
  const GoogleWizard({super.key, required this.model, this.start, this.finder = findClientSecret});

  @override
  State<GoogleWizard> createState() => _GoogleWizardState();
}

class _GoogleWizardState extends State<GoogleWizard> {
  static const _steps = 6;
  int _step = 0;
  final _project = TextEditingController();
  final Set<String> _svc = {'gmail', 'drive', 'docs', 'sheets'};
  File? _found;
  String? _client;
  bool _busy = false;
  String? _err;
  bool _crit = false;
  int? _login;
  String? _url;
  Timer? _poll;

  AppModel get m => widget.model;

  @override
  void initState() {
    super.initState();
    _step = widget.start ?? 0;
    if (widget.start == null) {
      m.googleStatus().then((st) {
        if (!mounted) return;
        final clients = (st['clients'] as List? ?? const []);
        if (clients.isNotEmpty) {
          final c = clients.last as Map;
          _client = '${c['record'] ?? ''}';
          _project.text = '${c['project'] ?? ''}';
          _go(5);
        }
      });
    }
    _watch();
  }

  @override
  void dispose() {
    _poll?.cancel();
    final id = _login;
    if (id != null) m.googleLoginCancel(id);
    _project.dispose();
    super.dispose();
  }

  void _go(int step) {
    setState(() {
      _step = step.clamp(0, _steps - 1);
      _err = null;
    });
    _watch();
  }

  /// На шагах «клиент» и «файл» смотрим в загрузки раз в 2 с: файл появился —
  /// переходим к нему сами.
  void _watch() {
    _poll?.cancel();
    if (_step != 3 && _step != 4) return;
    Future<void> look() async {
      final f = await widget.finder();
      if (!mounted || f == null) return;
      if (_found?.path != f.path) {
        setState(() => _found = f);
        if (_step == 3) _go(4);
      }
    }
    look();
    _poll = Timer.periodic(const Duration(seconds: 2), (_) => look());
  }

  Future<void> _take(File f) async {
    setState(() {
      _busy = true;
      _err = null;
    });
    String text;
    try {
      text = await f.readAsString();
    } catch (e) {
      setState(() {
        _busy = false;
        _err = '$e';
      });
      return;
    }
    final r = await m.googleClientAdd(text);
    if (!mounted) return;
    setState(() {
      _busy = false;
      if (r['ok'] == true) {
        _client = '${r['record']}';
        if ('${r['project'] ?? ''}'.isNotEmpty) _project.text = '${r['project']}';
      } else {
        _err = errOf(r);
      }
    });
    if (r['ok'] == true) _go(5);
  }

  Future<void> _pick() async {
    final p = await plat.pickFile(tr('gg_s5_t'), exts: const ['json']);
    if (p == null || !mounted) return;
    await _take(File(p));
  }

  Future<void> _signIn() async {
    if (_svc.isEmpty) return;
    setState(() {
      _busy = true;
      _err = null;
    });
    final r = await m.googleLoginStart(
        [for (final s in googleServices) if (_svc.contains(s.$1)) s.$1], crit: _crit);
    if (!mounted) return;
    if (r['ok'] != true) {
      setState(() {
        _busy = false;
        _err = errOf(r);
      });
      return;
    }
    final id = (r['id'] as num).toInt();
    setState(() {
      _login = id;
      _url = '${r['url']}';
    });
    await plat.openUrl(_url!);
    while (mounted && _login == id) {
      final w = await m.googleLoginWait(id);
      if (!mounted || _login != id) return;
      if (w['ok'] == true && w['state'] == 'wait') continue;
      setState(() {
        _busy = false;
        _login = null;
      });
      if (w['ok'] == true && w['state'] == 'done') {
        toast(context, '${tr('gg_s6_done')} ${w['email']}');
        Navigator.of(context).pop(true);
      } else {
        setState(() => _err = errOf(w));
      }
      return;
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final (title, text) = switch (_step) {
      0 => (tr('gg_s1_t'), tr('gg_s1_s')),
      1 => (tr('gg_s2_t'), tr('gg_s2_s')),
      2 => (tr('gg_s3_t'), tr('gg_s3_s')),
      3 => (tr('gg_s4_t'), tr('gg_s4_s')),
      4 => (tr('gg_s5_t'), tr('gg_s5_s')),
      _ => (tr('gg_s6_t'), tr('gg_s6_s')),
    };
    final last = _step == _steps - 1;
    final canNext = _step != 4 || _client != null;
    return Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Row(children: [
        Lead('cloud', on: true),
        const SizedBox(width: 10),
        Expanded(child: Text(tr('gg_wiz_t'), style: ui(t, 15, weight: 600))),
        Text(tr('gg_step').replaceAll('%n', '${_step + 1}').replaceAll('%m', '$_steps'),
            style: ui(t, fMeta, color: t.ink3)),
      ]),
      const SizedBox(height: 10),
      // Полоса шагов: пройденные — акцентом; по ней можно вернуться.
      Row(children: [
        for (var i = 0; i < _steps; i++) ...[
          if (i > 0) const SizedBox(width: 4),
          Expanded(
            child: GestureDetector(
              onTap: _login != null ? null : () => _go(i),
              child: Container(height: 4, decoration: BoxDecoration(
                  color: i <= _step ? t.acc : t.surf3, borderRadius: BorderRadius.circular(2))),
            ),
          ),
        ],
      ]),
      const SizedBox(height: 14),
      Text(title, style: ui(t, fBody, weight: 600)),
      const SizedBox(height: 4),
      Text(text, style: ui(t, fBody, color: t.ink2)),
      const SizedBox(height: 12),
      _body(t),
      if (_err != null) ...[
        const SizedBox(height: 10),
        Text(_err!, style: ui(t, fBody, color: t.crit)),
      ],
      const SizedBox(height: 16),
      Row(children: [
        if (_step > 0)
          Btn(tr('back'), quiet: true, sm: false, onTap: _login != null ? null : () => _go(_step - 1))
        else
          Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop(false)),
        const Spacer(),
        if (last)
          Btn(_login != null ? tr('gg_s6_wait') : tr('gg_s6_go'), icon: 'globe', solid: true, sm: false,
              onTap: _busy || _svc.isEmpty ? null : _signIn)
        else
          Btn(tr('next'), icon: 'chev', solid: true, sm: false, onTap: canNext ? () => _go(_step + 1) : null),
      ]),
    ]);
  }

  Widget _link(String label, String url, {String icon = 'globe'}) =>
      Btn(label, icon: icon, onTap: () => plat.openUrl(url));

  Widget _services(Tk t) => Wrap(spacing: 6, runSpacing: 6, children: [
        for (final s in googleServices)
          FChip(tr(s.$2), _svc.contains(s.$1), icon: s.$3, onTap: () => setState(() {
                _svc.contains(s.$1) ? _svc.remove(s.$1) : _svc.add(s.$1);
              })),
      ]);

  Widget _body(Tk t) {
    final project = _project.text.trim();
    switch (_step) {
      case 0:
        return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Align(alignment: Alignment.centerLeft,
              child: _link(tr('gg_s1_open'), 'https://console.cloud.google.com/projectcreate')),
          const SizedBox(height: 10),
          TextField(controller: _project, style: mono(t, 12.5), cursorColor: t.acc,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                hintText: tr('gg_s1_id'),
                hintStyle: ui(t, 12.5, color: t.ink3),
                isDense: true,
                contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
                filled: true,
                fillColor: t.surf2,
                enabledBorder: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.line)),
                focusedBorder: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.acc)),
              )),
        ]);
      case 1:
        return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          _services(t),
          const SizedBox(height: 10),
          Wrap(spacing: 6, runSpacing: 6, children: [
            for (final s in googleServices)
              if (_svc.contains(s.$1))
                _link('${tr('gg_enable')} ${tr(s.$2)}', ggConsole('apis/library/${s.$4}', project), icon: s.$3),
          ]),
        ]);
      case 2:
        return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(color: t.surf2.withValues(alpha: .7), borderRadius: BorderRadius.circular(9),
                border: Border.all(color: t.lineSoft)),
            child: Text(tr('gg_s3_mode'), style: ui(t, fMeta, color: t.ink2)),
          ),
          const SizedBox(height: 10),
          Wrap(spacing: 6, runSpacing: 6, children: [
            _link(tr('gg_s3_open'), ggConsole('auth/branding', project)),
            _link(tr('gg_s3_aud'), ggConsole('auth/audience', project), icon: 'people'),
          ]),
        ]);
      case 3:
        return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Align(alignment: Alignment.centerLeft,
              child: _link(tr('gg_s4_open'), ggConsole('auth/clients/create', project), icon: 'key')),
          const SizedBox(height: 10),
          Row(children: [
            Ic('wait', 13, t.ink3),
            const SizedBox(width: 6),
            Expanded(child: Text(tr('gg_s4_wait'), style: ui(t, fMeta, color: t.ink3))),
          ]),
        ]);
      case 4:
        if (_client != null) {
          return Row(children: [
            Ic('check', 14, t.ok),
            const SizedBox(width: 6),
            Expanded(child: Text('${tr('gg_s5_saved')} $_client', style: ui(t, fBody, color: t.ok))),
          ]);
        }
        final f = _found;
        return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          if (f != null) ...[
            Text(tr('gg_s5_found'), style: ui(t, fMeta, color: t.ink3)),
            const SizedBox(height: 4),
            Text(f.uri.pathSegments.last, maxLines: 1, overflow: TextOverflow.ellipsis, style: mono(t, 11.5)),
            const SizedBox(height: 10),
          ] else ...[
            Text(tr('gg_s5_none'), style: ui(t, fMeta, color: t.ink3)),
            const SizedBox(height: 10),
          ],
          Wrap(spacing: 6, runSpacing: 6, children: [
            if (f != null) Btn(tr('gg_s5_take'), icon: 'check', solid: true, onTap: _busy ? null : () => _take(f)),
            Btn(tr('gg_s5_pick'), icon: 'folder', onTap: _busy ? null : _pick),
          ]),
        ]);
      default:
        return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          _services(t),
          const SizedBox(height: 4),
          SetRow(tr('gg_s6_crit'), tr('gg_s6_crit_s'), flat: true,
              trailing: Sw(_crit, (x) => setState(() => _crit = x))),
          if (_login != null)
            Row(children: [
              Ic('wait', 13, t.ink3),
              const SizedBox(width: 6),
              Expanded(child: Text(tr('gg_s6_wait'), style: ui(t, fMeta, color: t.ink3))),
              Btn(tr('gg_s6_again'), onTap: () => plat.openUrl(_url ?? '')),
            ])
          else if (widget.start == null && _client != null)
            Align(alignment: Alignment.centerLeft,
                child: Btn(tr('gg_restart'), quiet: true, onTap: () {
                  setState(() => _client = null);
                  _go(0);
                })),
        ]);
    }
  }
}
