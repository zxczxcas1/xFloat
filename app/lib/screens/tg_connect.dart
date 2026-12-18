import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../platform.dart' as plat;
import '../theme.dart';
import '../widgets/ui.dart';

Future<void> tgConnectSheet(BuildContext context, AppModel model, {String? account}) =>
    sheet(context, _TgConnect(model: model, account: account));

class _TgConnect extends StatefulWidget {
  final AppModel model;
  final String? account;
  const _TgConnect({required this.model, this.account});

  @override
  State<_TgConnect> createState() => _TgConnectState();
}

class _TgConnectState extends State<_TgConnect> {
  Map<String, dynamic> _st = const {};
  bool _busy = true;
  String? _error;
  final _input = TextEditingController();
  // Ключи приложения вручную: записи в Vault нет или в ней их не нашлось.
  bool _manual = false;
  final _apiId = TextEditingController();
  final _apiHash = TextEditingController();

  @override
  void initState() {
    super.initState();
    widget.model.tgStatus(account: widget.account).then((res) {
      if (mounted) setState(() => _apply(res));
    });
  }

  @override
  void dispose() {
    _input.dispose();
    _apiId.dispose();
    _apiHash.dispose();
    super.dispose();
  }

  String get _state => (_st['state'] as String?) ?? 'off';

  Future<void> _run(Future<Map<String, dynamic>> Function() f) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    final res = await f();
    if (!mounted) return;
    setState(() => _apply(res));
  }

  void _apply(Map<String, dynamic> res) {
    final before = _state;
    _busy = false;
    // Ключей в Vault нет или они не читаются — сразу поля для ввода.
    final err = res['error'];
    if (err == tr('tgu_no_rec') || err == tr('tgu_bad_rec')) {
      _manual = true;
      _busy = false;
      _error = null;
      return;
    }
    // Ответ шага несёт и свежий статус, и ошибку: показываем оба.
    if (res.containsKey('state')) _st = res;
    _error = res['ok'] == true ? null : errFrom(res);
    if (_state != before) _input.clear();
  }

  void _submit() {
    final v = _input.text.trim();
    if (v.isEmpty || _busy) return;
    final m = widget.model;
    final a = widget.account;
    switch (_state) {
      case 'need_phone':
        _run(() => m.tgPhone(v, account: a));
      case 'need_code':
        _run(() => m.tgCode(v, account: a));
      case 'need_password':
        // Пароль не обрезаем: пробелы по краям — тоже его часть.
        _run(() => m.tgPassword(_input.text, account: a));
    }
  }

  InputDecoration _deco(Tk t, String hint) => InputDecoration(
        hintText: hint,
        hintStyle: ui(t, 12.5, color: t.ink3),
        isDense: true,
        contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
        filled: true,
        fillColor: t.surf2,
        enabledBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(9),
            borderSide: BorderSide(color: t.line)),
        focusedBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(9),
            borderSide: BorderSide(color: t.acc)),
      );

  Widget _step(Tk t, String title, String hint, {bool secret = false}) =>
      Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(title.toUpperCase(), style: lbl(t)),
        const SizedBox(height: 5),
        TextField(
          controller: _input,
          autofocus: true,
          obscureText: secret,
          enabled: !_busy,
          style: ui(t, 12.5),
          cursorColor: t.acc,
          onSubmitted: (_) => _submit(),
          decoration: _deco(t, hint),
        ),
        const SizedBox(height: 10),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('next'), icon: 'check', solid: true, sm: false,
              onTap: _busy ? null : _submit),
        ]),
      ]);

  bool get _hasRec =>
      widget.model.records.any((r) => r.name == AppModel.tgApiRecord);

  void _connectManual() {
    final id = int.tryParse(_apiId.text.trim());
    final hash = _apiHash.text.trim();
    if (id == null || hash.isEmpty || _busy) {
      setState(() => _error = tr('tgu_keys_need'));
      return;
    }
    _run(() => widget.model.tgStartManual(id, hash, account: widget.account));
  }

  Widget _keys(Tk t) =>
      Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(tr('tgu_keys_t'), style: ui(t, 12.5, weight: 600)),
        const SizedBox(height: 4),
        Text(tr('tgu_keys_s'), style: ui(t, 11.5, color: t.ink3)),
        const SizedBox(height: 10),
        Row(children: [
          SizedBox(
            width: 120,
            child: TextField(
              controller: _apiId,
              enabled: !_busy,
              style: ui(t, 12.5),
              cursorColor: t.acc,
              keyboardType: TextInputType.number,
              decoration: _deco(t, 'api_id'),
            ),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: TextField(
              controller: _apiHash,
              enabled: !_busy,
              obscureText: true,
              style: ui(t, 12.5),
              cursorColor: t.acc,
              onSubmitted: (_) => _connectManual(),
              decoration: _deco(t, 'api_hash'),
            ),
          ),
        ]),
        const SizedBox(height: 10),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('tgu_site'), icon: 'ext', sm: false,
              onTap: () => plat.openUrl('https://my.telegram.org/apps')),
          const SizedBox(width: 8),
          Btn(tr('tgu_connect'), icon: 'check', solid: true, sm: false,
              onTap: _busy ? null : _connectManual),
        ]),
      ]);

  String _who() {
    final me = (_st['me'] as Map?) ?? const {};
    final name = (me['name'] as String?) ?? '';
    final user = (me['username'] as String?) ?? '';
    final phone = (me['phone_masked'] as String?) ?? '';
    return [
      name,
      if (user.isNotEmpty) '@$user',
      if (phone.isNotEmpty) phone,
    ].where((x) => x.isNotEmpty).join(' · ');
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final m = widget.model;
    final hint = (_st['hint'] as String?) ?? '';
    return Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(tr('tgu_t'), style: ui(t, 15, weight: 600)),
          const SizedBox(height: 4),
          Text(tr('tgu_s'), style: ui(t, 12.5, color: t.ink2)),
          const SizedBox(height: 14),
          switch (_state) {
            'need_phone' => _step(t, tr('tgu_phone'), tr('tgu_phone_s')),
            'need_code' => Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text(tr('tgu_code_s'), style: ui(t, 12.5, color: t.ink2)),
                    const SizedBox(height: 8),
                    _step(t, tr('tgu_code'), '12345'),
                  ]),
            'need_password' => _step(t, tr('tgu_pw'),
                hint.isEmpty ? '' : trs('tgu_pw_hint', hint),
                secret: true),
            'ready' => Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text(trs('tgu_as', _who()),
                        style: ui(t, 12.5, color: t.acc)),
                    const SizedBox(height: 10),
                    Text(tr('tgu_logout_s'),
                        style: ui(t, 11.5, color: t.ink3)),
                    const SizedBox(height: 8),
                    Row(mainAxisAlignment: MainAxisAlignment.end, children: [
                      Btn(tr('tgu_logout'), danger: true, sm: false,
                          onTap: _busy ? null : () => _run(() => m.tgLogout(account: widget.account))),
                    ]),
                  ]),
            // off и error: ключи служба помнит — подключаемся ими; нет —
            // ключами из Vault, а нет и их — полями ввода.
            _ when _st['keys'] == true && !_manual => Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text(tr('tgu_off'), style: ui(t, 12.5, weight: 600)),
                    const SizedBox(height: 4),
                    Text(tr('cm_keys_saved'), style: ui(t, 11.5, color: t.ink3)),
                    const SizedBox(height: 10),
                    Row(mainAxisAlignment: MainAxisAlignment.end, children: [
                      Btn(tr('tgu_manual'), sm: false,
                          onTap: () => setState(() => _manual = true)),
                      const SizedBox(width: 8),
                      Btn(tr('tgu_connect'), icon: 'check', solid: true, sm: false,
                          onTap: _busy ? null : () => _run(() => m.tgStartSaved(account: widget.account))),
                    ]),
                  ]),
            _ when _manual || !_hasRec => _keys(t),
            _ => Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text(tr('tgu_off'), style: ui(t, 12.5, weight: 600)),
                    const SizedBox(height: 4),
                    Text(tr('tgu_connect_s'),
                        style: ui(t, 11.5, color: t.ink3)),
                    const SizedBox(height: 10),
                    Row(mainAxisAlignment: MainAxisAlignment.end, children: [
                      Btn(tr('tgu_manual'), sm: false,
                          onTap: () => setState(() => _manual = true)),
                      const SizedBox(width: 8),
                      Btn(tr('tgu_connect'), icon: 'check', solid: true, sm: false,
                          onTap: _busy ? null : () => _run(() => m.tgStartFromVault(account: widget.account))),
                    ]),
                  ]),
          },
          if (_busy) ...[
            const SizedBox(height: 12),
            Row(children: [
              SizedBox(
                  width: 14,
                  height: 14,
                  child: CircularProgressIndicator(strokeWidth: 2, color: t.acc)),
              const SizedBox(width: 8),
              Text(tr('tgu_busy'), style: ui(t, 11.5, color: t.ink3)),
            ]),
          ],
          if (_error != null) ...[
            const SizedBox(height: 12),
            Text(_error!, style: ui(t, 12.5, color: t.crit)),
          ],
          const SizedBox(height: 14),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
          ]),
        ]);
  }
}
