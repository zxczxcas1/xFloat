// Мастер своего бота для второго канала.
//
// Создать бота программой нельзя: BotFather разговаривает только с
// пользовательским аккаунтом. Всё остальное мастер берёт на себя —
// проверку токена, добычу chat_id и проверочное сообщение.
//
// Токен через приложение НЕ ходит ни на одном шаге. Его спрашивает
// служба своим окном, проверяет через getMe и держит у себя до
// последнего шага, где он уезжает в Vault обычной записью. Сюда
// возвращается только имя бота — печатать секрет в поле приложения
// значило бы завести ему вторую жизнь в чужой памяти.
//
// chat_id добывается КОДОМ СВЯЗКИ: человек шлёт боту шесть цифр с
// экрана. Прежний путь — идти за своим айди к стороннему боту
// (@userinfobot) — вставлял третье лицо в настройку второго канала.
import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../platform.dart' as plat;
import '../theme.dart';
import '../widgets/ui.dart';

Future<void> openBotWizard(BuildContext context, AppModel model) {
  final t = Theme.of(context).extension<Tk>()!;
  return showGeneralDialog<void>(
    context: context,
    barrierDismissible: false,
    barrierLabel: 'bot',
    barrierColor: t.deep.withValues(alpha: .88),
    transitionDuration: const Duration(milliseconds: 300),
    transitionBuilder: (context, a, _, page) => FadeTransition(
      opacity: a,
      child: ScaleTransition(
        scale: Tween(begin: .96, end: 1.0)
            .animate(CurvedAnimation(parent: a, curve: spring)),
        child: page,
      ),
    ),
    pageBuilder: (context, _, _) => _BotWizard(model: model),
  );
}

enum _Step { intro, token, pair, mode, done }

class _BotWizard extends StatefulWidget {
  final AppModel model;
  const _BotWizard({required this.model});

  @override
  State<_BotWizard> createState() => _BotWizardState();
}

class _BotWizardState extends State<_BotWizard> {
  _Step _step = _Step.intro;
  bool _busy = false;
  String? _error;
  String _username = '', _code = '', _chatId = '';
  String _notify = 'crit';
  bool _confirm = false;
  final _rec = TextEditingController(text: 'telegram-bot');
  /// Ждём код короткими окнами и между ними остаёмся живыми. Флаг нужен,
  /// чтобы прекратить ожидание, когда шторку закрыли: ответ придёт уже
  /// мёртвому виджету, и setState на нём — исключение в консоль.
  bool _watching = false;

  @override
  void dispose() {
    _watching = false;
    _rec.dispose();
    super.dispose();
  }

  Future<void> _enterToken() async {
    setState(() { _busy = true; _error = null; });
    final r = await widget.model.telegramBotToken();
    if (!mounted) return;
    setState(() {
      _busy = false;
      if (r['ok'] == true) {
        _username = r['username'] as String? ?? '';
        _step = _Step.pair;
      } else {
        _error = errOf(r);
      }
    });
    if (_step == _Step.pair) await _startPair();
  }

  Future<void> _startPair() async {
    setState(() { _busy = true; _error = null; _chatId = ''; });
    final r = await widget.model.telegramPairStart();
    if (!mounted) return;
    setState(() {
      _busy = false;
      if (r['ok'] == true) {
        _code = r['code'] as String? ?? '';
      } else {
        _error = errOf(r);
      }
    });
    if (_code.isNotEmpty) _watch();
  }

  /// Ожидание кода: короткие окна подряд, пока не придёт или пока мастер
  /// открыт. Один длинный запрос смотрелся бы зависшим окном.
  Future<void> _watch() async {
    _watching = true;
    while (_watching && mounted && _chatId.isEmpty) {
      final r = await widget.model.telegramPairWait();
      if (!mounted || !_watching) return;
      if (r['ok'] != true) {
        setState(() => _error = errOf(r));
        return;
      }
      final chat = r['chat_id'] as String? ?? '';
      if (chat.isNotEmpty) {
        setState(() { _chatId = chat; _step = _Step.mode; });
        return;
      }
    }
  }

  Future<void> _save() async {
    setState(() { _busy = true; _error = null; });
    final r = await widget.model.telegramBotSave(
        record: _rec.text.trim().isEmpty ? 'telegram-bot' : _rec.text.trim(),
        chatId: _chatId, notify: _notify, confirm: _confirm);
    if (!mounted) return;
    setState(() {
      _busy = false;
      if (r['ok'] == true) {
        _step = _Step.done;
      } else {
        // Vault заперт — служба права, но словами про замок человек
        // не поймёт, при чём тут он. Токен ложится В Vault.
        _error = r['state'] == 'locked'
            ? tr('bw_no_vault')
            : errOf(r);
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    // Ширину берём по окну, а не числом: в самом узком из разрешённых
    // видов (380 точек) карточка в 460 вылезала бы за края.
    final w = MediaQuery.of(context).size.width;
    return Center(
      child: Material(
        color: Colors.transparent,
        child: Container(
          width: w < 484 ? w - 24 : 460,
          padding: const EdgeInsets.all(20),
          decoration: BoxDecoration(
            color: t.surf,
            borderRadius: BorderRadius.circular(16),
            border: Border.all(color: t.line),
            boxShadow: const [
              BoxShadow(color: Color(0x99000000), blurRadius: 70, offset: Offset(0, 28)),
            ],
          ),
          child: AnimatedSize(
            duration: const Duration(milliseconds: 260),
            curve: ease,
            child: Column(mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              Text(tr('bw_t'), style: ui(t, 15, weight: 600)),
              const SizedBox(height: 8),
              switch (_step) {
                _Step.intro => _intro(t),
                _Step.token => _token(t),
                _Step.pair => _pair(t),
                _Step.mode => _mode(t),
                _Step.done => _done(t),
              },
              if (_error != null) ...[
                const SizedBox(height: 9),
                Text(_error!, style: ui(t, 11.5, color: t.crit, height: 1.3)),
              ],
            ]),
          ),
        ),
      ),
    );
  }

  Widget _body(Tk t, String text) =>
      Text(text, style: ui(t, 12.5, color: t.ink2, height: 1.4));

  Widget _intro(Tk t) => Column(mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    _body(t, tr('bw_s1')),
    const SizedBox(height: 12),
    Row(children: [
      Btn(tr('bw_botfather'),
          // Не открылось — говорим адрес: человек откроет сам, а не
          // будет гадать, нажалась ли кнопка.
          onTap: () async {
            const url = 'https://t.me/BotFather';
            final ok = await plat.openUrl(url);
            if (!ok && mounted) {
              toast(context, trs('e_open_fail', url));
            }
          }),
      const Spacer(),
      _close(),
      const SizedBox(width: 8),
      Btn(tr('next'), solid: true, sm: false,
          onTap: () => setState(() => _step = _Step.token)),
    ]),
  ]);

  Widget _token(Tk t) => Column(mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    _body(t, tr('bw_s2')),
    const SizedBox(height: 12),
    Row(children: [
      const Spacer(),
      _close(),
      const SizedBox(width: 8),
      Btn(_busy ? tr('bw_waiting') : tr('bw_enter'),
          solid: true, sm: false, onTap: _busy ? null : _enterToken),
    ]),
  ]);

  Widget _pair(Tk t) => Column(mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    if (_username.isNotEmpty)
      Text('${tr('bw_bot_is')} · @$_username', style: ui(t, 12.5, color: t.acc)),
    const SizedBox(height: 8),
    _body(t, tr('bw_s3')),
    const SizedBox(height: 10),
    Center(child: SelectableText(_code,
        style: mono(t, 22, weight: FontWeight.w600, spacing: 2))),
    const SizedBox(height: 6),
    Center(child: Text(tr('bw_waiting'), style: ui(t, 11.5, color: t.ink3))),
    const SizedBox(height: 10),
    Row(children: [
      Btn(tr('bw_copy'), onTap: () => plat.copyText(_code)),
      const Spacer(),
      _close(),
      const SizedBox(width: 8),
      // Код мог уйти не тому боту или потеряться в переписке. Новый код
      // съедает накопившееся заново — старый после этого не засчитается.
      Btn(tr('bw_again'), onTap: _busy ? null : _startPair),
    ]),
  ]);

  Widget _mode(Tk t) => Column(mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    Text('${tr('bw_paired')} · $_chatId', style: ui(t, 12.5, color: t.acc)),
    const SizedBox(height: 8),
    _body(t, tr('bw_s4')),
    const SizedBox(height: 8),
    Text(tr('bw_rec').toUpperCase(), style: lbl(t)),
    const SizedBox(height: 4),
    TextField(controller: _rec, style: ui(t, 12.5), cursorColor: t.acc,
        decoration: InputDecoration(
          isDense: true,
          contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
          filled: true, fillColor: t.surf2,
          enabledBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9),
              borderSide: BorderSide(color: t.line)),
          focusedBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9),
              borderSide: BorderSide(color: t.acc)),
        )),
    const SizedBox(height: 9),
    Text(tr('tg_notify').toUpperCase(), style: lbl(t)),
    const SizedBox(height: 5),
    Wrap(spacing: 7, children: [
      for (final (v, k) in const [('off', 'tg_off'), ('crit', 'tg_crit'), ('all', 'tg_all')])
        GestureDetector(
          onTap: () => setState(() => _notify = v),
          child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 6),
            decoration: BoxDecoration(
              color: _notify == v ? t.accWash : t.surf3.withValues(alpha: .55),
              borderRadius: BorderRadius.circular(999),
              border: Border.all(color: _notify == v ? t.accDim : t.lineSoft),
            ),
            child: Text(tr(k),
                style: ui(t, 11.5, color: _notify == v ? t.acc : t.ink2)),
          ),
        ),
    ]),
    const SizedBox(height: 9),
    Row(children: [
      Expanded(child: Text(tr('tg_confirm'), style: ui(t, 12.5, color: t.ink2))),
      Sw(_confirm, (v) => setState(() => _confirm = v)),
    ]),
    const SizedBox(height: 12),
    Row(children: [
      const Spacer(),
      _close(),
      const SizedBox(width: 8),
      Btn(tr('save'), solid: true, sm: false, onTap: _busy ? null : _save),
    ]),
  ]);

  Widget _done(Tk t) => Column(mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    Text(tr('bw_saved'), style: ui(t, 12.5, color: t.acc)),
    const SizedBox(height: 6),
    _body(t, tr('bw_s5')),
    const SizedBox(height: 12),
    Row(children: [
      Btn(tr('tg_test'), onTap: () async {
        final r = await widget.model.telegramTest();
        if (!mounted) return;
        setState(() => _error = r['ok'] == true ? null : errOf(r));
        if (r['ok'] == true && context.mounted) toast(context, tr('tg_sent'));
      }),
      const Spacer(),
      Btn(tr('close'), solid: true, sm: false,
          onTap: () => Navigator.of(context).pop()),
    ]),
  ]);

  Widget _close() => Btn(tr('cancel'), quiet: true, sm: false,
      onTap: () {
        _watching = false;
        Navigator.of(context).pop();
      });
}
