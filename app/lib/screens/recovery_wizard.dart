// Настройка восстановления по бумажной фразе. Фраза по замыслу видна
// человеку (её пишут на бумагу) — но нигде не оседает: демон её не
// логирует, приложение чистит поля и не сохраняет.
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../theme.dart';
import '../widgets/key_art.dart';
import '../widgets/ui.dart';

Future<void> openRecoveryWizard(BuildContext context, AppModel model) {
  return showGeneralDialog(
    context: context,
    barrierDismissible: false,
    barrierLabel: 'recovery',
    barrierColor: Theme.of(context).extension<Tk>()!.deep.withValues(alpha: .88),
    transitionDuration: const Duration(milliseconds: 320),
    transitionBuilder: (context, a, _, page) => FadeTransition(
      opacity: a,
      child: ScaleTransition(
        scale: Tween(begin: .96, end: 1.0)
            .animate(CurvedAnimation(parent: a, curve: spring)),
        child: page,
      ),
    ),
    pageBuilder: (context, _, _) => _RecWizard(model: model),
  );
}

enum _Step { loading, show, verify, working, done }

class _RecWizard extends StatefulWidget {
  final AppModel model;
  const _RecWizard({required this.model});

  @override
  State<_RecWizard> createState() => _RecWizardState();
}

class _RecWizardState extends State<_RecWizard> {
  _Step _step = _Step.loading;
  String _phrase = '';
  final _input = TextEditingController();
  String? _error;

  @override
  void initState() {
    super.initState();
    _generate();
  }

  @override
  void dispose() {
    _input.dispose();
    super.dispose();
  }

  Future<void> _generate() async {
    final r = await widget.model.newPhrase();
    if (!mounted) return;
    if (r['ok'] == true) {
      setState(() {
        _phrase = r['phrase'] as String;
        _step = _Step.show;
      });
    } else {
      setState(() => _error = errOf(r));
    }
  }

  String _norm(String s) => s.trim().toLowerCase().split(RegExp(r'\s+')).join(' ');

  Future<void> _verify() async {
    if (_norm(_input.text) != _norm(_phrase)) {
      setState(() => _error = tr('rec_mismatch'));
      return;
    }
    setState(() {
      _error = null;
      _step = _Step.working;
    });
    final r = await widget.model.addRecovery(_phrase);
    if (!mounted) return;
    if (r['ok'] == true) {
      _phrase = '';
      _input.clear();
      setState(() => _step = _Step.done); // экран done сам говорит об успехе
      await Future.delayed(const Duration(milliseconds: 1100));
      if (mounted) Navigator.of(context).pop();
    } else {
      setState(() {
        _error = errOf(r);
        _step = _Step.verify;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return wizardBox(context,
        width: 460,
        pad: 24,
        child: AnimatedSize(
            duration: const Duration(milliseconds: 300),
            curve: ease,
            child: switch (_step) {
              // Отказ службы на «глухих» шагах показывал вечную анимацию:
              // ошибка записывалась в поле, которое там не рисуется, а
              // закрыть окно нечем (ревизия). Теперь — причина и выход.
              _Step.loading || _Step.working when _error != null =>
                _failed(t),
              _Step.loading => _center(t, tr('rec_working')),
              _Step.show => _show(t),
              _Step.verify => _verifyStep(t),
              _Step.working => _center(t, tr('rec_working')),
              _Step.done => _center(t, tr('rec_done')),
            },
          ));
  }

  Widget _center(Tk t, String label) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 24),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          const KeyArt(calling: true, size: 90),
          const SizedBox(height: 18),
          Text(label, style: ui(t, 15, weight: 600)),
        ]),
      );

  Widget _failed(Tk t) => Column(mainAxisSize: MainAxisSize.min, children: [
        Text(tr('rec_title'), style: lbl(t)),
        const SizedBox(height: 12),
        Text(tr('rec_fail_t'), style: ui(t, 15, weight: 600)),
        const SizedBox(height: 8),
        SizedBox(
          width: 300,
          child: Text(_error ?? tr('failed'),
              style: ui(t, 12.5, color: t.crit), textAlign: TextAlign.center),
        ),
        const SizedBox(height: 16),
        Row(mainAxisAlignment: MainAxisAlignment.center, children: [
          Btn(tr('cancel'), quiet: true, sm: false,
              onTap: () => Navigator.of(context).pop()),
          const SizedBox(width: 8),
          Btn(tr('retry'), solid: true, sm: false, onTap: () {
            setState(() => _error = null);
            _generate();
          }),
        ]),
      ]);

  Widget _show(Tk t) {
    final words = _phrase.split(' ');
    return Column(mainAxisSize: MainAxisSize.min, children: [
      Text(tr('rec_title'), style: lbl(t)),
      const SizedBox(height: 12),
      Text(tr('rec_show_t'), style: ui(t, 18, weight: 600)),
      const SizedBox(height: 7),
      Text(tr('rec_show_s'),
          style: ui(t, 12.5, color: t.ink2), textAlign: TextAlign.center),
      const SizedBox(height: 16),
      Container(
        padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(
          color: t.surf2,
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: t.accDim),
        ),
        child: Builder(builder: (context) {
          final rows = (words.length + 1) ~/ 2;
          Widget cell(int i) => i >= words.length
              ? const SizedBox.shrink()
              : Row(mainAxisSize: MainAxisSize.min, children: [
                  SizedBox(
                    width: 24,
                    child: Text('${i + 1}',
                        style: mono(t, 10.5, color: t.ink3)),
                  ),
                  Text(words[i],
                      style: mono(t, 12.5,
                          weight: FontWeight.w600, color: t.acc)),
                ]);
          return Row(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                for (var i = 0; i < rows; i++)
                  Padding(
                      padding: const EdgeInsets.only(bottom: 6),
                      child: cell(i)),
              ]),
              const SizedBox(width: 26),
              Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                for (var i = rows; i < rows * 2; i++)
                  Padding(
                      padding: const EdgeInsets.only(bottom: 6),
                      child: cell(i)),
              ]),
            ],
          );
        }),
      ),
      const SizedBox(height: 10),
      // Скопировать целиком: переписывать 24 слова руками — мука, а
      // снимок экрана хуже буфера. Буфер приложение не чистит само —
      // говорим об этом прямо в подтверждении.
      Btn(tr('rec_copy'), icon: 'copy', onTap: () async {
        await Clipboard.setData(ClipboardData(text: _phrase));
        if (!mounted) return;
        toast(context, tr('rec_copied'));
      }),
      const SizedBox(height: 12),
      Text(tr('rec_second_key'),
          style: ui(t, 11.5, color: t.ink3), textAlign: TextAlign.center),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false,
            onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn(tr('rec_written'), solid: true, sm: false,
            onTap: () => setState(() => _step = _Step.verify)),
      ]),
    ]);
  }

  Widget _verifyStep(Tk t) => Column(mainAxisSize: MainAxisSize.min, children: [
        Text(tr('rec_verify_t'), style: ui(t, 18, weight: 600)),
        const SizedBox(height: 7),
        Text(tr('rec_verify_s'),
            style: ui(t, 12.5, color: t.ink2), textAlign: TextAlign.center),
        const SizedBox(height: 16),
        TextField(
          controller: _input,
          autofocus: true,
          maxLines: 3,
          style: mono(t, 12.5),
          cursorColor: t.acc,
          inputFormatters: [FilteringTextInputFormatter.allow(RegExp(r'[a-z ]'))],
          decoration: InputDecoration(
            hintText: tr('rec_field'),
            hintStyle: ui(t, 12.5, color: t.ink3),
            filled: true,
            fillColor: t.surf,
            enabledBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(10),
                borderSide: BorderSide(color: t.line)),
            focusedBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(10),
                borderSide: BorderSide(color: t.acc)),
          ),
        ),
        if (_error != null) ...[
          const SizedBox(height: 8),
          Text(_error!, style: ui(t, 12.5, color: t.crit)),
        ],
        const SizedBox(height: 14),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('cancel'), quiet: true, sm: false,
              onTap: () => Navigator.of(context).pop()),
          const SizedBox(width: 8),
          Btn(tr('rec_verify_btn'), solid: true, sm: false, onTap: _verify),
        ]),
      ]);
}
