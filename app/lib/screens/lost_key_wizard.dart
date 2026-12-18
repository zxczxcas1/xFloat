// Потеря ключа. Мастер делает то, что машина может сделать сама, и честно
// говорит про то, чего не может НИКТО.
//
// Может: перевыпустить ключи шифрования Vault. После этого утраченный
// ключ несёт обёртки старых ключей — ни новый шифротекст, ни будущие
// переносы, ни то, что уедет в git-синк, ему уже не открыть.
//
// Не может: отозвать снимок, который на утраченном ключе УЖЕ лежит. Он
// читается его PIN'ом всегда — чужую железку не сотрёшь. Значит секреты
// из снимка утекли, и их надо менять на самих сервисах. Кнопки «сделать
// как было» не существует, и делать вид, что она есть, нельзя: человек
// решит, что он в безопасности, и не сменит пароли.
import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../tabs.dart';
import '../models.dart';
import '../theme.dart';
import '../widgets/key_art.dart';
import '../widgets/ui.dart';

Future<void> openLostKeyWizard(BuildContext context, AppModel model) {
  return showGeneralDialog(
    context: context,
    barrierDismissible: false,
    barrierLabel: 'lost',
    barrierColor: Theme.of(context).extension<Tk>()!.deep.withValues(alpha: .9),
    transitionDuration: const Duration(milliseconds: 320),
    transitionBuilder: (context, a, _, page) => FadeTransition(
      opacity: a,
      child: ScaleTransition(
        scale: Tween(begin: .96, end: 1.0)
            .animate(CurvedAnimation(parent: a, curve: spring)),
        child: page,
      ),
    ),
    pageBuilder: (context, _, _) => _LostWizard(model: model),
  );
}

enum _Step { pick, warn, phrase, working, done }

class _LostWizard extends StatefulWidget {
  final AppModel model;
  const _LostWizard({required this.model});

  @override
  State<_LostWizard> createState() => _LostWizardState();
}

class _LostWizardState extends State<_LostWizard> {
  /// Выбор «ключа нет в списке»: утраченный основной, чужой, неизвестный.
  /// Демону серийник не обязателен — он лишь вычищает отметку свежести.
  static const _unknown = '?';

  _Step _step = _Step.pick;
  String _lost = '';
  final _phrase = TextEditingController();
  String? _error;
  int _records = 0, _todo = 0;
  late final Future<List<BackupFreshness>> _known;

  @override
  void initState() {
    super.initState();
    // Запрашиваем один раз: список ключей ходит по сокету и обходит
    // PC/SC-считыватели, пересоздавать его на каждую перерисовку нельзя.
    _known = widget.model.backupFreshness();
  }

  @override
  void dispose() {
    // Фраза — ключ от Vault. dispose строку не затирает, поэтому чистим
    // поле явно, как это делает мастер восстановления.
    _phrase.clear();
    _phrase.dispose();
    super.dispose();
  }

  Future<void> _run() async {
    // Повторный запуск поверх идущего сдвинул бы черту инцидента второй
    // раз, и записи, уже сменённые между запусками, снова попали бы в
    // «осталось сменить». Шаг working — он же и защёлка.
    if (_step == _Step.working) return;
    final phrase = _phrase.text.trim();
    setState(() {
      _error = null;
      _step = _Step.working;
    });
    final r = await widget.model.rekey(
      // «Нет в списке» — серийника не передаём: демону он нужен только
      // чтобы вычистить отметку свежести утраченного резерва.
      lost: _lost == _unknown ? '' : _lost,
      phrase: phrase.isEmpty ? null : phrase,
    );
    if (!mounted) return;
    if (r['ok'] == true) {
      setState(() {
        _records = (r['records'] as num?)?.toInt() ?? 0;
        _todo = widget.model.status.unrotated;
        _step = _Step.done;
      });
      return;
    }
    // Есть бумажная фраза — без неё перевыпуск не пройдёт: получателя-фразу
    // надо завести заново, иначе восстановление тихо перестанет работать.
    if (r['need'] == 'phrase') {
      setState(() {
        _error = null;
        _step = _Step.phrase;
      });
      return;
    }
    setState(() {
      _error = errOf(r);
      _step = _phrase.text.isEmpty ? _Step.warn : _Step.phrase;
    });
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return wizardBox(context,
        width: 520,
        pad: 24,
        child: AnimatedSize(
            duration: const Duration(milliseconds: 300),
            curve: ease,
            child: switch (_step) {
              _Step.pick => _pickStep(t),
              _Step.warn => _warnStep(t),
              _Step.phrase => _phraseStep(t),
              _Step.working => _workingStep(t),
              _Step.done => _doneStep(t),
            },
          ));
  }

  Widget _title(Tk t) => Text(tr('lk_title'), style: lbl(t));

  Widget _pickStep(Tk t) => Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          _title(t),
          const SizedBox(height: 12),
          Text(tr('lk_which_t'), style: ui(t, 18, weight: 600)),
          const SizedBox(height: 6),
          Text(tr('lk_which_s'), style: ui(t, 12.5, color: t.ink2)),
          const SizedBox(height: 12),
          FutureBuilder<List<BackupFreshness>>(
            // Future создаётся ОДИН раз (см. _known в initState), а не в
            // build: иначе каждый тап по ключу пересоздавал бы запрос,
            // список схлопывался бы в «резервов нет» и цель следующего
            // клика уезжала.
            future: _known,
            builder: (context, snap) {
              final all = snap.data ?? const <BackupFreshness>[];
              return Column(children: [
                for (final b in all)
                  GestureDetector(
                    onTap: () => setState(() => _lost = b.serial),
                    child: Container(
                      margin: const EdgeInsets.only(bottom: 7),
                      padding: const EdgeInsets.all(11),
                      decoration: BoxDecoration(
                        color: _lost == b.serial ? t.accWash : null,
                        borderRadius: BorderRadius.circular(11),
                        border: Border.all(
                            color: _lost == b.serial ? t.acc : t.lineSoft),
                      ),
                      child: Row(children: [
                        Ic('key', 16, _lost == b.serial ? t.acc : t.ink3),
                        const SizedBox(width: 9),
                        Text(b.serial,
                            style: mono(t, 12.5,
                                color: _lost == b.serial ? t.acc : t.ink)),
                      ]),
                    ),
                  ),
                // Главный сценарий мастера — потерян ОСНОВНОЙ ключ, а
                // человек сидит под резервным. Демон такой перевыпуск
                // умеет (серийник утраченного не обязателен), но в списке
                // известных резервов основного ключа нет и быть не может.
                // Без этого выбора мастер не проходился бы вовсе.
                GestureDetector(
                  onTap: () => setState(() => _lost = _unknown),
                  child: Container(
                    padding: const EdgeInsets.all(11),
                    decoration: BoxDecoration(
                      color: _lost == _unknown ? t.accWash : null,
                      borderRadius: BorderRadius.circular(11),
                      border: Border.all(
                          color: _lost == _unknown ? t.acc : t.lineSoft),
                    ),
                    child: Row(children: [
                      Ic('diff', 16, _lost == _unknown ? t.acc : t.ink3),
                      const SizedBox(width: 9),
                      Expanded(
                        child: Text(
                            all.isEmpty ? tr('lk_other_only') : tr('lk_other'),
                            style: ui(t, 12.5,
                                color: _lost == _unknown ? t.acc : t.ink2)),
                      ),
                    ]),
                  ),
                ),
              ]);
            },
          ),
          if (_error != null) ...[
            const SizedBox(height: 8),
            Text(_error!, style: ui(t, 12.5, color: t.crit)),
          ],
          const SizedBox(height: 12),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('cancel'), quiet: true, sm: false,
                onTap: () => Navigator.of(context).pop()),
            const SizedBox(width: 8),
            Btn(tr('next'), solid: true, sm: false,
                onTap: _lost.isEmpty ? null : () => setState(() => _step = _Step.warn)),
          ]),
        ],
      );

  Widget _warnStep(Tk t) => Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          _title(t),
          const SizedBox(height: 12),
          Row(children: [
            Ic('diff', 20, t.warn),
            const SizedBox(width: 10),
            Expanded(
              child: Text(tr('lk_warn_t'), style: ui(t, 15, weight: 600)),
            ),
          ]),
          const SizedBox(height: 12),
          _block(t, t.ok, tr('lk_can_t'), tr('lk_can_s')),
          const SizedBox(height: 8),
          _block(t, t.warn, tr('lk_cant_t'), tr('lk_cant_s')),
          if (_error != null) ...[
            const SizedBox(height: 8),
            Text(_error!, style: ui(t, 12.5, color: t.crit)),
          ],
          const SizedBox(height: 14),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('cancel'), quiet: true, sm: false,
                onTap: () => Navigator.of(context).pop()),
            const SizedBox(width: 8),
            Btn(tr('lk_go'), solid: true, sm: false, onTap: _run),
          ]),
        ],
      );

  Widget _block(Tk t, Color c, String title, String body) => Container(
        padding: const EdgeInsets.all(11),
        decoration: BoxDecoration(
          color: c.withValues(alpha: .1),
          borderRadius: BorderRadius.circular(11),
          border: Border.all(color: c.withValues(alpha: .45)),
        ),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(title, style: ui(t, 12.5, weight: 600, color: c)),
          const SizedBox(height: 3),
          Text(body, style: ui(t, 11.5, color: t.ink2)),
        ]),
      );

  Widget _phraseStep(Tk t) => Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          _title(t),
          const SizedBox(height: 12),
          Text(tr('lk_ph_t'), style: ui(t, 15, weight: 600)),
          const SizedBox(height: 6),
          Text(tr('lk_ph_s'), style: ui(t, 12.5, color: t.ink2)),
          const SizedBox(height: 10),
          TextField(
            controller: _phrase,
            maxLines: 3,
            style: mono(t, 12.5, color: t.ink),
            decoration: InputDecoration(
              hintText: tr('rc_ph'),
              hintStyle: ui(t, 12.5, color: t.ink3),
              isDense: true,
              contentPadding: const EdgeInsets.all(10),
              filled: true,
              fillColor: t.surf2,
              enabledBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(10),
                borderSide: BorderSide(color: t.lineSoft),
              ),
              focusedBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(10),
                borderSide: BorderSide(color: t.acc),
              ),
            ),
          ),
          if (_error != null) ...[
            const SizedBox(height: 8),
            Text(_error!, style: ui(t, 12.5, color: t.crit)),
          ],
          const SizedBox(height: 12),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('cancel'), quiet: true, sm: false,
                onTap: () => Navigator.of(context).pop()),
            const SizedBox(width: 8),
            Btn(tr('lk_go'), solid: true, sm: false, onTap: _run),
          ]),
        ],
      );

  Widget _workingStep(Tk t) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 24),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          const KeyArt(calling: true, size: 90),
          const SizedBox(height: 18),
          Text(tr('lk_working'), style: ui(t, 15, weight: 600)),
          const SizedBox(height: 6),
          Text(tr('lk_working_s'),
              style: ui(t, 12.5, color: t.ink3), textAlign: TextAlign.center),
        ]),
      );

  Widget _doneStep(Tk t) => Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          _title(t),
          const SizedBox(height: 12),
          Row(children: [
            Ic('shield', 20, t.ok),
            const SizedBox(width: 10),
            Text(tr('lk_done_t'), style: ui(t, 15, weight: 600)),
          ]),
          const SizedBox(height: 8),
          Text('${tr('lk_done_s')} · $_records', style: ui(t, 12.5, color: t.ink2)),
          const SizedBox(height: 12),
          _block(t, t.warn, '${tr('lk_todo_t')} · $_todo', tr('lk_todo_s')),
          const SizedBox(height: 14),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('lk_to_rot'), sm: false, onTap: () {
              Navigator.of(context).pop();
              widget.model.openTab(Tabs.rot);
            }),
            const Spacer(),
            Btn(tr('close'), solid: true, sm: false,
                onTap: () => Navigator.of(context).pop()),
          ]),
        ],
      );
}
