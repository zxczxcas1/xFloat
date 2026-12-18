// Переезд на другую железку: с Рутокена на YubiKey и обратно.
//
// Своей механики у мастера НЕТ, и это сознательно: всё, что нужно для
// переезда, уже есть и проверено на железе — «завести резервной»
// копирует секреты на устройство любой породы, «сделать рабочей»
// переключает, «отозвать старую» перевыпускает ключи шифрования. Мастер
// существует потому, что человек не обязан знать, что переезд собран из
// трёх разных кнопок в трёх разных местах.
//
// Третий шаг ОТДЕЛЬНЫЙ и необязательный, и это тоже сознательно: он
// нужен, только если старую железку больше не используют. Пока её не
// отозвали, она открывает Vault — это не дыра, а свойство: пока обе
// железки ваши, обе и работают.
import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import '../theme.dart';
import '../widgets/ui.dart';
import 'backup_wizard.dart';

Future<void> openMigrateWizard(BuildContext context, AppModel model) {
  return showGeneralDialog(
    context: context,
    barrierDismissible: false,
    barrierLabel: 'migrate',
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
    pageBuilder: (context, _, _) => _Migrate(model: model),
  );
}

class _Migrate extends StatefulWidget {
  final AppModel model;
  const _Migrate({required this.model});

  @override
  State<_Migrate> createState() => _MigrateState();
}

class _MigrateState extends State<_Migrate> {
  /// Куда переезжаем — выбранная железка. Пока не выбрана, шаги дальше
  /// показывать нечего.
  CardInPort? _target;
  List<CardInPort> _here = const [];
  bool _copied = false;
  bool _switched = false;
  String? _error;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    _scan();
  }

  Future<void> _scan() async {
    final all = await widget.model.cardsInPorts();
    if (!mounted) return;
    setState(() => _here = all.where((c) => !c.current).toList());
  }

  /// Шаг 1 — существующий мастер резерва: он уже умеет обе породы и
  /// сам разберётся, стирать ключ или спросить PIN токена.
  Future<void> _copy() async {
    final t = _target;
    if (t == null) return;
    final ran = await openBackupWizard(context, widget.model);
    if (!mounted) return;
    // Скопировалось ли — спрашиваем железку, а не помним на слово.
    final all = await widget.model.cardsInPorts();
    if (!mounted) return;
    final now = all.where((c) => c.serial == t.serial).firstOrNull;
    setState(() {
      _here = all.where((c) => !c.current).toList();
      _copied = now?.hasVault == true;
      // «Копирование не прошло» после ОТМЕНЫ мастера — ложное обвинение:
      // ничего и не запускалось (ревизия).
      _error = _copied || ran != true ? null : tr('mig_not_copied');
    });
  }

  /// Шаг 2 — сделать новую железку рабочей. Vault при этом запирается:
  /// у другой железки свой PIN.
  Future<void> _switchTo() async {
    final t = _target;
    if (t == null) return;
    setState(() => _busy = true);
    // Галочка — по ОТВЕТУ службы: раньше отказ выглядел как успех, и
    // человек отзывал единственную работающую железку (ревизия).
    var fail = '';
    if (t.device != widget.model.primaryDevice) {
      final r = await widget.model.setPrimaryDevice(t.device);
      if (r['ok'] != true) fail = errOf(r);
    }
    if (fail.isEmpty) {
      final r = t.isToken
          ? await widget.model.setPrimaryToken(t.serial)
          : await widget.model.setPrimaryKey(t.serial);
      if (r['ok'] != true) fail = errOf(r);
    }
    if (!mounted) return;
    setState(() {
      _busy = false;
      _switched = fail.isEmpty;
      _error = fail.isEmpty ? null : fail;
    });
  }

  Future<void> _revoke(String oldSerial) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    final r = await widget.model.rekey(lost: oldSerial);
    if (!mounted) return;
    setState(() {
      _busy = false;
      _error = r['ok'] == true ? null : errOf(r);
    });
    if (r['ok'] == true && mounted) {
      Navigator.of(context).pop();
      toast(context, tr('mig_revoked'));
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final m = widget.model;
    final from = m.status.serial ?? '';
    return Center(
      child: Material(
        color: Colors.transparent,
        child: Container(
          width: 520,
          padding: const EdgeInsets.all(22),
          decoration: BoxDecoration(
            color: t.surf,
            borderRadius: BorderRadius.circular(16),
            border: Border.all(color: t.line),
          ),
          child: SingleChildScrollView(
            child: Column(mainAxisSize: MainAxisSize.min, children: [
              Text(tr('mig_t'), style: ui(t, 18, weight: 600)),
              const SizedBox(height: 6),
              SizedBox(
                width: 420,
                child: Text(
                  '${tr('mig_from')} ${m.status.noun} $from',
                  style: ui(t, 12.5, color: t.ink2),
                  textAlign: TextAlign.center,
                ),
              ),
              const SizedBox(height: 16),

              // Куда
              _label(t, tr('mig_pick_t')),
              if (_here.isEmpty)
                Text(tr('mig_none'), style: ui(t, 12.5, color: t.ink3))
              else
                Wrap(spacing: 7, runSpacing: 7, children: [
                  for (final c in _here)
                    Btn('${c.isToken ? tr('brand_rt') : "YubiKey"} ${c.serial}',
                        solid: _target?.serial == c.serial,
                        onTap: () => setState(() {
                              _target = c;
                              _copied = false;
                              _switched = false;
                              _error = null;
                            })),
                ]),
              const SizedBox(height: 16),

              if (_target != null) ...[
                _step(t, 1, tr('mig_s1'), tr('mig_s1_s'), _copied,
                    Btn(tr('mig_s1_btn'), solid: !_copied, onTap: _busy ? null : _copy)),
                _step(t, 2, tr('mig_s2'), tr('mig_s2_s'), _switched,
                    Btn(tr('mig_s2_btn'),
                        solid: _copied && !_switched,
                        onTap: (_copied && !_busy) ? _switchTo : null)),
                _step(
                  t,
                  3,
                  tr('mig_s3'),
                  tr('mig_s3_s'),
                  false,
                  Btn(tr('mig_s3_btn'),
                      danger: true,
                      onTap: (_switched && !_busy) ? () => _revoke(from) : null),
                ),
              ],

              if (_error != null) ...[
                const SizedBox(height: 10),
                Text(_error!, style: ui(t, 12.5, color: t.crit)),
              ],
              const SizedBox(height: 16),
              Btn(tr('close'), quiet: true, sm: false,
                  onTap: () => Navigator.of(context).pop()),
            ]),
          ),
        ),
      ),
    );
  }

  Widget _label(Tk t, String s) => Padding(
        padding: const EdgeInsets.only(bottom: 8),
        child: Text(s, style: ui(t, 12.5, weight: 600)),
      );

  /// Шаг списком: номер, что делает, и сделан ли. Галочка ставится по
  /// СОСТОЯНИЮ железки, а не по факту нажатия: нажали и не получилось —
  /// человек должен это видеть.
  Widget _step(Tk t, int n, String title, String sub, bool done, Widget action) =>
      Padding(
        padding: const EdgeInsets.only(bottom: 11),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Container(
            width: 22,
            height: 22,
            alignment: Alignment.center,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              color: done ? t.ok.withValues(alpha: .2) : t.surf2,
              border: Border.all(color: done ? t.ok : t.lineSoft),
            ),
            child: Text(done ? '✓' : '$n',
                style: ui(t, 11.5, weight: 600, color: done ? t.ok : t.ink3)),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(title, style: ui(t, 12.5, weight: 600)),
              const SizedBox(height: 2),
              Text(sub, style: ui(t, 11.5, color: t.ink3)),
            ]),
          ),
          const SizedBox(width: 8),
          action,
        ]),
      );
}
