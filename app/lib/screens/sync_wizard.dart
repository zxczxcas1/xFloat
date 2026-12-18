// Мастер слияния двух ключей. Ключи симметричны (ARCHITECTURE §7): у
// каждого свой Vault, и разойтись они могут в обе стороны — на одном
// завели запись, на другом сменили пароль.
//
// Слияние НЕ перезатирает: сводим по записям, старшая ревизия побеждает,
// недостающее доливается в обе стороны, удаления разносятся надгробиями.
// Настоящее расхождение (обе стороны правили одну запись) в тишине не
// решается — такие имена уходят в резолвер конфликтов, а в Vault до
// решения человека остаётся НАШ вариант.
import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../theme.dart';
import '../widgets/key_art.dart';
import '../widgets/pin_pad.dart';
import '../widgets/detector.dart';
import '../widgets/ui.dart';

/// Возвращает true, если человек попросил перейти к разбору конфликтов.
/// Резолвер открывает ВЫЗЫВАЮЩИЙ — после того как диалог закрылся:
/// звать его отсюда значило бы работать уже мёртвым контекстом.
Future<bool?> openSyncWizard(BuildContext context, AppModel model) {
  return showGeneralDialog<bool>(
    context: context,
    barrierDismissible: false,
    barrierLabel: 'sync',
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
    pageBuilder: (context, _, _) => _SyncWizard(model: model),
  );
}

enum _Step { scan, plan, pin, working, done }

class _SyncWizard extends StatefulWidget {
  final AppModel model;
  const _SyncWizard({required this.model});

  @override
  State<_SyncWizard> createState() => _SyncWizardState();
}

class _SyncWizardState extends State<_SyncWizard> {
  _Step _step = _Step.scan;
  Timer? _poll;
  String? _serial, _fw;
  /// Порода второй железки: у токена свой путь чтения Vault.
  String _device = 'yubikey';
  bool _hasVault = false;
  String? _error;
  bool _pinErr = false;
  int _records = 0, _took = 0;
  List<String> _conflicts = const [];

  @override
  void initState() {
    super.initState();
    _scan();
    _poll = Timer.periodic(const Duration(milliseconds: 1500), (_) {
      if (_step == _Step.scan) _scan();
    });
  }

  @override
  void dispose() {
    _poll?.cancel();
    super.dispose();
  }

  Future<void> _scan() async {
    final r = await widget.model.backupTargets();
    if (!mounted || _step != _Step.scan) return;
    // Сличать можно с железкой ЛЮБОЙ породы: у резерва-токена Vault тот
    // же, читается своим путём. Ищем ту, что НЕСЁТ Vault: сливать с
    // пустой нечего, и предлагать её значило бы вести в тупик.
    final all = [
      ...(r['cards'] as List? ?? const []).cast<Map<String, dynamic>>(),
      ...(r['tokens'] as List? ?? const []).cast<Map<String, dynamic>>(),
    ].where((c) => c['current'] != true).toList();
    if (all.isEmpty) return;
    final c = all.firstWhere((x) => x['has_vault'] == true,
        orElse: () => all.first);
    setState(() {
      _serial = '${c['serial']}';
      _fw = c['fw'] as String?;
      _device = c['device'] as String? ?? 'yubikey';
      _hasVault = c['has_vault'] == true;
      _step = _Step.plan;
    });
  }

  Future<void> _merge(List<int> digits) async {
    final serial = _serial;
    if (serial == null) return;
    setState(() {
      _pinErr = false;
      _error = null;
      _step = _Step.working;
    });
    final r = await widget.model.syncKey(serial, digits, device: _device);
    if (!mounted) return;
    if (r['ok'] == true) {
      setState(() {
        _records = (r['records'] as num?)?.toInt() ?? 0;
        _took = (r['took_theirs'] as num?)?.toInt() ?? 0;
        _conflicts =
            (r['conflicts'] as List? ?? const []).map((e) => '$e').toList();
        _step = _Step.done;
      });
    } else {
      // Сливать мешает не только неверный PIN: «тот же ключ», «только
      // обёртка», «коснитесь ключа», расхождение семей ключей, частичный
      // успех. Каждый повтор с вводом PIN тратит попытку PIV, а их три —
      // свалив всё на PIN, интерфейс подталкивал бы человека заблокировать
      // резервный ключ ошибкой, к PIN не относящейся.
      final msg = errOf(r);
      final aboutPin = msg.contains('PIN');
      setState(() {
        _pinErr = aboutPin;
        _error = msg;
        _step = aboutPin ? _Step.pin : _Step.plan;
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
              _Step.scan => _scanStep(t),
              _Step.plan => _planStep(t),
              _Step.pin => _pinStep(t),
              _Step.working => _center(t, tr('sk_working')),
              _Step.done => _doneStep(t),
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

  Widget _scanStep(Tk t) => Column(mainAxisSize: MainAxisSize.min, children: [
        Text(tr('sk_title'), style: lbl(t)),
        const SizedBox(height: 12),
        const KeyArt(calling: true, size: 90),
        const SizedBox(height: 16),
        Text(tr('bk_wait_t'), style: ui(t, 18, weight: 600)),
        const SizedBox(height: 7),
        Text(tr('sk_wait_s'),
            style: ui(t, 12.5, color: t.ink2), textAlign: TextAlign.center),
        const SizedBox(height: 16),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('cancel'), quiet: true, sm: false,
              onTap: () => Navigator.of(context).pop()),
        ]),
      ]);

  Widget _planStep(Tk t) => Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(tr('sk_title'), style: lbl(t)),
          const SizedBox(height: 12),
          Row(children: [
            Ic('key', 18, t.acc),
            const SizedBox(width: 9),
            Text('${tr('bk_found')} $_serial', style: ui(t, 15, weight: 600)),
            const Spacer(),
            Text(_fw ?? '', style: mono(t, 10.5, color: t.ink3)),
          ]),
          const SizedBox(height: 12),
          Text(tr('sk_how'), style: ui(t, 12.5, color: t.ink2)),
          if (!_hasVault) ...[
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: t.warn.withValues(alpha: .1),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: t.warn.withValues(alpha: .45)),
              ),
              child: Text(tr('sk_no_vault'), style: ui(t, 12.5, color: t.warn)),
            ),
          ],
          if (_error != null) ...[
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(11),
              decoration: BoxDecoration(
                color: t.crit.withValues(alpha: .1),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: t.crit.withValues(alpha: .45)),
              ),
              child: Text(_error!, style: ui(t, 12.5, color: t.ink2)),
            ),
          ],
          const SizedBox(height: 14),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(_error != null ? tr('close') : tr('cancel'),
                quiet: _error == null, solid: _error != null, sm: false,
                onTap: () => Navigator.of(context).pop()),
            if (_error == null) ...[
              const SizedBox(width: 8),
              Btn(tr('sk_go'), solid: true, sm: false,
                  onTap: _hasVault ? () => setState(() => _step = _Step.pin) : null),
            ],
          ]),
        ],
      );

  Widget _pinStep(Tk t) => Column(mainAxisSize: MainAxisSize.min, children: [
        Text(tr('sk_title'), style: lbl(t)),
        const SizedBox(height: 12),
        const SizedBox(height: 2),
        // Тот же ключ, что на воротах и в сцене касания: PIN везде в одной стилистике.
        Detector(found: true, size: 72, device: widget.model.status.device),
        const SizedBox(height: 10),
        Text(tr('sk_pin_t'), style: ui(t, 18, weight: 600)),
        const SizedBox(height: 7),
        Text('${tr('sk_pin_s')} $_serial',
            style: ui(t, 12.5, color: t.ink2), textAlign: TextAlign.center),
        const SizedBox(height: 16),
        PinPad(error: _pinErr, onComplete: _merge),
        if (_error != null) ...[
          const SizedBox(height: 8),
          Text(_error!, style: ui(t, 12.5, color: t.crit)),
        ],
        const SizedBox(height: 12),
        Btn(tr('cancel'), quiet: true,
            onTap: () => Navigator.of(context).pop()),
      ]);

  Widget _doneStep(Tk t) => Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(tr('sk_title'), style: lbl(t)),
          const SizedBox(height: 14),
          Row(children: [
            Ic(_conflicts.isEmpty ? 'shield' : 'diff', 20,
                _conflicts.isEmpty ? t.ok : t.warn),
            const SizedBox(width: 10),
            Text(tr('sk_done_t'), style: ui(t, 15, weight: 600)),
          ]),
          const SizedBox(height: 12),
          _line(t, tr('rec_count'), '$_records'),
          _line(t, tr('sk_took'), '$_took'),
          if (_conflicts.isNotEmpty) ...[
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(11),
              decoration: BoxDecoration(
                color: t.warn.withValues(alpha: .1),
                borderRadius: BorderRadius.circular(11),
                border: Border.all(color: t.warn.withValues(alpha: .45)),
              ),
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text('${tr('sk_conflicts')} · ${_conflicts.length}',
                    style: ui(t, 12.5, weight: 600, color: t.warn)),
                const SizedBox(height: 3),
                Text(tr('sk_conflicts_s'), style: ui(t, 11.5, color: t.ink3)),
              ]),
            ),
          ],
          const SizedBox(height: 16),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            if (_conflicts.isNotEmpty) ...[
              Btn(tr('cf_resolve'), sm: false,
                  onTap: () => Navigator.of(context).pop(true)),
              const Spacer(),
            ],
            Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
          ]),
        ],
      );

  Widget _line(Tk t, String k, String v) => Padding(
        padding: const EdgeInsets.only(bottom: 6),
        child: Row(children: [
          Expanded(child: Text(k, style: ui(t, 12.5, color: t.ink3))),
          Text(v, style: mono(t, 12.5, color: t.ink)),
        ]),
      );
}
