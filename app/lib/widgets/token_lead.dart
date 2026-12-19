
import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import '../theme.dart';
import 'kit.dart';
import 'ui.dart';

class TokenLead extends StatefulWidget {
  final AppModel model;
  final Access a;
  final String icon;
  final bool big;
  const TokenLead(this.model, this.a, this.icon, {super.key, this.big = true});

  @override
  State<TokenLead> createState() => _TokenLeadState();
}

class _TokenLeadState extends State<TokenLead> {
  bool _busy = false;

  /// «сегодня», «вчера» или дата — когда проверяли.
  static String _when(int at) {
    final d = DateTime.fromMillisecondsSinceEpoch(at * 1000);
    final now = DateTime.now();
    final diff = DateTime(now.year, now.month, now.day)
        .difference(DateTime(d.year, d.month, d.day))
        .inDays;
    return diff <= 0 ? tr('tc_today') : diff == 1 ? tr('tc_yesterday') : dmy(at);
  }

  Future<void> _run() async {
    if (_busy) return;
    setState(() => _busy = true);
    final r = await widget.model.tokenCheck(widget.a.id);
    if (!mounted) return;
    setState(() => _busy = false);
    if (r['ok'] != true) {
      toast(context, errOf(r));
    } else if (r['state'] == 'dead') {
      toast(context, trs('tc_dead_toast', '${r['note'] ?? ''}'));
    } else if (r['state'] == 'unknown') {
      toast(context, trs('tc_unknown_toast', '${r['note'] ?? ''}'));
    } else {
      toast(context, tr('tc_ok_toast'));
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final a = widget.a;
    final Color? tint = _busy
        ? t.acc
        : switch (a.checkState) {
            'ok' => t.ok,
            'dead' => t.crit,
            _ => null,
          };
    final head = _busy
        ? tr('tc_busy')
        : switch (a.checkState) {
            'ok' => trs('tc_ok', _when(a.checkAt)),
            'dead' => tr('tc_dead'),
            'unknown' => tr('tc_unknown'),
            _ => tr('tc_none'),
          };
    final tip = [
      head,
      if (a.checkNote.isNotEmpty) a.checkNote,
      if (a.checkAt > 0 && a.checkState != 'ok') trs('tc_at', dmy(a.checkAt)),
      tr('tc_tip'),
    ].join('\n');
    return Tooltip(
      message: tip,
      child: MouseRegion(
        cursor: SystemMouseCursors.click,
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: _run,
          child: Lead(widget.icon, big: widget.big, tint: tint),
        ),
      ),
    );
  }
}
