import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../daemon/agent_bin.dart';
import '../i18n.dart';
import '../theme.dart';
import '../widgets/kit.dart';
import '../widgets/ui.dart';

Future<void> connectAiAgent(BuildContext context) async {
  final r = await AgentBin.run(['mcp-install', '--gui'], patience: const Duration(seconds: 60));
  if (!context.mounted) return;
  // `--gui`: «Дальше: …» служба не пишет — это говорит подсказка ниже.
  final text = r.ok ? r.out.trim() : r.problem;
  await sheet<void>(context, Builder(builder: (context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Row(children: [
        Ic(r.ok ? 'check' : 'x', 15, r.ok ? t.ok : t.crit),
        const SizedBox(width: 8),
        Text(tr(r.ok ? 'ai_conn_ok' : 'ai_conn_fail'), style: ui(t, 15, weight: 600)),
      ]),
      const SizedBox(height: 10),
      SelectableText(text, style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 10),
      Text(tr('ai_conn_say'), style: ui(t, fMeta, color: t.ink3)),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('ai_conn_copy'), icon: 'copy', quiet: true, onTap: () {
          Clipboard.setData(ClipboardData(text: tr('ai_conn_phrase')));
          toast(context, tr('ai_conn_copied'));
        }),
        const SizedBox(width: 8),
        Btn(tr('close'), solid: true, sm: false, onTap: () => Navigator.of(context).pop()),
      ]),
    ]);
  }));
}
