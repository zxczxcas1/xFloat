
import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../theme.dart';
import '../widgets/kit.dart' show FChip;
import '../widgets/ui.dart';

String auditRes(Map<String, dynamic> e) {
  final r = e['res'];
  if (r == 'ok' || r == 'err' || r == 'deny') return r as String;
  return e['ok'] == true ? 'ok' : 'deny';
}

/// Кто совершил действие — коротким словом. Для ИИ — его имя.
String auditWho(Map<String, dynamic> e) {
  final client = (e['client'] as String?) ?? '';
  return switch (e['who']) {
    'ai' => client.startsWith('ai:') ? client.substring(3) : tr('au_who_ai'),
    'ext' => tr('au_who_ext'),
    'app' => tr('au_who_app'),
    'phone' => tr('au_who_phone'),
    'service' => tr('au_who_service'),
    _ => client,
  };
}

Future<void> auditSheet(BuildContext context, AppModel model,
    {bool aiOnly = false}) async {
  final t = Theme.of(context).extension<Tk>()!;
  final r = await model.auditTail(300);
  if (!context.mounted) return;
  if (r['ok'] != true) {
    toast(context, errOf(r));
    return;
  }
  final all = (r['events'] as List? ?? const []).cast<Map<String, dynamic>>();
  String when(int ts) {
    final d = DateTime.fromMillisecondsSinceEpoch(ts * 1000);
    String p(int v) => v.toString().padLeft(2, '0');
    return '${p(d.day)}.${p(d.month)} ${p(d.hour)}:${p(d.minute)}';
  }

  var filter = aiOnly ? 1 : 0; // 0 все · 1 ИИ · 2 отказы · 3 ошибки
  await sheet(context, StatefulBuilder(builder: (context, set) {
    final events = all.where((e) => switch (filter) {
          1 => aiRelated(e),
          2 => auditRes(e) == 'deny',
          3 => auditRes(e) == 'err',
          _ => true,
        }).toList();
    return Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('au_t'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 4),
      Text(tr('au_hint'), style: ui(t, 11.5, color: t.ink3)),
      const SizedBox(height: 10),
      Wrap(spacing: 6, runSpacing: 6, children: [
        FChip(tr('au_all'), filter == 0, onTap: () => set(() => filter = 0)),
        FChip(tr('au_only_ai'), filter == 1, icon: 'shield',
            onTap: () => set(() => filter = 1)),
        FChip(tr('au_errs'), filter == 3, onTap: () => set(() => filter = 3)),
        FChip(tr('au_fails'), filter == 2, warn: true,
            onTap: () => set(() => filter = 2)),
      ]),
      const SizedBox(height: 8),
      if (events.isEmpty)
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 14),
          child: Text(tr('au_empty'), style: ui(t, 12.5, color: t.ink3)),
        )
      else
        ConstrainedBox(
          // Лента — на остаток высоты окна: в компактном окне (620) полная
          // лента на 440 выталкивала кнопку «Закрыть» за край.
          constraints: BoxConstraints(
              maxHeight: (MediaQuery.sizeOf(context).height - 290).clamp(160.0, 440.0)),
          child: ListView(shrinkWrap: true, children: [
            for (final e in events) _row(t, e, when),
          ]),
        ),
      const SizedBox(height: 12),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
      ]),
    ]);
  }));
}

/// Про ИИ — не только действия агента, но и выдача, отзыв, запросы,
/// подтверждения и прежние записи MCP (до того, как агент стал
/// представляться). Telegram — тоже: его открывают агентам, и вход,
/// выход, чтение и отправка лежат в одной ленте с остальным. Ключ на
/// сервер и подпись SSH — ИИ, когда их сделал агент (клиент «ai:…»).
bool aiRelated(Map<String, dynamic> e) {
  final ev = (e['ev'] as String?) ?? '';
  final client = (e['client'] as String?) ?? '';
  return e['who'] == 'ai' || client.startsWith('ai:') ||
      ev.startsWith('ai_') || ev.startsWith('mcp_') || ev.startsWith('tg_');
}

Widget _row(Tk t, Map<String, dynamic> e, String Function(int) when) {
  final res = auditRes(e);
  final ai = aiRelated(e);
  final target = (e['target'] as String?) ?? '';
  final detail = (e['detail'] as String?) ?? '';
  final time = Text(when((e['ts'] as num?)?.toInt() ?? 0), style: mono(t, 10.5, color: t.ink3));
  // Человеческое имя события от службы; своего нет — как есть.
  final title = Text((e['said'] as String?) ?? (e['ev'] as String? ?? '?'),
      overflow: TextOverflow.ellipsis,
      style: ui(t, 11.5, weight: 600, color: res == 'deny' ? t.crit : t.ink));
  final rec = Text(target, overflow: TextOverflow.ellipsis, style: mono(t, 10.5, color: t.ink2));
  final who = Text(auditWho(e), overflow: TextOverflow.ellipsis,
      style: ui(t, 10.5, weight: ai ? 600 : 400, color: ai ? t.acc : t.ink3));
  final mark = res == 'ok'
      ? null
      : Text(tr(res == 'err' ? 'au_error' : 'au_denied'),
          style: ui(t, 10.5, color: res == 'err' ? t.warn : t.crit));
  return Container(
    padding: const EdgeInsets.symmetric(vertical: 6),
    decoration: BoxDecoration(border: Border(top: BorderSide(color: t.lineSoft))),
    child: LayoutBuilder(builder: (context, box) {
      // В узком окне имя агента и запись съедали название события до
      // одной буквы («И…»): там они уходят на вторую строку.
      final narrow = box.maxWidth < 460;
      return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        if (narrow) ...[
          Row(children: [
            time,
            const SizedBox(width: 9),
            Expanded(child: title),
            if (mark != null) ...[const SizedBox(width: 6), mark],
          ]),
          Padding(
            padding: const EdgeInsets.only(left: 74, top: 2),
            child: Row(children: [
              if (target.isNotEmpty) ...[Flexible(child: rec), const SizedBox(width: 8)],
              Flexible(child: who),
            ]),
          ),
        ] else
          // Название события — целиком (до 200), имя агента — до 130,
          // остаток строки — записи: раньше название делило место с
          // записью и обрезалось («ИИ пора…»).
          Row(children: [
            time,
            const SizedBox(width: 9),
            ConstrainedBox(constraints: const BoxConstraints(maxWidth: 200), child: title),
            const SizedBox(width: 8),
            Expanded(child: target.isEmpty ? const SizedBox.shrink() : rec),
            const SizedBox(width: 8),
            ConstrainedBox(constraints: const BoxConstraints(maxWidth: 130), child: who),
            if (mark != null) ...[const SizedBox(width: 6), mark],
          ]),
        if (detail.isNotEmpty)
          Padding(
            padding: const EdgeInsets.only(left: 74, top: 2),
            // Четыре строки: подробности агента бывают списком правок
            // (переименование папки, перенос входа), и двух не хватало.
            child: Text(detail, maxLines: 4, overflow: TextOverflow.ellipsis,
                style: mono(t, 10.5, color: t.ink2)),
          ),
      ]);
    }),
  );
}
