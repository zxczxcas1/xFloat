// Импорт из Bitwarden с умной сверкой: выбрать файл выгрузки, показать
// ПЛАН (что заведём, что допишем, что пропустим), и по согласию применить
// всё одной транзакцией — одним касанием.
//
// Разбор и сверка — в bitwarden.dart (под тестами). Здесь только экран и
// перевод плана в вызов службы.
import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../bitwarden.dart';
import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import '../platform.dart' as plat;
import '../theme.dart';
import '../widgets/ui.dart';

Future<void> openBwImport(BuildContext context, AppModel model) async {
  final t = Theme.of(context).extension<Tk>()!;
  final path = await plat.pickFile(tr('bw_pick'), exts: const ['json']);
  if (path == null || !context.mounted) return;

  List<BwLogin> logins;
  try {
    final raw = await File(path).readAsString();
    final j = jsonDecode(raw);
    if (j is! Map<String, dynamic>) throw const FormatException('not-a-map');
    logins = parseBitwarden(j);
  } catch (e) {
    if (context.mounted) toast(context, tr('bw_bad_file'));
    return;
  }
  if (logins.isEmpty) {
    if (context.mounted) toast(context, tr('bw_empty'));
    return;
  }

  final plan = planBitwardenImport(logins, model.records);
  final creates = plan.where((a) => a.kind == BwActKind.createLogin).length;
  final adds = plan
      .where((a) => a.kind == BwActKind.addPass || a.kind == BwActKind.addTotp)
      .length;
  final pks = plan.where((a) => a.kind == BwActKind.createPasskey).length;
  final skips = plan.where((a) => a.kind == BwActKind.skipDup).length;
  final willDo = creates + adds + pks;

  if (!context.mounted) return;
  var go = false;
  await sheet(context, Column(mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    Text(tr('bw_import'), style: ui(t, 15, weight: 600)),
    const SizedBox(height: 8),
    // Сводка: не копии, а недостающее — вот что уже видно до применения.
    Text(tr('bw_summary')
            .replaceFirst('%n', '$creates')
            .replaceFirst('%a', '$adds')
            .replaceFirst('%p', '$pks')
            .replaceFirst('%s', '$skips'),
        style: ui(t, 12.5, color: t.ink2)),
    const SizedBox(height: 12),
    ConstrainedBox(
      constraints: const BoxConstraints(maxHeight: 320),
      child: SingleChildScrollView(
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          for (final a in plan)
            Padding(
              padding: const EdgeInsets.only(bottom: 5),
              child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Ic(_icon(a.kind), 13, _color(t, a.kind)),
                const SizedBox(width: 8),
                Expanded(child: Text(_desc(a),
                    style: ui(t, 11.5,
                        color: a.kind == BwActKind.skipDup ? t.ink3 : t.ink2))),
              ]),
            ),
        ]),
      ),
    ),
    const SizedBox(height: 14),
    Row(mainAxisAlignment: MainAxisAlignment.end, children: [
      Btn(tr('cancel'), quiet: true, sm: false,
          onTap: () => Navigator.of(context).pop()),
      const SizedBox(width: 8),
      Btn(willDo == 0 ? tr('bw_nothing') : trs('bw_do', '$willDo'),
          solid: true, sm: false,
          onTap: willDo == 0 ? null : () { go = true; Navigator.of(context).pop(); }),
    ]),
  ]));
  if (!go || !context.mounted) return;

  // План → вызов службы. Пасскеи — отдельным списком (служба переведёт
  // PKCS#8 в наш ключ), логины — правками add/edit.
  final ops = <Map<String, dynamic>>[];
  final passkeys = <Map<String, dynamic>>[];
  final byName = {for (final r in model.records) r.name: r};
  for (final a in plan) {
    switch (a.kind) {
      case BwActKind.createLogin:
        final auth = <String>['pass', if (a.src.totp.isNotEmpty) 'totp'];
        ops.add({
          'op': 'add', 'secret': a.src.password,
          'record': {
            'name': a.src.name.isEmpty ? a.src.host : a.src.name,
            'category': 'web', 'tier': 'norm', 'auth': auth,
            'username': a.src.username, 'addr': a.src.host,
            if (a.src.totp.isNotEmpty) 'totp': a.src.totp,
          },
        });
      case BwActKind.addPass:
        final ex = byName[a.into];
        if (ex == null) break;
        ops.add({
          'op': 'edit', 'name': ex.name, 'secret': a.src.password,
          'record': _recWith(ex, addAuth: 'pass'),
        });
      case BwActKind.addTotp:
        final ex = byName[a.into];
        if (ex == null) break;
        ops.add({
          'op': 'edit', 'name': ex.name,
          'record': {..._recWith(ex, addAuth: 'totp'), 'totp': a.src.totp},
        });
      case BwActKind.createPasskey:
        final p = a.passkey!;
        passkeys.add({
          'rpid': p.rpId, 'user_name': p.userName, 'user_handle': p.userHandle,
          'cred_id': p.credId, 'key_pkcs8': p.keyPkcs8,
          'name': '',
        });
      case BwActKind.skipDup:
        break;
    }
  }

  final r = await model.importBitwarden(ops, passkeys);
  if (!context.mounted) return;
  // Итог — отдельным окном, а не мелькающим тостом: видно и сколько
  // легло, и — при сбое — ПОЧЕМУ (раньше ошибка тонула в тосте).
  final ok = r['ok'] == true;
  await sheet(context, Column(mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    Row(children: [
      Ic(ok ? 'check' : 'x', 17, ok ? t.acc : t.crit),
      const SizedBox(width: 8),
      Text(tr(ok ? 'bw_done_t' : 'bw_fail_t'), style: ui(t, 15, weight: 600)),
    ]),
    const SizedBox(height: 8),
    Text(
        ok
            ? tr('bw_done_sum')
                .replaceFirst('%c', '$creates')
                .replaceFirst('%a', '$adds')
                .replaceFirst('%p', '$pks')
                .replaceFirst('%s', '$skips')
            : errOf(r),
        style: ui(t, 12.5, color: ok ? t.ink2 : t.crit)),
    const SizedBox(height: 14),
    Row(mainAxisAlignment: MainAxisAlignment.end, children: [
      Btn(tr('bw_close'), solid: true, sm: false,
          onTap: () => Navigator.of(context).pop()),
    ]),
  ]));
}

/// JSON записи с добавленным способом входа (не теряя прежних).
Map<String, dynamic> _recWith(VaultRecord r, {required String addAuth}) {
  final auth = [...r.auth, if (!r.auth.contains(addAuth)) addAuth];
  return {
    'name': r.name, 'category': r.category, 'tag': r.tag, 'tier': r.tier,
    'auth': auth, 'username': r.username, 'addr': r.addr,
    'desc': r.desc, 'note': r.note,
  };
}

/// Описание пункта плана — словарём, не литералом (проверка жаргона).
String _desc(BwAction a) => switch (a.kind) {
      BwActKind.createLogin => trs('bw_a_new',
          a.src.name.isEmpty ? a.src.host : a.src.name),
      BwActKind.addPass => trs('bw_a_pass', a.into ?? ''),
      BwActKind.addTotp => trs('bw_a_totp', a.into ?? ''),
      BwActKind.createPasskey => trs('bw_a_pk',
          '${a.passkey!.rpId} · ${a.passkey!.userName}'),
      BwActKind.skipDup => a.passkey != null
          ? trs('bw_a_skip_pk', '${a.passkey!.rpId} · ${a.passkey!.userName}')
          : trs('bw_a_skip', a.into ?? ''),
    };

String _icon(BwActKind k) => switch (k) {
      BwActKind.createLogin => 'plus',
      BwActKind.addPass || BwActKind.addTotp => 'sliders',
      BwActKind.createPasskey => 'shield',
      BwActKind.skipDup => 'x',
    };

Color _color(Tk t, BwActKind k) => switch (k) {
      BwActKind.skipDup => t.ink3,
      _ => t.acc,
    };
