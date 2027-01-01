// Серверы: реестр, где развёрнут наш ключ, и укрепление SSH — тем самым
// кодом с зашитым порядком (пароль → проверка ключа → закрытие пароля).
// Пароль сервера вводится здесь на один вызов, уходит демону, не хранится.
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../models.dart';
import '../errors.dart';
import '../i18n.dart';
import '../platform.dart' as plat;
import '../ssh_cmd.dart';
import '../tabs.dart';
import '../theme.dart';
import '../widgets/kit.dart';
import '../widgets/pin_pad.dart';
import '../widgets/ui.dart';
import 'record_form.dart';

/// Показывать ли скрытые устройства — эфемерный вид-переключатель раздела
/// (сбрасывается при перезапуске). Само скрытие живёт флагом `hidden` у
/// записи устройства и переживает перезапуск.
bool _srvShowHidden = false;

/// Вид раздела — эфемерные переключатели, как в списке Секретов:
/// поиск, фильтр по состоянию входа, место (первая часть метки) и
/// свёрнутые категории.
String _srvQuery = '';
String? _srvKind;
String _srvPlace = '';
final Set<String> _srvClosed = {};

const bool srvPlaybooksInside = true;
List<Map<String, dynamic>>? _srvPb;
bool _srvCatalog = false;

String _pbName(Map<String, dynamic> p) =>
    ((p['meta'] as Map?)?['name'] as String?) ?? (p['id'] as String? ?? '');

/// Ступень защиты устройства: по паролю → ключ есть (пароль открыт) →
/// только ключ; «замурован» — пароль закрыт, а наш ключ не пускают.
String srvStage(Map<String, dynamic> x) {
  if (x['lockedOut'] == true) return 'locked';
  if (x['hardened'] == true) return 'hard';
  if (x['deployed'] == true) return 'key';
  return 'pass';
}

/// Идёт ли сейчас опрос серверов (кнопка «Проверить все»).
bool _srvProbing = false;

/// Когда в последний раз гоняли ТИХУЮ пробу (после разблокировки).
/// Чаще раза в несколько часов не ходим: каждая проба — неудачная
/// попытка входа в логах сервера, а fail2ban такие считает.
DateTime? _srvQuietAt;

/// Кого опрашивать: все нескрытые устройства с хостом.
List<Map<String, dynamic>> _probeTargets(AppSettings settings) => [
      for (final x in settings.servers)
        if (x['hidden'] != true && (x['host'] as String?)?.isNotEmpty == true)
          {
            'host': x['host'],
            'user': x['user'] ?? 'root',
            'port': (x['port'] as num?)?.toInt() ?? 22,
          },
    ];

/// Применить ответы опроса к устройствам. Правила честности:
/// недостижим — флаги не трогаем (мы ничего не узнали, только дату);
/// пароль открыт — «только ключ» снимается, как бы ни было раньше;
/// ключ проверялся (полная проба) — `deployed` ставится по факту.
void _applyProbe(AppSettings settings, List<dynamic> results) {
  final now = DateTime.now().millisecondsSinceEpoch;
  for (final raw in results) {
    final m = raw as Map;
    final s = settings.servers.firstWhere(
      (x) =>
          (x['host'] as String?)?.toLowerCase() ==
              (m['host'] as String?)?.toLowerCase() &&
          (x['user'] ?? 'root') == m['user'] &&
          ((x['port'] as num?)?.toInt() ?? 22) == (m['port'] as num?)?.toInt(),
      orElse: () => <String, dynamic>{},
    );
    if (s.isEmpty) continue;
    s['probedAt'] = now;
    if (m['reachable'] != true) {
      s['noLink'] = true;
      continue;
    }
    s['noLink'] = false;
    final pwOpen = m['password_open']; // bool? — null, если не разобрали
    final keyOk = m['key_ok']; // bool? — null у тихой пробы
    if (pwOpen == true) s['hardened'] = false;
    if (pwOpen == false &&
        (keyOk == true || (keyOk == null && s['deployed'] == true))) {
      s['hardened'] = true;
    }
    if (keyOk != null) {
      s['deployed'] = keyOk == true;
      if (keyOk != true) s['hardened'] = false;
    }
    // «Замурован»: пароль закрыт, а наш ключ не пускают — надо разбираться
    // руками. Тихая проба ключа не знает — отметку не трогает.
    if (keyOk != null || pwOpen == true) {
      s['lockedOut'] = keyOk == false && pwOpen == false;
    }
  }
  settings.save();
}

/// Тихая проверка после разблокировки: без касаний (ключ не проверяем),
/// не чаще раза в 6 часов. Ловит главный дрейф — «пароль снова открыт» —
/// и обновляет достижимость. Разблокировку не задерживает: уходит фоном.
Future<void> maybeQuietProbeServers(AppModel model, AppSettings settings) async {
  final now = DateTime.now();
  if (_srvQuietAt != null &&
      now.difference(_srvQuietAt!) < const Duration(hours: 6)) {
    return;
  }
  final targets = _probeTargets(settings);
  if (targets.isEmpty) return;
  _srvQuietAt = now;
  final r = await model.serverProbe(targets, quiet: true);
  if (r['ok'] == true) {
    _applyProbe(settings, (r['results'] as List?) ?? const []);
    model.refresh();
  }
}

class ServersPane extends StatelessWidget {
  final AppModel model;
  final AppSettings settings;
  final bool compact;
  const ServersPane(
      {super.key, required this.model, required this.settings, required this.compact});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    // Устройства приходят САМИ из Секретов: каждая запись со способом входа
    // SSH и реальным хостом материализуется устройством (добавляем
    // недостающие, идемпотентно). Заводить второй раз руками не надо.
    _syncFromRecords();

    final q = _srvQuery.trim().toLowerCase();
    final all = [
      for (var i = 0; i < settings.servers.length; i++)
        if (settings.servers[i]['hidden'] != true &&
            !notDevice(_recFor(settings.servers[i])?.category ?? '')) i,
    ];
    final hiddenCount = settings.servers.where((x) => x['hidden'] == true).length;
    // Счётчики фильтров — по всем видимым, не по отобранным: иначе число
    // на чипе менялось бы от соседнего чипа.
    final counts = <String, int>{};
    final places = <String, int>{};
    for (final i in all) {
      final x = settings.servers[i];
      final st = srvStage(x);
      counts[st] = (counts[st] ?? 0) + 1;
      if (x['noLink'] == true) counts['nolink'] = (counts['nolink'] ?? 0) + 1;
      final rec = _recFor(x);
      final p = rec == null ? '' : recPlace(rec);
      if (p.isNotEmpty) places[p] = (places[p] ?? 0) + 1;
    }
    final placeList = places.keys.toList()..sort((a, b) => places[b]!.compareTo(places[a]!));

    // Отбор: скрытые — по чипу; поиск — имя/адрес/тег; состояние и место.
    final picked = <int>[];
    for (var i = 0; i < settings.servers.length; i++) {
      final x = settings.servers[i];
      if ((x['hidden'] == true) != _srvShowHidden) continue;
      // Сайт с SSH (git, SFTP) — не устройство; строку не удаляем, просто
      // не показываем: вернётся сама, если запись перенесут в сервера.
      if (notDevice(_recFor(x)?.category ?? '')) continue;
      final rec = _recFor(x);
      if (!_srvShowHidden && _srvKind != null) {
        if (_srvKind == 'nolink' ? x['noLink'] != true : srvStage(x) != _srvKind) continue;
      }
      if (_srvPlace.isNotEmpty && (rec == null || recPlace(rec) != _srvPlace)) continue;
      if (q.isNotEmpty) {
        final hay = '${rec?.name ?? ''} ${x['user']}@${x['host']} '
                '${rec?.tag ?? ''} ${rec?.category ?? ''}'
            .toLowerCase();
        if (!fuzzyHit(hay, q)) continue;
      }
      picked.add(i);
    }
    // Внутри группы — по имени: состояние видно чипами сверху, а список
    // не должен перетасовываться после каждой проверки.
    picked.sort((a, b) => _title(settings.servers[a])
        .toLowerCase()
        .compareTo(_title(settings.servers[b]).toLowerCase()));
    // Группы по назначению, а не по произвольной категории: сервера,
    // сеть (роутеры, точки, контроллеры), базы, остальное — в этом порядке.
    final groups = <String, List<int>>{};
    for (final i in picked) {
      (groups[_srvGroup(_recFor(settings.servers[i])?.category ?? '')] ??= []).add(i);
    }
    const order = ['srv', 'net', 'db', 'other'];
    final cats = groups.keys.toList()
      ..sort((a, b) => order.indexOf(a).compareTo(order.indexOf(b)));

    void repaint() => (context as Element).markNeedsBuild();
    if (srvPlaybooksInside && _srvPb == null) {
      _srvPb = const [];
      model.playbooks().then((r) {
        _srvPb = [for (final x in (r['playbooks'] as List? ?? const [])) (x as Map).cast<String, dynamic>()];
        if (context.mounted) repaint();
      }).catchError((_) {});
    }
    final filtered = q.isNotEmpty || _srvKind != null || _srvPlace.isNotEmpty || _srvShowHidden;
    var n = 0;
    return LayoutBuilder(builder: (context, cs) {
      final side = compact ? 13.0 : 18.0;
      const extra = 0.0;
      return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Padding(
          padding: EdgeInsets.fromLTRB(side, 18, side + extra, 10),
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, mainAxisSize: MainAxisSize.min, children: [
            Row(children: [
              Expanded(
                child: Row(children: [
                  Flexible(
                    child: Text(tr('tab_srv'),
                        maxLines: 1, overflow: TextOverflow.ellipsis,
                        style: ui(t, compact ? 18 : 22, weight: 600)),
                  ),
                  const SizedBox(width: 10),
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text(filtered ? '${picked.length} ${tr('of')} ${all.length}' : '${all.length}',
                        style: ui(t, fBody, color: t.ink3)),
                  ),
                ]),
              ),
              // Опрос всех: одно касание на пачку. Пока идёт — значок
              // крутится на месте кнопки, а не меняет её ширину.
              if (_srvProbing)
                SizedBox(
                  width: kCtlH, height: kCtlH,
                  child: Center(child: SizedBox(width: 14, height: 14,
                      child: CircularProgressIndicator(strokeWidth: 2, color: t.acc))),
                )
              else
                Btn(tr('srv_access_check'), icon: 'shield',
                    onTap: () => _probeAll(context, repaint)),
              const SizedBox(width: 7),
              Btn(tr('add'), icon: 'plus', solid: true, onTap: () => _addServer(context)),
            ]),
            const SizedBox(height: 12),
            FindField(hint: tr('srv_search'), initial: _srvQuery,
                onChanged: (v) { _srvQuery = v; repaint(); }),
            const SizedBox(height: 10),
            // Чипы состояний: «По паролю 9» — это и сводка, и фильтр, и
            // очередь работы: нажал — остались те, кому нужен ключ.
            Row(children: [
              FChip(tr('v2_all'), _srvKind == null && !_srvShowHidden, onTap: () {
                _srvKind = null;
                _srvShowHidden = false;
                repaint();
              }),
              Expanded(
                child: SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: Row(children: [
                    for (final (k, label, ic, warn) in [
                      ('pass', tr('v2_s_pass'), 'key', true),
                      ('key', tr('v2_s_key'), 'shield', false),
                      ('hard', tr('v2_s_hard'), 'shield', false),
                      ('locked', tr('v2_s_locked'), 'lock', true),
                      ('nolink', tr('v2_s_nolink'), 'globe', false),
                    ])
                      if ((counts[k] ?? 0) > 0)
                        Padding(
                          padding: const EdgeInsets.only(left: 6),
                          child: FChip('$label ${counts[k]}', _srvKind == k && !_srvShowHidden,
                              icon: ic, warn: warn, clear: _srvKind == k && !_srvShowHidden, onTap: () {
                            _srvShowHidden = false;
                            _srvKind = _srvKind == k ? null : k;
                            repaint();
                          }),
                        ),
                    // Без чипа скрытое не вернуть — человек боялся бы прятать.
                    if (hiddenCount > 0)
                      Padding(
                        padding: const EdgeInsets.only(left: 6),
                        child: FChip('${tr('v2_s_hidden')} $hiddenCount', _srvShowHidden,
                            icon: 'min', quiet: true, clear: _srvShowHidden, onTap: () {
                          _srvShowHidden = !_srvShowHidden;
                          repaint();
                        }),
                      ),
                  ]),
                ),
              ),
            ]),
            if (placeList.length > 1) ...[
              const SizedBox(height: 8),
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Row(children: [
                  FChip(tr('v2_all'), _srvPlace.isEmpty, quiet: true,
                      onTap: () { _srvPlace = ''; repaint(); }),
                  for (final p in placeList.take(5))
                    Padding(
                      padding: const EdgeInsets.only(left: 6),
                      child: FChip(p, _srvPlace == p, quiet: true, onTap: () {
                        _srvPlace = _srvPlace == p ? '' : p;
                        repaint();
                      }),
                    ),
                ]),
              ),
            ],
          ]),
        ),
        Expanded(
          child: ListView(
            padding: EdgeInsets.fromLTRB(side, 2, side + extra, 26),
            children: [
              if (picked.isEmpty)
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 30),
                  child: Center(child: Text(settings.servers.isEmpty ? tr('srv_none') : tr('v2_s_empty'),
                      textAlign: TextAlign.center, style: ui(t, fBody, color: t.ink3))),
                ),
              for (final c in cats) ...[
                GestureDetector(
                  behavior: HitTestBehavior.opaque,
                  onTap: () {
                    _srvClosed.contains(c) ? _srvClosed.remove(c) : _srvClosed.add(c);
                    repaint();
                  },
                  child: SecHead(tr(const {'srv': 'srv_g_srv', 'net': 'srv_g_net', 'db': 'srv_g_db'}[c] ?? 'srv_g_other'), icon: c == 'net' ? 'router' : c == 'db' ? 'db' : 'server',
                      count: groups[c]!.length,
                      chev: _srvClosed.contains(c) ? 0 : .25),
                ),
                if (!_srvClosed.contains(c))
                  for (final i in groups[c]!)
                    _ServerCard(
                      key: ValueKey('srv-${settings.servers[i]['user']}@${settings.servers[i]['host']}:${settings.servers[i]['port']}'),
                      model: model, settings: settings, index: i, order: n++,
                      onChanged: repaint,
                    ),
              ],
              if (srvPlaybooksInside) ...[
                GestureDetector(
                  behavior: HitTestBehavior.opaque,
                  onTap: () { _srvCatalog = !_srvCatalog; repaint(); },
                  child: SecHead(tr('v2_pb_catalog'), icon: 'doc', count: _srvPb?.length ?? 0,
                      chev: _srvCatalog ? .25 : 0, note: _srvCatalog ? null : tr('v2_pb_catalog_s')),
                ),
                if (_srvCatalog)
                  for (final p in _srvPb ?? const <Map<String, dynamic>>[])
                    Container(
                      margin: const EdgeInsets.only(bottom: 6),
                      padding: const EdgeInsets.fromLTRB(10, 9, 10, 9),
                      decoration: glassDeco(t),
                      child: Row(children: [
                        const Lead('doc'),
                        const SizedBox(width: 11),
                        Expanded(
                          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                            Text(_pbName(p), maxLines: 1, overflow: TextOverflow.ellipsis,
                                style: ui(t, fTitle, weight: 600)),
                            Text(((p['meta'] as Map?)?['desc'] as String?) ?? '',
                                maxLines: 1, overflow: TextOverflow.ellipsis,
                                style: ui(t, fMeta, color: t.ink3)),
                          ]),
                        ),
                        const SizedBox(width: 8),
                        SizedBox(width: kMainW,
                            child: Btn(tr('pb_apply'), onTap: () => model.openTab(Tabs.play))),
                      ]),
                    ),
              ] else ...[
                const SizedBox(height: 14),
                Row(children: [
                  Ic('doc', kIcMeta, t.ink3),
                  const SizedBox(width: 7),
                  Expanded(child: Text(tr('srv_ansible'), style: ui(t, fMeta, color: t.ink3))),
                ]),
              ],
            ],
          ),
        ),
      ]);
    });
  }

  /// Полный опрос всех устройств: достижимость, парольная дверь и наш
  /// ключ. Ключ — это подпись агентом, отсюда одно касание на всю пачку
  /// (остальные подписи проходят по кэшу касания).
  Future<void> _probeAll(BuildContext context, VoidCallback repaint) async {
    final targets = [
      for (final x in settings.servers)
        if (x['hidden'] != true && (x['host'] as String?)?.isNotEmpty == true)
          {
            'host': x['host'],
            'user': x['user'] ?? 'root',
            'port': (x['port'] as num?)?.toInt() ?? 22,
            'record': _recFor(x)?.name ?? '',
          },
    ];
    if (targets.isEmpty) return;
    _srvProbing = true;
    repaint();
    try {
      final r = await model.accessCheck(targets);
      if (r['ok'] == true) {
        final res = (r['results'] as List?) ?? const [];
        // Достижимость и ключ — те же отметки, что у пробы; плюс итог
        // проверки доступа у каждого сервера.
        _applyProbe(settings, [
          for (final m in res)
            {
              ...(m as Map).cast<String, dynamic>(),
              'reachable': m['verdict'] != 'down',
              'key_ok': m['key'] == 'ok' ? true : m['key'] == 'bad' ? false : null,
            }
        ]);
        for (final m in res) {
          final mm = m as Map;
          for (final x in settings.servers) {
            if ((x['host'] as String?)?.toLowerCase() == (mm['host'] as String?)?.toLowerCase() &&
                (x['user'] ?? 'root') == mm['user'] &&
                ((x['port'] as num?)?.toInt() ?? 22) == (mm['port'] as num?)?.toInt()) {
              x['access'] = mm['verdict'];
            }
          }
        }
        settings.save();
        final bad = res.where((m) => (m as Map)['verdict'] != 'ok').length;
        if (context.mounted) {
          toast(context, bad == 0
              ? trs('srv_access_all_ok', res.length)
              : trs('srv_access_bad', bad));
        }
      } else if (context.mounted) {
        toast(context, errOf(r));
      }
    } finally {
      _srvProbing = false;
      repaint();
    }
  }

  /// Хост и SSH-порт устройства из записи. Адрес есть — берём его (без
  /// схемы и пути); адрес пуст — вытаскиваем IP или домен из НАЗВАНИЯ:
  /// у части серверов хост написан только в имени. Не нашли ничего
  /// хостоподобного — `null`: устройство без хоста бессмысленно, а
  /// «🖥️ Сервер…» как хост — мусор в списке.
  ///
  /// Порт: адресный порт берём, только если он не веб-панельный. `:8006`
  /// у Proxmox и `:8443` у Plesk — это их UI, а не sshd; для устройства
  /// SSH там нужен 22. Нестандартный ssh-порт (панель :8443) сохраняем.
  static (String, int)? _hostPort(VaultRecord r) {
    final addr = r.addr.trim()
        .replaceFirst(RegExp(r'^[a-z][a-z0-9+.\-]*://', caseSensitive: false), '')
        .split('/')
        .first;
    var host = addr.split(':').first.trim();
    int? p = addr.contains(':') ? int.tryParse(addr.split(':').last) : null;
    final ipRe = RegExp(r'^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$');
    final domRe = RegExp(r'^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9\-]+)+$',
        caseSensitive: false);
    if (host.isEmpty || !(ipRe.hasMatch(host) || domRe.hasMatch(host))) {
      // В адресе хоста нет — ищем в имени первый IP или домен.
      final m = RegExp(
              r'(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)+',
              caseSensitive: false)
          .firstMatch(r.name);
      if (m == null) return null;
      host = m.group(0)!;
      p = null; // порт из имени не угадываем
    }
    const web = {80, 443, 8006, 8080, 8443, 8123, 9000, 9443, 10000};
    final port = (p != null && p > 0 && !web.contains(p)) ? p : 22;
    return (host, port);
  }

  /// ssh-«концы» записи: пары (логин, id доступа). У v2-карточки (`multi`)
  /// ssh живёт в ДОСТУПАХ — по одному концу на каждый ssh-доступ (у каждого
  /// свой логин), id доступа нужен, чтобы показать именно его пароль. Один
  /// хост так даёт несколько серверов — по логину. У плоской (v1) записи —
  /// один конец с её логином и `null` (пароль лежит прямо в записи). Запись
  /// без ssh — пусто.
  static List<(String, String?)> _sshEnds(VaultRecord r) {
    if (r.multi) {
      final out = <(String, String?)>[];
      for (final a in r.creds) {
        if (a.kind != 'ssh' && !a.auth.contains('ssh')) continue;
        out.add((a.username.isEmpty ? 'root' : a.username, a.id));
      }
      return out;
    }
    if (r.auth.contains('ssh')) {
      return [(r.username.isEmpty ? 'root' : r.username, null)];
    }
    return const [];
  }

  /// Материализовать записи Секретов со способом входа SSH в устройства:
  /// добавить недостающие в `settings.servers`. Идемпотентно — при
  /// повторном билде существующие пропускаются, диск трогаем только когда
  /// что-то реально добавили. Так список приходит из Секретов сам, без
  /// ручного «добавить из записей» и без второго ввода хоста.
  void _syncFromRecords() => syncServersFromRecords(model, settings);

  /// Запись Секрета, стоящая за устройством (по хосту/логину/порту) — её
  /// имя даёт заголовок карточки, категория — группу, тег — поиск. Нет
  /// совпадения — устройство «ручное» (сервер без секрета).
  VaultRecord? _recFor(Map<String, dynamic> x) {
    final host = (x['host'] as String?)?.toLowerCase() ?? '';
    final user = (x['user'] as String?) ?? 'root';
    final port = (x['port'] as num?)?.toInt() ?? 22;
    for (final r in model.records) {
      final hp = _hostPort(r);
      if (hp == null || hp.$1.toLowerCase() != host || hp.$2 != port) continue;
      for (final (u, _) in _sshEnds(r)) {
        if (u == user) return r;
      }
    }
    return null;
  }

  String _title(Map<String, dynamic> x) =>
      _recFor(x)?.name ?? '${x['user']}@${x['host']}';

  /// Группа «Серверов» по категории записи. Своя категория и без
  /// категории — «Другое»: человек увидит их и разложит сам.
  static String _srvGroup(String cat) => switch (cat) {
        'srv' => 'srv',
        'net' => 'net',
        'db' => 'db',
        _ => 'other',
      };

  /// Сайт, почта, бизнес — не устройство, даже если у записи есть вход
  /// по SSH (git по SSH у Forgejo, SFTP у хостинга). В «Серверах» им
  /// места нет: ключ туда не ставят, а пробы только пугают «нет связи».
  static bool notDevice(String cat) => const {'web', 'mail', 'biz'}.contains(cat);

  Future<void> _addServer(BuildContext context) async {
    final t = Theme.of(context).extension<Tk>()!;
    final host = TextEditingController();
    final user = TextEditingController(text: 'root');
    final port = TextEditingController(text: '22');

    InputDecoration deco(String h) => InputDecoration(
          hintText: h, hintStyle: ui(t, 12.5, color: t.ink3),
          isDense: true,
          contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
          filled: true, fillColor: t.surf,
          enabledBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.line)),
          focusedBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.acc)),
        );

    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('srv_add'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 12),
      Text(tr('srv_host').toUpperCase(), style: lbl(t)),
      const SizedBox(height: 5),
      TextField(controller: host, style: ui(t, 12.5), cursorColor: t.acc,
          decoration: deco('server.example.com')),
      const SizedBox(height: 10),
      Row(children: [
        Expanded(flex: 2, child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(tr('srv_user').toUpperCase(), style: lbl(t)),
          const SizedBox(height: 5),
          TextField(controller: user, style: ui(t, 12.5), cursorColor: t.acc, decoration: deco('root')),
        ])),
        const SizedBox(width: 10),
        Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(tr('srv_port').toUpperCase(), style: lbl(t)),
          const SizedBox(height: 5),
          TextField(controller: port, style: ui(t, 12.5), cursorColor: t.acc,
              keyboardType: TextInputType.number, decoration: deco('22')),
        ])),
      ]),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn(tr('save'), solid: true, sm: false, onTap: () {
          final want = host.text.trim();
          // Пустой адрес прежде просто выходил из обработчика: человек
          // жал «Сохранить» и не происходило НИЧЕГО — ни записи, ни
          // слова. Кнопка, которая молчит, читается как сломанная.
          if (want.isEmpty) {
            toast(context, tr('srv_need_host'));
            return;
          }
          final port2 = int.tryParse(port.text.trim()) ?? 22;
          final user2 = user.text.trim().isEmpty ? 'root' : user.text.trim();
          // Тот же адрес с тем же входом уже есть — второй строкой он
          // ничего не добавит, а список запутает.
          final same = settings.servers.any((x) =>
              (x['host'] as String?)?.toLowerCase() == want.toLowerCase() &&
              (x['user'] as String?) == user2 &&
              (x['port'] as num?)?.toInt() == port2);
          if (same) {
            toast(context, tr('srv_already'));
            return;
          }
          settings.servers.add({
            'host': want,
            'user': user2,
            'port': port2,
            'hardened': false,
          });
          settings.save();
          Navigator.of(context).pop();
          // Как в «Добавить из записей»: без слова и перерисовки итог
          // выглядел так, будто не сработало (ревизия).
          toast(context, trs('mng_added', '$user2@$want'));
          (context as Element).markNeedsBuild();
        }),
      ]),
    ]));
  }
}

class _ServerCard extends StatefulWidget {
  final AppModel model;
  final AppSettings settings;
  final int index, order;
  final VoidCallback onChanged;
  const _ServerCard({super.key, required this.model, required this.settings,
      required this.index, this.order = 0, required this.onChanged});

  @override
  State<_ServerCard> createState() => _ServerCardState();
}

class _ServerCardState extends State<_ServerCard> {
  bool _busy = false, _hover = false;
  List<String>? _steps;
  /// Развёрнута ли карточка. По умолчанию свёрнута: список из десятков
  /// серверов держится обзорным, а рядовые кнопки прячутся до клика.
  /// Главное действие и состояние видны и свёрнутыми.
  bool _expanded = false;

  Map<String, dynamic> get s => widget.settings.servers[widget.index];

  /// Одна раскрытая карточка на окно — см. [openCard].
  String get _cardKey => 'srv:${s['user']}@${s['host']}:${s['port'] ?? 22}';
  void _syncOpen() {
    final mine = openCard.value == _cardKey;
    if (mine != _expanded && mounted) setState(() => _expanded = mine);
  }
  void _toggleOpen() => openCard.value = _expanded ? null : _cardKey;

  @override
  void initState() {
    super.initState();
    openCard.addListener(_syncOpen);
    _expanded = openCard.value == _cardKey;
  }

  @override
  void dispose() {
    openCard.removeListener(_syncOpen);
    super.dispose();
  }

  (VaultRecord, Access?)? _passwordCred() {
    final host = (s['host'] as String).toLowerCase();
    final user = (s['user'] as String?)?.toLowerCase() ?? '';
    // v2: пароль в ssh-доступе карточки того же хоста — ищем по логину.
    for (final r in widget.model.records) {
      if (!r.multi) continue;
      final hp = ServersPane._hostPort(r);
      if (hp == null || hp.$1.toLowerCase() != host) continue;
      for (final a in r.creds) {
        if (a.kind != 'ssh' && !a.auth.contains('ssh')) continue;
        if (!a.hasPass) continue; // ключ без пароля — спросим окном
        final au = (a.username.isEmpty ? 'root' : a.username).toLowerCase();
        if (au != user) continue;
        return (r, a);
      }
    }
    // v1: плоская запись с паролем по хосту — как было.
    VaultRecord? best;
    for (final r in widget.model.records) {
      if (r.multi) continue;
      if (!r.auth.contains('pass')) continue;
      final hp = ServersPane._hostPort(r);
      if (hp == null || hp.$1.toLowerCase() != host) continue;
      final ru = r.username.toLowerCase();
      // Логин мешает совпадению, только если задан у обоих и различается.
      if (user.isNotEmpty && ru.isNotEmpty && ru != user) continue;
      // Точное совпадение по логину — лучший кандидат; иначе первый по хосту.
      if (best == null || (ru == user && user.isNotEmpty)) best = r;
    }
    return best == null ? null : (best, null);
  }

  /// SSH-вход записи, стоящий за ЭТИМ сервером: тот же хост и порт, логин
  /// входа (пусто — root) равен логину сервера. У входа может быть свой
  /// закрытый ключ и «ходить через» — ими «Терминал» и «Доступы» и ходят.
  (VaultRecord, Access)? _sshCred() {
    final host = '${s['host']}'.toLowerCase();
    final user = '${s['user'] ?? 'root'}';
    final port = (s['port'] as num?)?.toInt() ?? 22;
    for (final r in widget.model.records) {
      if (!r.multi) continue;
      final hp = ServersPane._hostPort(r);
      if (hp == null || hp.$1.toLowerCase() != host || hp.$2 != port) continue;
      for (final a in r.creds) {
        if (a.kind != 'ssh' && !a.auth.contains('ssh')) continue;
        if ((a.username.isEmpty ? 'root' : a.username) == user) return (r, a);
      }
    }
    return null;
  }

  /// PIN критичного закрытого ключа входа — пин-падом.
  Future<List<int>?> _keyPin(VaultRecord r, Access a) => askPin(context, tr('crit_rec'),
      '«${r.name}» — ${presenceHint(widget.model.status)}', token: widget.model.status.isToken);

  /// Чем входить в «Доступах»: закрытый ключ входа записи и/или «ходить
  /// через» — служба возьмёт их сама (`SshAs`); нет ни того ни другого —
  /// ключ YubiKey (`null`). Критичный ключ (свой или промежуточного) —
  /// PIN один раз на лист. Первое `false` — человек отменил пин-пад.
  Future<(bool, SshAs?)> _keyAs() async {
    final c = _sshCred();
    if (c == null) return (true, null);
    final (r, a) = c;
    final via = a.jump.trim();
    if (!a.hasKey && via.isEmpty) return (true, null);
    final end = via.isEmpty ? null : sshJumpEnd(widget.model.records, via);
    final crit = (a.hasKey && a.crit) || (end?.acc?.hasKey == true && end!.acc!.crit);
    if (!crit) return (true, SshAs(r.name, a.id));
    final d = await _keyPin(r, a);
    if (d == null) return (false, null);
    return (true, SshAs(r.name, a.id, digits: d));
  }

  Future<String?> _serverPassword() async {
    final pc = _passwordCred();
    // Секрета нет — единственный путь ручной ввод.
    if (pc == null) return _askPassword();
    final (rec, access) = pc;
    final crit = access?.crit ?? rec.crit;
    List<int>? digits = const [];
    if (crit) {
      digits = await askPin(context, tr('crit_rec'),
          '«${rec.name}» — ${presenceHint(widget.model.status)}',
          token: widget.model.status.isToken);
      if (digits == null) return null; // отменил пин-пад
    }
    final res = await widget.model.reveal(rec,
        access: access?.id, digits: digits.isEmpty ? null : digits);
    if (!mounted) return null;
    if (res['ok'] == true) return (res['value'] as String?) ?? '';
    toast(context, errOf(res));
    return null;
  }

  Future<String?> _askPassword() async {
    final t = Theme.of(context).extension<Tk>()!;
    final ctrl = TextEditingController();
    return sheet<String>(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text('${s['user']}@${s['host']}', style: ui(t, 15, weight: 600)),
      const SizedBox(height: 10),
      Text(tr('srv_pass').toUpperCase(), style: lbl(t)),
      const SizedBox(height: 5),
      TextField(controller: ctrl, obscureText: true, autofocus: true,
          style: mono(t, 12.5), cursorColor: t.acc,
          onSubmitted: (v) => Navigator.of(context).pop(v),
          decoration: InputDecoration(
            isDense: true, filled: true, fillColor: t.surf,
            contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
            enabledBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.line)),
            focusedBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.acc)),
          )),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn('OK', solid: true, sm: false, onTap: () => Navigator.of(context).pop(ctrl.text)),
      ]),
    ]));
  }

  /// Чья строка authorized_keys — словами: человек, наш ключ, резерв или
  /// неизвестный (тогда — его комментарий).
  InlineSpan _keyWho(Tk t, Map<String, dynamic> k) {
    // Строка пропуска (cert-authority) — рядом с ключом, но это не ключ.
    final alg = TextSpan(
        text: '${k['pass'] == true ? ' · ${tr('srv_key_pass')}' : ''} · ${k['alg'] ?? ''}',
        style: ui(t, 11.5, color: t.ink3));
    return switch ('${k['who'] ?? (k['ours'] == true ? 'ours' : 'unknown')}') {
      'person' => TextSpan(children: [
          TextSpan(text: '${k['name']}', style: ui(t, 12.5, weight: 600, color: t.ink)), alg]),
      'ours' => TextSpan(children: [
          TextSpan(text: tr('srv_key_ours'), style: ui(t, 11.5, color: t.acc)), alg]),
      'backup' => TextSpan(children: [
          TextSpan(text: trs('srv_key_who_backup', k['name']), style: ui(t, 11.5, color: t.acc)), alg]),
      _ => TextSpan(children: [
          TextSpan(text: '${k['comment'] ?? ''}', style: ui(t, 11.5, color: t.ink2)),
          TextSpan(text: ' · ${tr('srv_key_who_unknown')}', style: ui(t, 11.5, color: t.warn)),
          alg]),
    };
  }

  /// Выдать вход человеку из «Людей»: его открытые ключи — аккаунту на
  /// сервере. Аккаунт подсказываем из логина Git: один человек — свой
  /// аккаунт, а не общий root. `true` — выдано.
  Future<bool> _personGrant(String host, String user, int port, Future<String> Function() needPw,
      {SshAs? as_}) async {
    final t = Theme.of(context).extension<Tk>()!;
    final r = await widget.model.peopleList();
    if (!mounted) return false;
    final people = [
      for (final p in (r['people'] as List? ?? const []))
        if (p is Map<String, dynamic> && '${p['ssh_pubkey'] ?? ''}'.trim().isNotEmpty) p,
    ];
    final loginCtrl = TextEditingController();
    String? pick;
    String suggest(Map<String, dynamic> p) {
      final g = '${p['git_login'] ?? ''}'.toLowerCase();
      return RegExp(r'^[a-z_][a-z0-9_-]{0,31}$').hasMatch(g) ? g : '';
    }
    final go = await sheet<bool>(context, StatefulBuilder(builder: (context, set) => Column(
        mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text('${tr('srv_key_person')} · $host', style: ui(t, 15, weight: 600)),
      const SizedBox(height: 7),
      Text(people.isEmpty ? tr('srv_key_person_none') : tr('srv_key_person_s'),
          style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 10),
      Wrap(spacing: 6, runSpacing: 6, children: [
        for (final p in people)
          FChip('${p['name']}', pick == '${p['id']}', icon: 'user', onTap: () => set(() {
            pick = '${p['id']}';
            loginCtrl.text = suggest(p);
          })),
      ]),
      if (people.isNotEmpty) ...[
        const SizedBox(height: 10),
        TextField(
          controller: loginCtrl, maxLines: 1,
          style: mono(t, 12.5), cursorColor: t.acc,
          decoration: InputDecoration(
            hintText: tr('srv_key_login_hint'), hintStyle: ui(t, 11.5, color: t.ink3),
            isDense: true, filled: true, fillColor: t.surf,
            contentPadding: const EdgeInsets.all(10),
            enabledBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.line)),
            focusedBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.acc)),
          ),
        ),
      ],
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop(false)),
        const SizedBox(width: 8),
        Btn(tr('srv_key_grant_btn'), solid: true, sm: false,
            onTap: pick == null ? null : () => Navigator.of(context).pop(true)),
      ]),
    ])));
    final login = loginCtrl.text.trim();
    loginCtrl.dispose();
    if (go != true || pick == null) return false;
    final res = await widget.model.personKeyGrant(host, user, port, pick!,
        login: login, password: login.isEmpty || login == user ? '' : await needPw(), as_: as_);
    if (!mounted) return false;
    final name = '${people.firstWhere((p) => p['id'] == pick)['name']}';
    toast(context, res['ok'] == true
        ? trs('srv_key_person_done', '$name → ${res['login'] ?? user}@$host')
        : errOf(res));
    return res['ok'] == true;
  }

  /// Реестр доверенных ключей сервера (фаза 4): кто пускается по SSH.
  /// Добавить — например, ключ резервного YubiKey; отозвать — ключ
  /// утерянной железки. Свой ключ без force не отзывается — не запрёмся.
  Future<void> _keysSheet() async {
    final t = Theme.of(context).extension<Tk>()!;
    final host = s['host'] as String;
    final user = s['user'] as String;
    // Порт может не приехать (правка руками, старая настройка, синк с
    // другой машины). Приведение `as int` на таком падало — а падает оно
    // не в списке, а в момент, когда человек уже нажал действие.
    final port = (s['port'] as int?) ?? 22;
    List<Map<String, dynamic>>? accounts;
    String? error;
    // Пароль сервера для sudo — сводка и правка чужих файлов требуют
    // root. Берётся из записи ОДИН раз на лист (критичная — пин-падом)
    // и дальше переиспользуется; root-сессии не нужен вовсе.
    var rootPw = '';
    Future<String> needPw() async {
      if (user == 'root' || rootPw.isNotEmpty) return rootPw;
      rootPw = await _serverPassword() ?? '';
      return rootPw;
    }
    // Закрытый ключ входа записи и «ходить через» — вход ими, иначе ключ
    // YubiKey. PIN критичного ключа живёт до закрытия листа.
    final (go, as_) = await _keyAs();
    if (!go || !mounted) return;
    await sheet(context, StatefulBuilder(builder: (context, refresh) {
      if (accounts == null && error == null) {
        Future(() async {
          final pw = await needPw();
          return widget.model.serverKeys(host, user, port, password: pw, as_: as_);
        }).then((r) => refresh(() {
              if (r['ok'] == true) {
                accounts = ((r['accounts'] as List?) ?? const [])
                    .cast<Map<String, dynamic>>();
              } else {
                error = errOf(r);
              }
            }));
      }
      return Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text('${tr('srv_keys')} · $host', style: ui(t, 15, weight: 600)),
        const SizedBox(height: 7),
        Text(tr('srv_keys_s'), style: ui(t, 12.5, color: t.ink2)),
        const SizedBox(height: 10),
        if (error != null)
          Text(error!, style: ui(t, 12.5, color: t.crit))
        else if (accounts == null)
          Center(child: Padding(
            padding: const EdgeInsets.all(18),
            child: SizedBox(width: 18, height: 18,
                child: CircularProgressIndicator(strokeWidth: 2, color: t.acc)),
          ))
        else ...[
          // Ключей бывает много (резервы, люди, старые выдачи) — список
          // прокручивается, кнопки под ним остаются на месте.
          Flexible(child: SingleChildScrollView(child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          for (final acc in accounts!) ...[
            Padding(
              padding: const EdgeInsets.only(top: 8, bottom: 2),
              child: Row(children: [
                Ic('user', 13, t.ink3),
                const SizedBox(width: 7),
                Text(acc['login'] as String? ?? '',
                    style: mono(t, 12.5, weight: FontWeight.w600)),
                const SizedBox(width: 6),
                Text('· ${((acc['keys'] as List?) ?? const []).length}',
                    style: ui(t, 11.5, color: t.ink3)),
              ]),
            ),
            for (final k in ((acc['keys'] as List?) ?? const [])
                .cast<Map<String, dynamic>>())
              Container(
                padding: const EdgeInsets.symmetric(vertical: 7),
                decoration: BoxDecoration(
                    border: Border(top: BorderSide(color: t.lineSoft))),
                child: Row(children: [
                  Ic('key', 13, k['ours'] == true ? t.acc : t.ink3),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Column(crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                      // Чья строка — по самому ключу (служба сверяет с
                      // «Людьми» и резервами), а не по комментарию.
                      Text.rich(_keyWho(t, k), maxLines: 1, overflow: TextOverflow.ellipsis),
                      Text((k['fingerprint'] as String?) ?? '—',
                          style: mono(t, 10.5, color: t.ink3),
                          overflow: TextOverflow.ellipsis),
                      // Временная выдача — sshd сам отзовёт по сроку.
                      if ((k['expiry'] as String? ?? '').isNotEmpty)
                        Text('${tr('srv_key_until')} ${_prettyExpiry(k['expiry'] as String)}',
                            style: ui(t, 10.5, color: t.acc)),
                    ]),
                  ),
                  const SizedBox(width: 6),
                  // Ручной отзыв — у КАЖДОГО ключа каждого аккаунта.
                  Btn('', icon: 'x', danger: true, tip: tr('srv_key_revoke_btn'),
                      onTap: () async {
                    final ours = k['ours'] == true;
                    final accLogin = acc['login'] as String? ?? '';
                    final go = await sheet<bool>(context, Column(
                        mainAxisSize: MainAxisSize.min,
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                      Text(tr('srv_key_revoke_t'), style: ui(t, 15, weight: 600)),
                      const SizedBox(height: 7),
                      Text(ours ? tr('srv_key_revoke_own') : tr('srv_key_revoke_s'),
                          style: ui(t, 12.5, color: ours ? t.crit : t.ink2)),
                      const SizedBox(height: 6),
                      Text('$accLogin · ${(k['fingerprint'] as String?) ?? ''}',
                          style: mono(t, 10.5, color: t.ink3)),
                      const SizedBox(height: 14),
                      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
                        Btn(tr('cancel'), quiet: true, sm: false,
                            onTap: () => Navigator.of(context).pop(false)),
                        const SizedBox(width: 8),
                        Btn(tr('srv_key_revoke_btn'), solid: true, danger: ours,
                            sm: false,
                            onTap: () => Navigator.of(context).pop(true)),
                      ]),
                    ]));
                    if (go != true) return;
                    // Ключ человека — отзывом человека: в журнале будет
                    // имя, а не голый отпечаток, и учёт его входов сойдётся.
                    final person = '${k['person'] ?? ''}';
                    final r = person.isNotEmpty
                        ? await widget.model.personKeyRevoke(host, user, port, person,
                            login: accLogin, password: accLogin == user ? '' : await needPw(), as_: as_)
                        : await widget.model.serverKeyRevoke(
                            host, user, port, k['fingerprint'] as String? ?? '',
                            force: ours, login: accLogin == user ? '' : accLogin,
                            password: accLogin == user ? '' : await needPw(), as_: as_);
                    if (!context.mounted) return;
                    if (r['ok'] == true) {
                      refresh(() => accounts = null); // перечитать
                    } else {
                      toast(context, errOf(r));
                    }
                  }),
                ]),
              ),
          ],
          ]))),
          const SizedBox(height: 10),
          // Сотруднику — его ключами из «Людей», без копирования строк.
          Btn(tr('srv_key_person'), icon: 'people', onTap: () async {
            final ok = await _personGrant(host, user, port, needPw, as_: as_);
            if (ok && context.mounted) refresh(() => accounts = null);
          }),
          const SizedBox(height: 6),
          Btn(tr('srv_key_add'), icon: 'plus', onTap: () async {
            final ctrl = TextEditingController();
            final nameCtrl = TextEditingController();
            final loginCtrl = TextEditingController();
            var admin = false;
            // Срок временной выдачи: null — бессрочно.
            Duration? ttl;
            InputDecoration deco(String hint) => InputDecoration(
                  hintText: hint,
                  hintStyle: ui(t, 11.5, color: t.ink3),
                  isDense: true, filled: true, fillColor: t.surf,
                  contentPadding: const EdgeInsets.all(10),
                  enabledBorder: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(9),
                      borderSide: BorderSide(color: t.line)),
                  focusedBorder: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(9),
                      borderSide: BorderSide(color: t.acc)),
                );
            final go = await sheet<bool>(context, Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              Text(tr('srv_key_add'), style: ui(t, 15, weight: 600)),
              const SizedBox(height: 7),
              Text(tr('srv_key_add_s'), style: ui(t, 12.5, color: t.ink2)),
              const SizedBox(height: 10),
              TextField(
                controller: ctrl, autofocus: true, maxLines: 3,
                style: mono(t, 10.5), cursorColor: t.acc,
                decoration: deco(tr('srv_key_hint')),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: nameCtrl, maxLines: 1,
                style: ui(t, 12.5), cursorColor: t.acc,
                decoration: deco(tr('srv_key_name_hint')),
              ),
              const SizedBox(height: 6),
              Text(tr('srv_key_name_s'), style: ui(t, 11.5, color: t.ink3)),
              const SizedBox(height: 10),
              TextField(
                controller: loginCtrl, maxLines: 1,
                style: mono(t, 12.5), cursorColor: t.acc,
                decoration: deco(tr('srv_key_login_hint')),
              ),
              const SizedBox(height: 6),
              Text(tr('srv_key_login_s'), style: ui(t, 11.5, color: t.ink3)),
              const SizedBox(height: 10),
              StatefulBuilder(builder: (context, setInner) => Row(children: [
                for (final (label, isAdmin) in [
                  (tr('srv_key_lvl_user'), false),
                  (tr('srv_key_lvl_admin'), true),
                ]) ...[
                  Expanded(
                    child: Btn(label,
                        solid: admin == isAdmin,
                        onTap: () => setInner(() => admin = isAdmin)),
                  ),
                  if (!isAdmin) const SizedBox(width: 6),
                ],
              ])),
              const SizedBox(height: 10),
              Text(tr('srv_key_ttl_s').toUpperCase(), style: lbl(t)),
              const SizedBox(height: 5),
              StatefulBuilder(builder: (context, setTtl) => Wrap(
                spacing: 6, runSpacing: 6,
                children: [
                  for (final (label, d) in <(String, Duration?)>[
                    (tr('srv_key_ttl_forever'), null),
                    (tr('srv_key_ttl_hour'), const Duration(hours: 1)),
                    (tr('srv_key_ttl_day'), const Duration(days: 1)),
                    (tr('srv_key_ttl_week'), const Duration(days: 7)),
                  ])
                    Btn(label, solid: ttl == d, onTap: () => setTtl(() => ttl = d)),
                ],
              )),
              const SizedBox(height: 14),
              Row(mainAxisAlignment: MainAxisAlignment.end, children: [
                Btn(tr('cancel'), quiet: true, sm: false,
                    onTap: () => Navigator.of(context).pop()),
                const SizedBox(width: 8),
                Btn(tr('add'), solid: true, sm: false,
                    onTap: () => Navigator.of(context).pop(true)),
              ]),
            ]));
            var line = ctrl.text.trim();
            final login = loginCtrl.text.trim();
            if (go != true || line.isEmpty) return;
            // Подпись → comment ключа (третье поле строки). Заменяем
            // родной комментарий на человеческий, если задан: список
            // доступов показывает именно его. Тип и тело ключа не трогаем.
            final name = nameCtrl.text.trim();
            if (name.isNotEmpty) {
              final parts = line.split(RegExp(r'\s+'));
              if (parts.length >= 2) line = '${parts[0]} ${parts[1]} $name';
            }
            // «Администратор» без имени аккаунта — противоречие: свой
            // authorized_keys прав не меняет. Молча проглотить галочку
            // нельзя — человек решит, что права выданы.
            if (admin && login.isEmpty) {
              if (context.mounted) toast(context, tr('srv_key_lvl_needs_login'));
              return;
            }
            final r = await widget.model.serverKeyGrant(
                host, user, port, line,
                login: login, admin: admin,
                expiry: ttl == null ? '' : _expiryUtc(ttl!),
                password: login.isEmpty ? '' : await needPw(), as_: as_);
            if (!context.mounted) return;
            if (r['ok'] == true) {
              toast(context,
                  login.isEmpty ? tr('srv_key_done') : trs('srv_key_done_as', login));
              // Сводка перечитается целиком — выданный аккаунт в ней виден.
              refresh(() => accounts = null);
            } else {
              toast(context, errOf(r));
            }
          }),
        ],
        const SizedBox(height: 12),
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          Btn(tr('close'), sm: false, onTap: () => Navigator.of(context).pop()),
        ]),
      ]);
    }));
    // PIN критичного ключа — только на время листа.
    final d = as_?.digits;
    if (d != null) d.fillRange(0, d.length, 0);
  }

  /// Правка устройства: адрес, логин, порт. Меняет строку НА МЕСТЕ (не
  /// пересоздаёт), чтобы устройство не потеряло своё место в целях
  /// плейбуков и «закалка» не сбросилась зря. Смена адреса/логина/порта
  /// — это уже другой сервер по сути входа, поэтому «закалку» снимаем:
  /// про НОВЫЙ адрес мы ещё ничего не знаем.
  Future<void> _editServer() async {
    final t = Theme.of(context).extension<Tk>()!;
    final s = widget.settings.servers[widget.index];
    final host = TextEditingController(text: '${s['host'] ?? ''}');
    final user = TextEditingController(
        text: '${s['user'] ?? ''}'.isEmpty ? 'root' : '${s['user']}');
    final port = TextEditingController(
        text: '${(s['port'] as num?)?.toInt() ?? 22}');
    InputDecoration deco(String h) => InputDecoration(
          hintText: h, hintStyle: ui(t, 12.5, color: t.ink3),
          isDense: true,
          contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
          filled: true, fillColor: t.surf,
          enabledBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.line)),
          focusedBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.acc)),
        );
    var saved = false;
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('srv_edit'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 12),
      Text(tr('srv_host').toUpperCase(), style: lbl(t)),
      const SizedBox(height: 5),
      TextField(controller: host, style: ui(t, 12.5), cursorColor: t.acc,
          decoration: deco('server.example.com')),
      const SizedBox(height: 10),
      Row(children: [
        Expanded(flex: 2, child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(tr('srv_user').toUpperCase(), style: lbl(t)),
          const SizedBox(height: 5),
          TextField(controller: user, style: ui(t, 12.5), cursorColor: t.acc, decoration: deco('root')),
        ])),
        const SizedBox(width: 10),
        Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(tr('srv_port').toUpperCase(), style: lbl(t)),
          const SizedBox(height: 5),
          TextField(controller: port, style: ui(t, 12.5), cursorColor: t.acc,
              keyboardType: TextInputType.number, decoration: deco('22')),
        ])),
      ]),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false,
            onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn(tr('save'), solid: true, sm: false, onTap: () {
          final want = host.text.trim();
          if (want.isEmpty) {
            toast(context, tr('srv_need_host'));
            return;
          }
          final port2 = int.tryParse(port.text.trim()) ?? 22;
          final user2 = user.text.trim().isEmpty ? 'root' : user.text.trim();
          // Дубликат другого устройства — не заводим второй такой же.
          final clash = widget.settings.servers.asMap().entries.any((e) =>
              e.key != widget.index &&
              (e.value['host'] as String?)?.toLowerCase() == want.toLowerCase() &&
              (e.value['user'] as String?) == user2 &&
              (e.value['port'] as num?)?.toInt() == port2);
          if (clash) {
            toast(context, tr('srv_already'));
            return;
          }
          final changed = want.toLowerCase() != '${s['host']}'.toLowerCase() ||
              user2 != '${s['user']}' ||
              port2 != ((s['port'] as num?)?.toInt() ?? 22);
          s['host'] = want;
          s['user'] = user2;
          s['port'] = port2;
          // Другой адрес — другой сервер по входу: про его закалку мы
          // ещё ничего не знаем, старую отметку тащить нельзя.
          if (changed) s['hardened'] = false;
          widget.settings.save();
          saved = true;
          Navigator.of(context).pop();
        }),
      ]),
    ]));
    if (saved && mounted) setState(() {});
  }

  /// Удаление устройства из списка. Спрашиваем и сразу говорим, чего
  /// НЕ произойдёт: на самой машине ничего не меняется, доступ остаётся.
  Future<void> _confirmDelete() async {
    final t = Theme.of(context).extension<Tk>()!;
    final s = widget.settings.servers[widget.index];
    final host = '${s['host'] ?? ''}';
    var yes = false;
    await sheet(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text('${tr('delete')} «$host»?', style: ui(t, 15, weight: 600)),
      const SizedBox(height: 6),
      Text(tr('del_dev_s'), style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false,
            onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn(tr('delete'), danger: true, sm: false, onTap: () {
          yes = true;
          Navigator.of(context).pop();
        }),
      ]),
    ]));
    if (!yes) return;
    widget.settings.servers.removeAt(widget.index);
    widget.settings.save();
    // Без этого карточка оставалась на экране, а индексы соседей уже
    // сдвинулись (ревизия): человек удалял дважды и сносил чужое.
    widget.onChanged();
  }

  Future<void> _preview() async {
    final pw = await _serverPassword();
    if (pw == null) return;
    if (pw.isEmpty) {
      // Пустое поле молча не делало ничего (ревизия) — тот же класс,
      // что srv_need_host.
      if (mounted) toast(context, tr('srv_pass_need'));
      return;
    }
    setState(() { _busy = true; _steps = null; });
    final r = await widget.model.hardenPreview(
        s['host'] as String, s['user'] as String, (s['port'] as int?) ?? 22, pw);
    if (!mounted) return;
    setState(() {
      _busy = false;
      _steps = r['ok'] == true
          ? [for (final x in (r['steps'] as List)) x.toString()]
          : ['✗ ${errOf(r)}'];
    });
  }

  Future<void> _harden() async {
    final t = Theme.of(context).extension<Tk>()!;
    final go = await sheet<bool>(context, Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('srv_harden_confirm'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 8),
      Text(tr('srv_harden_warn'), style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 14),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop(false)),
        const SizedBox(width: 8),
        Btn(tr('srv_harden'), solid: true, sm: false, onTap: () => Navigator.of(context).pop(true)),
      ]),
    ]));
    if (go != true) return;
    final pw = await _serverPassword();
    if (pw == null) return;
    if (pw.isEmpty) {
      // Пустое поле молча не делало ничего (ревизия) — тот же класс,
      // что srv_need_host.
      if (mounted) toast(context, tr('srv_pass_need'));
      return;
    }
    setState(() { _busy = true; _steps = null; });
    final r = await widget.model.hardenSsh(
        s['host'] as String, s['user'] as String, (s['port'] as int?) ?? 22, pw);
    if (!mounted) return;
    final ok = r['ok'] == true;
    setState(() {
      _busy = false;
      _steps = ok
          ? [for (final x in (r['steps'] as List)) x.toString()]
          : ['✗ ${errOf(r)}'];
    });
    if (ok) {
      s['hardened'] = true;
      widget.settings.save();
    }
  }

  /// Развернуть ключ, пароль НЕ трогая — «перейти на SSH» без запирания.
  /// Тот же обряд, что укрепление, но без закрытия пароля: безопасно и
  /// обратимо. Ставит флаг `deployed` — карточка переходит в состояние
  /// «ключ есть · пароль открыт».
  Future<void> _deploy() async {
    final pw = await _serverPassword();
    if (pw == null) return;
    if (pw.isEmpty) {
      if (mounted) toast(context, tr('srv_pass_need'));
      return;
    }
    setState(() { _busy = true; _steps = null; });
    final r = await widget.model.deployKey(
        s['host'] as String, s['user'] as String, (s['port'] as int?) ?? 22, pw);
    if (!mounted) return;
    final ok = r['ok'] == true;
    setState(() {
      _busy = false;
      _steps = ok
          ? [for (final x in (r['steps'] as List)) x.toString()]
          : ['✗ ${errOf(r)}'];
    });
    if (ok) {
      s['deployed'] = true;
      widget.settings.save();
      // Ключ на сервере — прописываем хост в ~/.ssh/config на наш агент,
      // чтобы и терминал пользователя, и Remote-SSH редактора сразу
      // ходили по ключу без ручной настройки.
      try {
        plat.ensureSshHost(s['host'] as String, s['user'] as String,
            (s['port'] as int?) ?? 22);
      } catch (_) {/* конфиг не записался — вход через кнопки всё равно работает */}
    }
  }

  void _hide() {
    s['hidden'] = true;
    widget.settings.save();
    if (mounted) toast(context, tr('srv_hidden_toast'));
    widget.onChanged();
  }

  void _unhide() {
    s['hidden'] = false;
    widget.settings.save();
    widget.onChanged();
  }

  /// Запись Секретов того же хоста/логина — чтобы «Терминал» шёл её
  /// проверенным лаунчером (он знает про наш ssh-agent). Нет записи —
  /// откроем ssh в терминал напрямую.
  VaultRecord? _anyRecord() {
    final host = (s['host'] as String).toLowerCase();
    final user = (s['user'] as String?)?.toLowerCase() ?? '';
    VaultRecord? best;
    for (final r in widget.model.records) {
      final hp = ServersPane._hostPort(r);
      if (hp == null || hp.$1.toLowerCase() != host) continue;
      final ru = r.username.toLowerCase();
      if (user.isNotEmpty && ru.isNotEmpty && ru != user) continue;
      if (best == null || (ru == user && user.isNotEmpty)) best = r;
    }
    return best;
  }

  Future<void> _terminal() async {
    final host = '${s['host']}';
    final user = '${s['user'] ?? 'root'}';
    final port = (s['port'] as int?) ?? 22;
    final c = _sshCred();
    final cmd = c == null
        ? sshTerminalCommand(agentSock: plat.sshAgentSocket(), host: host, port: port, at: '$user@')
        : await widget.model.sshCommandFor(c.$1, c.$2, host, port, '$user@', pinFor: _keyPin);
    if (cmd == null) {
      final why = widget.model.launchProblem;
      if (mounted && why != null) toast(context, why);
      return;
    }
    final ok = await plat.openTerminal(cmd, macTerm: regEffective('term'), prefer: regEffective('term'));
    // Молчание читается как «сломано»: если терминал не открылся (нет
    // прав на автоматизацию Terminal, нет эмулятора) — скажем прямо.
    if (mounted && !ok) toast(context, tr('no_app'));
  }

  Future<void> _claude(VaultRecord? rec) async {
    final host = s['host'] as String;
    final user = s['user'] as String? ?? 'root';
    final port = (s['port'] as int?) ?? 22;
    final title = rec == null ? host : splitTitle(rec.name).$1;
    final slug = title.replaceAll(RegExp(r'[^\p{L}\p{N}._-]+', unicode: true), '-')
        .replaceAll(RegExp(r'-+'), '-').replaceAll(RegExp(r'^-|-$'), '');
    final dir = Directory('${Platform.environment['HOME']}/xFloat-claude/${slug.isEmpty ? host : slug}');
    try {
      dir.createSync(recursive: true);
      final recLine = rec == null
          ? tr('claude_md_norec')
          : tr('claude_md_rec').replaceAll('%s', rec.name);
      final via = rec == null ? '' : ' (record: «${rec.name}»)';
      File('${dir.path}/CLAUDE.md').writeAsStringSync(
          '# $title — $user@$host:$port\n\n$recLine\n\n${tr('claude_md_body').replaceAll('%s', via)}\n');
    } catch (_) {
      if (mounted) toast(context, tr('claude_dir_fail'));
      return;
    }
    final ok = await plat.openTerminal('cd "${dir.path}" && claude',
        macTerm: regEffective('term'), prefer: regEffective('term'));
    if (mounted) toast(context, ok ? tr('claude_open').replaceAll('%s', title) : tr('no_app'));
  }

  Future<void> _editor() async {
    final host = s['host'];
    final user = s['user'];
    // Remote-SSH внутри уже запущенного редактора не видит env запуска —
    // ключ ему доступен только через ~/.ssh/config (IdentityAgent).
    try {
      plat.ensureSshHost(host as String, user as String,
          (s['port'] as int?) ?? 22);
    } catch (e) {
      // Молчать нельзя: без записи в ~/.ssh/config редактор не увидит наш
      // ключ и попросит пароль, а человек не поймёт, при чём тут xFloat.
      // Открыть всё же пробуем — вдруг хост прописан прежде.
      if (mounted) toast(context, '${tr('e_ssh_config')}: $e');
    }
    final app = regEffective('pencil');
    final cli = switch (app) {
      'VSCodium' => const [
          '/Applications/VSCodium.app/Contents/Resources/app/bin/codium',
          'codium'
        ],
      'Cursor' => const [
          '/Applications/Cursor.app/Contents/Resources/app/bin/cursor',
          'cursor'
        ],
      _ => const [
          '/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code',
          'code'
        ],
    };
    for (final bin in cli) {
      try {
        await Process.start(bin, ['-n', '--remote', 'ssh-remote+$user@$host'],
            mode: ProcessStartMode.detached,
            environment: {'SSH_AUTH_SOCK': plat.sshAgentSocket()});
        return;
      } catch (_) {/* нет бинаря — следующий кандидат */}
    }
    if (mounted) toast(context, tr('no_app'));
  }

  /// Меню «Ещё» — редкое, чтобы лицо карточки держало максимум три кнопки.
  /// Удаление — только у РУЧНЫХ устройств: у авто-устройства «удалить»
  /// бессмысленно (оно вернётся синхронизацией) — для него есть «Скрыть».
  /// «Изменить» есть у всех: ручному правим адрес, авто-устройству —
  /// его запись Секрета той же формой, что в «Секретах» (адрес оттуда).
  Widget _more(Tk t) {
    final manual = _anyRecord() == null;
    return Builder(builder: (bctx) => Btn('', icon: 'sliders', tip: tr('srv_more'), onTap: () async {
      final box = bctx.findRenderObject() as RenderBox;
      final overlay = Overlay.of(bctx).context.findRenderObject() as RenderBox;
      final at = box.localToGlobal(Offset(0, box.size.height + 4), ancestor: overlay);
      final v = await showMenu<String>(
        context: bctx,
        color: t.surf2,
        position: RelativeRect.fromRect(at & const Size(1, 1), Offset.zero & overlay.size),
        items: [
          _mi(t, 'preview', 'diff', tr('srv_preview')),
          _mi(t, 'hide', 'min', tr('srv_hide')),
          const PopupMenuDivider(),
          _mi(t, 'edit', 'pencil', tr('edit')),
          if (manual) _mi(t, 'delete', 'x', tr('delete'), danger: true),
        ],
      );
      if (v != null) _run(v);
    }));
  }

  /// Подпись свежести рядом с пилюлей: когда состояние измерялось и чем
  /// кончилось. Не проверялось вовсе — так и пишем, это честнее догадки.
  String _probeCaption() {
    final ts = (s['probedAt'] as num?)?.toInt();
    if (ts == null) return tr('srv_never_probed');
    final d = DateTime.fromMillisecondsSinceEpoch(ts);
    final now = DateTime.now();
    String two(int n) => n.toString().padLeft(2, '0');
    final today = DateTime(d.year, d.month, d.day);
    final diff = DateTime(now.year, now.month, now.day).difference(today).inDays;
    final when = diff == 0
        ? '${tr('srv_today')} ${two(d.hour)}:${two(d.minute)}'
        : diff == 1
            ? tr('srv_yesterday')
            : '${two(d.day)}.${two(d.month)}';
    if (s['noLink'] == true) return '${tr('srv_no_link')} · $when';
    // Итог «Проверить доступ» — первым: это ответ на вопрос «пустит ли».
    switch (s['access']) {
      case 'ok':
        return '${tr('srv_access_ok')} · $when';
      case 'pw_bad':
        return '${tr('srv_access_pw_bad')} · $when';
      case 'key_bad':
        return '${tr('srv_access_key_bad')} · $when';
    }
    if (s['lockedOut'] == true) return '${tr('srv_locked_out')} · $when';
    return '${tr('srv_probed')} $when';
  }

  PopupMenuItem<String> _mi(Tk t, String v, String icon, String label,
          {bool danger = false}) =>
      PopupMenuItem<String>(
        value: v, height: 38,
        child: Row(children: [
          Ic(icon, 15, danger ? t.crit : t.ink2),
          const SizedBox(width: 10),
          Text(label, style: ui(t, 12.5, color: danger ? t.crit : t.ink)),
        ]),
      );

  /// Выполнить действие по его коду — общий путь для кнопок карточки и
  /// пунктов контекстного меню (правый клик). Один список действий, чтобы
  /// клик правой мыши и кнопки не разошлись.
  void _run(String action) {
    switch (action) {
      case 'deploy': _deploy(); break;
      case 'harden': _harden(); break;
      case 'terminal': _terminal(); break;
      case 'editor': _editor(); break;
      case 'keys': _keysSheet(); break;
      case 'preview': _preview(); break;
      case 'hide': _hide(); break;
      case 'edit': _edit(); break;
      case 'delete': _confirmDelete(); break;
    }
  }

  /// «Изменить»: у авто-устройства — форма его записи Секрета (та же, что
  /// в «Секретах»), у ручного — адрес и вход самого устройства.
  void _edit() {
    final rec = _anyRecord();
    rec == null ? _editServer() : openRecordForm(context, widget.model, edit: rec);
  }

  /// Полный набор действий по состоянию — для контекстного меню правого
  /// клика. Главное действие (развернуть ключ / отключить пароль) первым,
  /// опасные (удалить) — отдельно и красным. У авто-устройства удаления
  /// нет («удалить» вернётся синком), а «Изменить» открывает его запись.
  List<PopupMenuEntry<String>> _actionItems(Tk t) {
    final hardened = s['hardened'] == true;
    final deployed = hardened || s['deployed'] == true;
    final manual = _anyRecord() == null;
    final editor = regEffective('pencil');
    return [
      if (!deployed) _mi(t, 'deploy', 'key', tr('srv_deploy')),
      if (deployed && !hardened) _mi(t, 'harden', 'lock', tr('srv_harden')),
      _mi(t, 'terminal', 'term', tr('terminal')),
      if (editor != null)
        _mi(t, 'editor', 'pencil',
            editor == 'Visual Studio Code' ? 'VS Code' : editor),
      _mi(t, 'keys', 'group', tr('srv_keys')),
      _mi(t, 'preview', 'diff', tr('srv_preview')),
      _mi(t, 'hide', 'min', tr('srv_hide')),
      const PopupMenuDivider(),
      _mi(t, 'edit', 'pencil', tr('edit')),
      if (manual) _mi(t, 'delete', 'x', tr('delete'), danger: true),
    ];
  }

  /// Показать контекстное меню всех действий у позиции курсора.
  void _contextMenu(BuildContext context, Offset globalPos) async {
    if (_busy) return;
    final t = Theme.of(context).extension<Tk>()!;
    final overlay =
        Overlay.of(context).context.findRenderObject() as RenderBox;
    final pick = await showMenu<String>(
      context: context,
      color: t.surf2,
      position: RelativeRect.fromRect(
          globalPos & const Size(1, 1), Offset.zero & overlay.size),
      items: _actionItems(t),
    );
    if (pick != null) _run(pick);
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;

    // Скрытая — приглушённая строка с одной кнопкой «Вернуть» той же
    // ширины, что «Войти»: правый край списка остаётся ровным.
    if (s['hidden'] == true) {
      return Container(
        margin: const EdgeInsets.only(bottom: 6),
        padding: const EdgeInsets.fromLTRB(10, 9, 10, 9),
        decoration: glassDeco(t),
        child: Row(children: [
          const Lead('min'),
          const SizedBox(width: 11),
          Expanded(child: Text('${s['user']}@${s['host']}:${s['port'] ?? 22}',
              style: mono(t, fBody, color: t.ink3), overflow: TextOverflow.ellipsis)),
          const SizedBox(width: 8),
          SizedBox(width: kMainW, child: Btn(tr('srv_unhide'), icon: 'rotate', onTap: _unhide)),
        ]),
      );
    }

    final stage = srvStage(s);
    // Коротко, теми же словами, что на чипах: подробности — в карточке.
    final (stText, stColor) = switch (stage) {
      'hard' => (tr('v2_s_hard').toLowerCase(), t.ok),
      'key' => (tr('v2_s_key').toLowerCase(), t.ok),
      'locked' => (tr('v2_s_locked').toLowerCase(), t.crit),
      _ => (tr('v2_s_pass').toLowerCase(), t.warn),
    };
    final rec = _anyRecord();
    final (title, sub) = splitTitle(rec?.name ?? '${s['user']}@${s['host']}');
    final host = sub.isNotEmpty && sub != s['host'] ? sub : '${s['host']}';

    final row = Padding(
      padding: const EdgeInsets.fromLTRB(10, 9, 10, 9),
      child: Row(children: [
        // Ключ стоит (или вход только по ключу) — значок зелёный, как у
        // проверенной записи в Секретах: защита на месте видна сразу.
        Lead('server', on: _expanded, big: true,
            tint: stage == 'key' || stage == 'hard' ? t.ok : null),
        const SizedBox(width: 11),
        Expanded(
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Row(children: [
              Flexible(child: Text(title, maxLines: 1, overflow: TextOverflow.ellipsis,
                  style: ui(t, fTitle, weight: 600))),
              if (rec != null && host != title) ...[
                const SizedBox(width: 6),
                Flexible(child: Text(host, maxLines: 1, overflow: TextOverflow.ellipsis,
                    style: ui(t, fBody, color: t.ink3))),
              ],
            ]),
            const SizedBox(height: 2),
            // Вторая строка — как в Секретах: логин · ● состояние · когда
            // смотрели. Без даты состояние — мнение, а не факт.
            Text.rich(
              TextSpan(children: [
                TextSpan(text: '${s['user']}', style: mono(t, fMeta, color: t.ink3)),
                TextSpan(text: '  ·  ', style: ui(t, fMeta, color: t.ink3)),
                TextSpan(text: '● ', style: ui(t, fTag, color: stColor)),
                TextSpan(text: stText, style: ui(t, fMeta, weight: 600, color: stColor)),
                TextSpan(text: '  ·  ${_probeCaption()}', style: ui(t, fMeta, color: t.ink3)),
              ]),
              maxLines: 1, overflow: TextOverflow.ellipsis,
            ),
          ]),
        ),
        const SizedBox(width: 8),
        // Справа у каждой строки одно: «Войти» одной ширины. Шаги защиты —
        // в раскрытой карточке, где есть место объяснить, что будет.
        // Сервер по паролю — рядом с «Войти» кнопка ключа: безопаснее
        // войти ключом, и шаг этот виден сразу, без раскрытия.
        if (!_busy && !_expanded && stage == 'pass') ...[
          Btn('', icon: 'key', tip: tr('v2_s_key_tip'), onTap: _deploy),
          const SizedBox(width: 6),
        ],
        SizedBox(
          width: kMainW,
          child: _busy
              ? Align(alignment: Alignment.centerRight,
                  child: SizedBox(width: 16, height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2, color: t.acc)))
              : _expanded
                  ? Align(alignment: Alignment.centerRight,
                      child: AnimatedRotation(turns: .25, duration: const Duration(milliseconds: 220),
                          child: Ic('chev', chipIcon, t.ink3)))
                  : Btn(tr('v2_enter'), icon: 'term', solid: true, onTap: _terminal),
        ),
      ]),
    );

    return TweenAnimationBuilder<double>(
      tween: Tween(begin: 0, end: 1),
      duration: Duration(milliseconds: 360 + (widget.order.clamp(0, 10)) * 24),
      curve: ease,
      builder: (context, v, child) => Opacity(
          opacity: v, child: Transform.translate(offset: Offset(0, 6 * (1 - v)), child: child)),
      child: MouseRegion(
        onEnter: (_) => setState(() => _hover = true),
        onExit: (_) => setState(() => _hover = false),
        child: GestureDetector(
          // Правый клик — всё меню действий, не раскрывая карточку.
          onSecondaryTapDown: (d) => _contextMenu(context, d.globalPosition),
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 220),
            curve: ease,
            margin: const EdgeInsets.only(bottom: 6),
            decoration: glassDeco(t, on: _expanded, hover: _hover),
            child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              GestureDetector(
                behavior: HitTestBehavior.opaque,
                onTap: _busy ? null : _toggleOpen,
                child: row,
              ),
              Bubble(open: _expanded || _steps != null, builder: () => _card(t, stage, rec)),
            ]),
          ),
        ),
      ),
    );
  }

  /// Раскрытая карточка: где · адрес, следующий шаг защиты одним блоком
  /// (что будет и одна кнопка), рядовые действия рядом, редкое в «Ещё».
  Widget _card(Tk t, String stage, VaultRecord? rec) {
    final place = rec == null ? '' : recPlace(rec);
    final editor = regEffective('pencil');
    final (String, String, String, String, VoidCallback?)? next = switch (stage) {
      'pass' => ('key', tr('v2_s_deploy_t'), tr('v2_s_deploy_s'), tr('v2_s_do_deploy'), _deploy),
      'key' => ('lock', tr('v2_s_harden_t'), tr('v2_s_harden_s'), tr('v2_s_do_harden'), _harden),
      'locked' => ('lock', tr('v2_s_locked_t'), tr('v2_s_locked_s'), tr('srv_keys'), _keysSheet),
      _ => null,
    };
    final c = stage == 'locked' ? t.crit : t.warn;
    return Padding(
      padding: const EdgeInsets.fromLTRB(12, 0, 12, 12),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text.rich(TextSpan(children: [
          if (rec != null) ...[
            TextSpan(text: _catNameOf(rec.category), style: ui(t, fMeta, color: t.ink2)),
            if (place.isNotEmpty) TextSpan(text: '  ·  $place', style: ui(t, fMeta, color: t.ink2)),
            TextSpan(text: '  ·  ', style: ui(t, fMeta, color: t.ink3)),
          ],
          TextSpan(text: '${s['user']}@${s['host']}:${s['port'] ?? 22}', style: mono(t, fMeta, color: t.ink3)),
        ])),
        if (next != null) ...[
          const SizedBox(height: 12),
          Container(
            padding: const EdgeInsets.fromLTRB(11, 10, 10, 10),
            decoration: BoxDecoration(
              color: c.withValues(alpha: .08),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: c.withValues(alpha: .28)),
            ),
            child: Row(children: [
              Ic(next.$1, kLeadIc, c),
              const SizedBox(width: 10),
              Expanded(
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Text(next.$2, style: ui(t, fBody, weight: 600)),
                  const SizedBox(height: 2),
                  Text(next.$3, style: ui(t, fMeta, color: t.ink2)),
                ]),
              ),
              const SizedBox(width: 8),
              SizedBox(width: kMainW, child: Btn(next.$4, solid: stage == 'pass', onTap: _busy ? null : next.$5)),
            ]),
          ),
        ] else ...[
          const SizedBox(height: 8),
          Row(children: [
            Ic('shield', kIcMeta, t.ok),
            const SizedBox(width: 7),
            Expanded(child: Text(tr('v2_s_done'), style: ui(t, fMeta, color: t.ok))),
          ]),
        ],
        if (srvPlaybooksInside) ..._pbHere(t),
        const SizedBox(height: 14),
        // Кнопок стало пять — в узком окне ряд переносится, а не вылезает.
        Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Expanded(
            child: Wrap(spacing: 6, runSpacing: 6, children: [
              Btn(tr('terminal'), icon: 'term', onTap: _terminal),
              if (editor != null)
                Btn(editor == 'Visual Studio Code' ? 'VS Code' : editor, icon: 'pencil', onTap: _editor),
              Btn('Claude', icon: 'prompt', onTap: () => _claude(rec)),
              Btn(tr('srv_keys'), icon: 'group', onTap: _keysSheet),
            ]),
          ),
          const SizedBox(width: 6),
          _more(t),
        ]),
        if (_steps != null) ...[
          const SizedBox(height: 10),
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(color: t.surf.withValues(alpha: .6), borderRadius: BorderRadius.circular(9)),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              for (final st in _steps!)
                Padding(padding: const EdgeInsets.symmetric(vertical: 1),
                    child: Text(st, style: mono(t, fTag,
                        color: st.startsWith('✗') ? t.crit : t.ink2))),
            ]),
          ),
        ],
      ]),
    );
  }

  /// Сценарии, которые уже применялись к ЭТОМУ серверу.
  List<Widget> _pbHere(Tk t) {
    final host = '${s['host']}'.toLowerCase();
    final here = [
      for (final p in _srvPb ?? const <Map<String, dynamic>>[])
        if ((p['hosts'] as List? ?? const []).any((h) => '$h'.toLowerCase().contains(host))) p,
    ];
    return [
      SecHead(tr('v2_pb_head'), icon: 'doc', count: here.length),
      if (here.isEmpty)
        Row(children: [
          Expanded(child: Text(tr('v2_pb_none'), style: ui(t, fMeta, color: t.ink3))),
          const SizedBox(width: 8),
          SizedBox(width: kMainW, child: Btn(tr('v2_pb_pick'), icon: 'plus', onTap: () => widget.model.openTab(Tabs.play))),
        ])
      else
        for (final p in here)
          Padding(
            padding: const EdgeInsets.only(bottom: 4),
            child: Row(children: [
              Ic('doc', kLeadIc, t.ink2),
              const SizedBox(width: 10),
              Expanded(child: Text(_pbName(p), maxLines: 1, overflow: TextOverflow.ellipsis,
                  style: ui(t, fBody))),
              SizedBox(width: kMainW, child: Btn(tr('open'), onTap: () => widget.model.openTab(Tabs.play))),
            ]),
          ),
    ];
  }

  String _catNameOf(String c) => c.isEmpty ? tr('srv_no_cat') : catMeta(c).name;
}

/// Срок временной выдачи для sshd: «YYYYMMDDHHMMSSZ» в UTC. sshd примет
/// именно этот формат в expiry-time и сам перестанет пускать после него.
String _expiryUtc(Duration d) {
  final t = DateTime.now().toUtc().add(d);
  String p(int n, [int w = 2]) => n.toString().padLeft(w, '0');
  return '${p(t.year, 4)}${p(t.month)}${p(t.day)}'
      '${p(t.hour)}${p(t.minute)}${p(t.second)}Z';
}

String _prettyExpiry(String e) {
  if (e.length < 15) return e;
  int? n(int a, int b) => int.tryParse(e.substring(a, b));
  final y = n(0, 4), mo = n(4, 6), d = n(6, 8), h = n(8, 10), mi = n(10, 12);
  if ([y, mo, d, h, mi].any((x) => x == null)) return e;
  final utc = DateTime.utc(y!, mo!, d!, h!, mi!);
  final l = utc.toLocal();
  String p(int x) => x.toString().padLeft(2, '0');
  return '${p(l.day)}.${p(l.month)}.${l.year} ${p(l.hour)}:${p(l.minute)}';
}

/// Материализовать записи Секретов со способом входа SSH в устройства.
/// Отдельной функцией: список серверов нужен не только разделу «Серверы» —
/// раздача ключа резервного («Ключи») брала устаревший список, если
/// «Серверы» в этом запуске ещё не открывали.
void syncServersFromRecords(AppModel model, AppSettings settings) {
  var changed = false;
  for (final r in model.records) {
    if (ServersPane.notDevice(r.category)) continue;
    final ends = ServersPane._sshEnds(r);
    if (ends.isEmpty) continue;
    final hp = ServersPane._hostPort(r);
    if (hp == null) continue;
    for (final (user, _) in ends) {
      final exists = settings.servers.any((x) =>
          (x['host'] as String?)?.toLowerCase() == hp.$1.toLowerCase() &&
          (x['user'] as String?) == user &&
          ((x['port'] as num?)?.toInt() ?? 22) == hp.$2);
      if (!exists) {
        settings.servers.add(
            {'host': hp.$1, 'user': user, 'port': hp.$2, 'hardened': false});
        changed = true;
      }
    }
  }
  if (changed) settings.save();
}
