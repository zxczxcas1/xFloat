// Форма записи — «Новый секрет» и «Правка» из прототипа, по-настоящему:
// сохраняет через демона в Vault на ключе. Секрет вводится здесь и уходит
// демону по локальному сокету; в списках и памяти приложения не оседает.
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import '../platform.dart' as plat;
import 'setup_pane.dart';
import '../theme.dart';
import '../widgets/kit.dart';
import '../widgets/ui.dart';

const _authIcons = {
  'pass': 'lock', 'ssh': 'key', 'totp': 'clock', 'passkey': 'shield',
  'fido': 'touch', 'token': 'doc', 'cert': 'shield',
};

/// Методы доступа карточки (v2): каким каналом ходит логин/пароль. Порядок
/// — как в селекторе формы. Значок совпадает с карточкой в «Секретах»
/// (ssh — ключ, остальное — замок), чтобы форма и список читались одним
/// словарём.
/// Тип доступа решает, ЧЕМ его открывать: карточка рисует кнопки по нему,
/// а не по своей категории (`_accessLaunchers` в vault_pane).
// «БД» — пароль базы данных (MySQL, PostgreSQL…): адрес host:порт, логин
// и пароль; открывать нечем — пароль берут копированием или ИИ через
// xfloat_run (секрет в переменной окружения).
// «Токен» — ключ API, выданный сервисом: логина у него часто нет
// (поле зовётся «Аккаунт» и может быть пустым), придумывать значение
// незачем, а срок вместо «сменить до» — «истекает».
const _methodKinds = ['web', 'ssh', 'db', 'rdp', 'smb', 'vnc', 'winbox', 'token'];

/// Тип входа одним словом для формы. У токена в общем словаре —
/// множественное «Токены» (заголовок группы в «Секретах»), а чип формы
/// называет ОДИН вход.
String _kindWord(String k) => k == 'token' ? tr('f_k_token') : tr('v2_k_$k');

/// Закрытый SSH-ключ входа в форме: что сохранено (отпечаток) и что с ним
/// сделать. Текст ключа не показывается никогда — ни новый, ни прежний
/// (прежнего окно и не получает): только «сохранён · SHA256:…» или
/// «готов к сохранению».
class _KeyDraft {
  final String fp;
  String fresh = '';
  bool drop = false;
  _KeyDraft(this.fp);
  /// В `sshkeys`: «» — не трогать, «-» — убрать, текст — новый.
  String get wire => fresh.isNotEmpty ? fresh : (drop ? '-' : '');
}

/// Похоже на закрытый ключ OpenSSH — проверка до отправки; разбирает и
/// решает служба.
bool looksPrivateKey(String v) => v.trimLeft().startsWith('-----BEGIN OPENSSH PRIVATE KEY-----');

/// Черновик ДОПОЛНИТЕЛЬНОГО доступа карточки в форме записи. Первый доступ
/// правится основными полями формы (login/secret/tier/auth + 2FA); эти —
/// те, что в секции «Ещё доступы».
///
/// MVP: только метод/логин/секрет/уровень — без 2FA и пасскея. Осознанное
/// упрощение: у первого доступа они уже есть, а второй канал карточки чаще
/// всего просто пароль под своим уровнем.
class _AccessDraft {
  final TextEditingController login;
  final TextEditingController secret;
  /// Свой адрес доступа. Пусто — берётся адрес карточки, так что поле
  /// можно не трогать вовсе. Нужно там, где входы на одном хосте живут на
  /// разных портах: Plesk на :8443, SSH на :22.
  final TextEditingController addr;
  String kind;
  String tier;
  /// Учётная запись администратора (root или в sudo) — метка 'admin' в auth.
  bool admin;
  /// Пароль у входа уже сохранён: поле показывает точки-подсказку.
  final bool saved;
  /// Назначение входа («сервер сборки») — ищется людьми и агентами.
  final TextEditingController label;
  /// id доступа в Vault — у уже существующего. Служба переносит пароль,
  /// которого не вписывали, ТОЛЬКО по id: без него правка карточки
  /// молча стирала пароли доступов.
  final String id;
  /// «Ходить через»: имя карточки промежуточного хоста, пусто — напрямую.
  /// Шлём всегда: служба трактует пустую строку как «стереть», а
  /// нынешнее значение мы знаем из списка.
  String jump;
  /// Сроки и «где используется» (волна 5A) — см. [_Life].
  final _Life life;
  bool show = false; // секрет показан открытым
  /// Закрытый SSH-ключ входа (только у SSH).
  final _KeyDraft key;
  _AccessDraft(
      {String login = '', String addr = '', this.kind = 'web', this.tier = 'norm', this.id = '', this.admin = false,
      this.saved = false, String labelText = '', this.jump = '', _Life? life, String keyFp = ''})
      : key = _KeyDraft(keyFp),
        login = TextEditingController(text: login),
        label = TextEditingController(text: labelText),
        addr = TextEditingController(text: addr),
        secret = TextEditingController(),
        life = life ?? _Life();
  factory _AccessDraft.of(Access a) => _AccessDraft(
      login: a.username, addr: a.addr, kind: a.kind, tier: a.tier, id: a.id,
      admin: a.auth.contains('admin'), saved: a.isSet, labelText: a.label, jump: a.jump,
      life: _Life.of(a), keyFp: a.keyFp);
  void dispose() {
    life.dispose();
    label.dispose();
    login.dispose();
    secret.dispose();
    addr.dispose();
  }
}

/// Срок смены, политика и «где используется» одного входа (волна 5A).
/// Шлётся всегда: служба трактует присланное как замену, а нынешнее
/// значение мы знаем из списка.
class _Life {
  int changeBy;
  int rotateDays;
  final TextEditingController used;
  _Life({this.changeBy = 0, this.rotateDays = 0, String used = ''})
      : used = TextEditingController(text: used);
  factory _Life.of(Access? a) => _Life(
      changeBy: a?.changeBy ?? 0, rotateDays: a?.rotateDays ?? 0, used: (a?.usedIn ?? const []).join('\n'));
  List<String> get usedList =>
      [for (final l in used.text.split('\n')) if (l.trim().isNotEmpty) l.trim()];
  bool get isSet => changeBy > 0 || rotateDays > 0 || usedList.isNotEmpty;
  Map<String, dynamic> get json => {'change_by': changeBy, 'rotate_days': rotateDays, 'used_in': usedList};
  void dispose() => used.dispose();
}

/// «ДД.ММ.ГГГГ» → секунды полднем UTC; null — не дата.
int? _parseDmy(String s) {
  final m = RegExp(r'^\s*(\d{1,2})\.(\d{1,2})\.(\d{4})\s*$').firstMatch(s);
  if (m == null) return null;
  final (d, mo, y) = (int.parse(m[1]!), int.parse(m[2]!), int.parse(m[3]!));
  final dt = DateTime.utc(y, mo, d, 12);
  if (dt.day != d || dt.month != mo) return null;
  return dt.millisecondsSinceEpoch ~/ 1000;
}

/// [open] — какую группу раскрыть сразу: `about`, `place` или `auth`.
/// Нужен «Добавить способ входа»: кнопка обещает способы входа, а вела
/// в общую правку, где они лежали ниже сгиба и человек их не видел.
/// Спросить короткое название (своя категория, новая папка, новое имя
/// папки). [initial] — что уже стоит в поле.
/// [sub] — строка под заголовком: например, ГДЕ появится новая папка.
Future<String?> askName(BuildContext context, String title, String hint,
    {String initial = '', String? sub}) {
  final t = Theme.of(context).extension<Tk>()!;
  final ctrl = TextEditingController(text: initial);
  return sheet<String>(context, Column(mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    Text(title, style: ui(t, 15, weight: 600)),
    if (sub != null) ...[
      const SizedBox(height: 4),
      Text(sub, style: ui(t, fMeta, color: t.ink2)),
    ],
    const SizedBox(height: 10),
    TextField(controller: ctrl, autofocus: true, style: ui(t, 12.5), cursorColor: t.acc,
        onSubmitted: (v) => Navigator.of(context).pop(v),
        decoration: InputDecoration(hintText: hint, isDense: true, filled: true, fillColor: t.surf,
          enabledBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.line)),
          focusedBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.acc)))),
    const SizedBox(height: 12),
    Row(mainAxisAlignment: MainAxisAlignment.end, children: [
      Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop()),
      const SizedBox(width: 8),
      Btn(tr('save'), solid: true, sm: false, onTap: () => Navigator.of(context).pop(ctrl.text)),
    ]),
  ]));
}

Future<void> openRecordForm(BuildContext context, AppModel model,
    {VaultRecord? edit, String? open}) async {
  final t = Theme.of(context).extension<Tk>()!;
  final isNew = edit == null;

  final name = TextEditingController(text: edit?.name ?? '');
  final addr = TextEditingController(text: edit?.addr ?? '');
  final desc = TextEditingController(text: edit?.desc ?? '');
  final note = TextEditingController(text: edit?.note ?? '');
  // У мультидоступной карточки логин/уровень/способы входа берём с ПЕРВОГО
  // доступа, а не с верхнего уровня записи: их правит человек этими полями.
  // Для плоской (v1) записи primaryAccess пуст — падаем на прежние поля.
  final pa = edit?.primaryAccess;
  final login = TextEditingController(text: pa?.username ?? edit?.username ?? '');
  final secret = TextEditingController();
  /// Семя 2FA. Пустым НЕ значит «убрать»: самого семени мы никогда не
  /// получаем (служба отдаёт только признак, что оно есть), поэтому
  /// пусто = «не трогать», а для «убрать» есть отдельная кнопка.
  final totp = TextEditingController();
  /// Придумать секрет за человека. Для НОВОЙ записи включено по
  /// умолчанию: менеджер паролей затем и заводят, чтобы не выдумывать
  /// пароли самому. Значение генерирует ДЕМОН и кладёт в Vault сам —
  /// в приложение оно не заходит вовсе, поле остаётся пустым.
  var cat = edit?.category ?? catStore.keys.first;
  // Тег — путь папки по частям («Работа/Demo/Прод»); пусто — без тега.
  final tag0 = edit == null ? <String>[] : tagSegs(recTagPath(edit));
  var tagAt = [...tag0];
  // Неизменённый путь — прежний тег как есть (id словаря или строка):
  // правка имени не должна переписывать ссылку записи на словарь.
  String? tagOut() => tagAt.join('/') == tag0.join('/')
      ? edit?.tag
      : (tagAt.isEmpty ? null : tagForPath(tagAt.join('/')));
  var primaryJump = pa?.jump ?? '';
  final primaryLife = _Life.of(pa);
  // Плоской записи (старого вида) сроки не поставить: у неё нет входов, а
  // поднимать её в карточку побочным эффектом правки — риск для пароля.
  final lifeOk = edit == null || edit.multi;
  final primaryKey = _KeyDraft(pa?.keyFp ?? '');
  // Генератор: длина и вид — те же, что у генератора службы.
  var genLen = 20;
  var genSet = 'full';
  /// Куда можно «ходить через»: записи с входом по SSH, кроме этой.
  final jumpHosts = [
    for (final r in model.records)
      if (r.name != edit?.name && !r.service &&
          (r.creds.any((a) => a.kind == 'ssh') || (r.creds.isEmpty && flatKind(r) == 'ssh')))
        r.name
  ]..sort();
  var tier = pa?.tier ?? edit?.tier ?? 'norm';
  final auth = <String>{...?(pa?.auth ?? edit?.auth)};
  var showSecret = false;
  /// Метод ПЕРВОГО доступа карточки (web/ssh/rdp/smb). Не 'web' — карточка
  /// многодоступная, даже когда доступ один: плоскими остаются только
  /// обычные веб-логины.
  var primaryKind = pa?.kind ?? 'web';
  /// Черновики ДОПОЛНИТЕЛЬНЫХ доступов — все креды карточки, кроме первого.
  /// Освобождаются в конце формы, рядом с прочими контроллерами.
  final drafts = <_AccessDraft>[
    for (final a in edit?.creds ?? const <Access>[])
      if (!identical(a, pa)) _AccessDraft.of(a),
  ];
  /// Человек нажал «Убрать семя»: отправим пустую строку, и служба
  /// сотрёт его. Без этой кнопки убрать семя было бы нечем — пустое
  /// поле значит «не трогать».
  var dropTotp = false;
  var gen = edit == null;
  // Раскрыта всегда не больше одной группы: так форма влезает в
  // компактный вид и не заставляет прокручивать. Правка карточки с
  // доп-доступами открывает их сразу — иначе они лежат ниже сгиба и
  // человек не видит, что редактирует.
  var openGroup = open ?? (drafts.isNotEmpty ? 'more' : null);

  Widget label(String k) => Padding(
        padding: const EdgeInsets.only(bottom: 5),
        child: Text(tr(k).toUpperCase(), style: lbl(t)),
      );

  Widget lrow(String k, Widget field) => Padding(
        padding: const EdgeInsets.only(bottom: 8),
        child: Row(crossAxisAlignment: CrossAxisAlignment.center, children: [
          SizedBox(width: 92, child: Text(tr(k), style: ui(t, fMeta, color: t.ink3))),
          Expanded(child: field),
        ]),
      );

  InputDecoration deco(String hint) => InputDecoration(
        hintText: hint,
        hintStyle: ui(t, 12.5, color: t.ink3),
        isDense: true,
        contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
        filled: true,
        fillColor: t.surf,
        enabledBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(9),
            borderSide: BorderSide(color: t.line)),
        focusedBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(9),
            borderSide: BorderSide(color: t.acc)),
      );

  await sheet(
    context,
    StatefulBuilder(builder: (context, setSheet) {
      Widget pick({
        required List<(String?, String, String?)> options, // (значение, подпись, иконка)
        required bool Function(String?) isOn,
        required void Function(String?) onTap,
      }) =>
          Wrap(spacing: 6, runSpacing: 6, children: [
            for (final (v, label, icon) in options)
              FChip(label, isOn(v), icon: icon, onTap: () => setSheet(() => onTap(v))),
          ]);

      // Метод (web/ssh/rdp/smb) — подписью служит сам метод в верхнем
      // регистре, ровно как блок доступа в «Секретах»: форма и список
      // называют канал одинаково.
      final methodOpts = <(String?, String, String?)>[
        for (final k in _methodKinds) (k, _kindWord(k), kindIcon(k)),
      ];
      final tok = primaryKind == 'token';
      // Генерация — только не у токена: его значение выдаёт сервис.
      final genOn = gen && !tok;

      /// «Ходить через»: напрямую или через хост из Секретов. Нет ни
      /// одного SSH-хоста и ничего не выбрано — выбора нет, строку не рисуем.
      Widget? jumpPick(String cur, void Function(String) onPick) {
        if (jumpHosts.isEmpty && cur.isEmpty) return null;
        final items = [tr('f_jump_none'), ...jumpHosts, if (cur.isNotEmpty && !jumpHosts.contains(cur)) cur];
        final i = cur.isEmpty ? 0 : items.indexOf(cur);
        return Align(
          alignment: Alignment.centerLeft,
          child: PickDd(label: items[i], icon: 'server', items: items, current: i,
              onPick: (x) => setSheet(() => onPick(x == 0 ? '' : items[x]))),
        );
      }

      /// Закрытый SSH-ключ входа: вставить из буфера или взять из файла.
      /// Текста ключа на экране нет — только состояние и отпечаток.
      Widget keyEditor(_KeyDraft k) {
        final (text, color) = k.fresh.isNotEmpty
            ? (tr('f_sshkey_new'), t.acc)
            : k.drop
                ? (tr('f_sshkey_gone'), t.crit)
                : k.fp.isNotEmpty
                    ? (trs('f_sshkey_have', k.fp), t.ink2)
                    : (tr('f_sshkey_none'), t.ink3);
        void take(String? v) {
          if (v == null || v.trim().isEmpty) return;
          if (!looksPrivateKey(v)) {
            toast(context, tr('f_sshkey_bad'));
            return;
          }
          setSheet(() {
            k.fresh = v.trim();
            k.drop = false;
          });
        }
        return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Row(children: [
            Ic('key', 13, color),
            const SizedBox(width: 7),
            Expanded(child: Text(text, maxLines: 1, overflow: TextOverflow.ellipsis,
                style: ui(t, 11.5, color: color))),
          ]),
          const SizedBox(height: 6),
          Wrap(spacing: 6, runSpacing: 6, children: [
            Btn(tr('f_sshkey_paste'), icon: 'copy', onTap: () async {
              final d = await Clipboard.getData(Clipboard.kTextPlain);
              take(d?.text);
            }),
            Btn(tr('f_sshkey_file'), icon: 'folder', onTap: () async {
              final path = await plat.pickFile(tr('f_sshkey_pick'));
              if (path == null) return;
              String? v;
              try {
                // Ключ больше 32 КБ — не ключ: служба откажет всё равно.
                final f = File(path);
                if (f.lengthSync() <= 32 * 1024) v = f.readAsStringSync();
              } catch (_) {/* не читается — скажем, что это не ключ */}
              if (!context.mounted) return;
              take(v ?? '');
              if (v == null) toast(context, tr('f_sshkey_bad'));
            }),
            if (k.fresh.isNotEmpty || k.drop)
              Btn(tr('cancel'), quiet: true, onTap: () => setSheet(() {
                k.fresh = '';
                k.drop = false;
              }))
            else if (k.fp.isNotEmpty)
              Btn(tr('f_sshkey_drop'), quiet: true, danger: true,
                  onTap: () => setSheet(() => k.drop = true)),
          ]),
        ]);
      }

      /// Компактный редактор ДОПОЛНИТЕЛЬНОГО доступа: метод + логин +
      /// секрет (obscure) + уровень, и «×» — убрать. Секрет по индексу
      /// уедет в `secrets`, служба запечатает его под уровнем доступа.
      Widget accessEditor(int i, _AccessDraft d) => Container(
            margin: const EdgeInsets.only(bottom: 8),
            padding: const EdgeInsets.all(11),
            decoration: BoxDecoration(
              color: t.surf.withValues(alpha: .55),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: t.lineSoft),
            ),
            child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Row(children: [
                    Expanded(
                      child: pick(
                        options: methodOpts,
                        isOn: (v) => v == d.kind,
                        onTap: (v) => d.kind = v!,
                      ),
                    ),
                    const SizedBox(width: 8),
                    Btn('', icon: 'x', tip: tr('f_access_drop'), onTap: () {
                      setSheet(() {
                        drafts.removeAt(i).dispose();
                      });
                    }),
                  ]),
                  const SizedBox(height: 8),
                  TextField(
                      controller: d.login,
                      style: ui(t, 12.5),
                      cursorColor: t.acc,
                      decoration: deco(d.kind == 'token' ? tr('f_account_hint') : 'user')),
                  const SizedBox(height: 8),
                  // Адрес доступа: пусто — «как у карточки». Подпись это и
                  // говорит, чтобы поле не выглядело обязательным.
                  TextField(
                      controller: d.addr,
                      style: ui(t, 12.5),
                      cursorColor: t.acc,
                      keyboardType: TextInputType.url,
                      autocorrect: false,
                      decoration: deco(tr('f_acc_addr_hint'))),
                  const SizedBox(height: 8),
                  TextField(
                      controller: d.label,
                      style: ui(t, 12.5),
                      cursorColor: t.acc,
                      decoration: deco(tr('f_acc_label_hint'))),
                  const SizedBox(height: 8),
                  if (d.kind != 'web' && d.kind != 'token')
                    if (jumpPick(d.jump, (v) => d.jump = v) case final w?) ...[
                      Row(children: [
                        Text(tr('f_jump'), style: ui(t, fMeta, color: t.ink3)),
                        const SizedBox(width: 10),
                        Expanded(child: w),
                      ]),
                      const SizedBox(height: 8),
                    ],
                  TextField(
                    controller: d.secret,
                    obscureText: !d.show,
                    style: mono(t, 12.5),
                    cursorColor: t.acc,
                    // Пароль уже есть — точки-подсказка: видно, что заведён, а
                    // скопировать нечего (самого пароля в поле нет).
                    decoration: deco(d.saved ? tr('f_secret_saved') : tr('f_secret_new')).copyWith(
                      suffixIcon: GestureDetector(
                        onTap: () => setSheet(() => d.show = !d.show),
                        child: Padding(
                          padding: const EdgeInsets.all(9),
                          child: Ic(d.show ? 'unlock' : 'lock', 14, t.ink3),
                        ),
                      ),
                      suffixIconConstraints:
                          const BoxConstraints(minWidth: 32, minHeight: 14),
                    ),
                  ),
                  if (d.kind == 'ssh') ...[
                    const SizedBox(height: 8),
                    Text(tr('f_sshkey'), style: ui(t, fMeta, color: t.ink3)),
                    const SizedBox(height: 5),
                    keyEditor(d.key),
                  ],
                  const SizedBox(height: 8),
                  pick(
                    options: [
                      ('norm', tr('tier_norm'), 'unlock'),
                      ('crit', tr('tier_crit'), 'touch'),
                    ],
                    isOn: (v) => v == d.tier,
                    onTap: (v) => d.tier = v!,
                  ),
                  if (d.kind != 'web' && d.kind != 'token') ...[
                    const SizedBox(height: 8),
                    Wrap(children: [
                      FChip(tr('f_admin'), d.admin, icon: 'shield',
                          onTap: () => setSheet(() => d.admin = !d.admin)),
                    ]),
                  ],
                ]),
          );

      /// Группа: заголовок со сводкой, содержимое — по нажатию.
      /// Сводка нужна свёрнутой группе: иначе человек не знает, что
      /// внутри, и вынужден раскрывать каждую, чтобы посмотреть.
      Widget group(String key, String titleKey, String summary,
              List<Widget> body) =>
          Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            GestureDetector(
              behavior: HitTestBehavior.opaque,
              onTap: () => setSheet(
                  () => openGroup = openGroup == key ? null : key),
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 9),
                child: Row(children: [
                  Text(tr(titleKey), style: ui(t, 12.5, weight: 600)),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(summary,
                        style: ui(t, 11.5, color: t.ink3),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        textAlign: TextAlign.right),
                  ),
                  const SizedBox(width: 8),
                  AnimatedRotation(
                    turns: openGroup == key ? .25 : 0,
                    duration: const Duration(milliseconds: 360),
                    curve: ease,
                    child: Ic('chev', 14, t.ink3),
                  ),
                ]),
              ),
            ),
            if (openGroup == key) ...[
              const SizedBox(height: 2),
              ...body,
              const SizedBox(height: 8),
            ],
            Container(height: 1, color: t.lineSoft),
          ]);

      final aboutSum = [desc.text.trim(), note.text.trim()]
          .where((x) => x.isNotEmpty)
          .join(' · ');
      final placeSum = [
        catStore[cat]?.name ?? '',
        tagAt.join(' › '),
      ].where((x) => x.isNotEmpty).join(' · ');
      final authSum = auth.map((a) => tr('auth_$a')).join(' · ');
      // Сводка «Ещё доступов» — методы доп-доступов через точку (SSH · RDP),
      // как имена их блоков в «Секретах».
      final moreSum = drafts.map((d) => _kindWord(d.kind)).join(' · ');

      final lives = [primaryLife, for (final d in drafts) d.life];
      final kinds = [primaryKind, for (final d in drafts) d.kind];
      // Срок токена — «истекает», а не «сменить до»: в сводку они идут
      // разными словами. Срок основного токена виден строкой формы, в
      // сводке свёрнутой группы его не повторяем.
      final dues = [
        for (final (i, l) in lives.indexed)
          if (l.changeBy > 0 && kinds[i] != 'token') l.changeBy
      ]..sort();
      final exps = [
        for (final (i, l) in lives.indexed)
          if (l.changeBy > 0 && kinds[i] == 'token' && i > 0) l.changeBy
      ]..sort();
      final everys = [for (final l in lives) if (l.rotateDays > 0) l.rotateDays];
      final useds = [for (final l in lives) ...l.usedList];
      String nDays(int n) => '$n ${pluralKey(n, 'day2')}';
      final lifeSum = [
        if (dues.isNotEmpty) trs('life_due', dmy(dues.first)),
        if (exps.isNotEmpty) trs('life_exp', dmy(exps.first)),
        if (everys.isNotEmpty) trs('life_every', nDays(everys.first)),
        if (useds.isNotEmpty) trs('life_used', useds.join('; ')),
      ].join(' · ');

      /// Срок, политика и места одного входа: два выпадающих списка
      /// («через 30/90/180 дней», «Дата» — вписать) и места по строке.
      /// Выпадающие, а не ряды чипов: чипы в узком окне занимали по три
      /// строки на вход, и форма уезжала под сгиб.
      /// Строка срока: «Сменить до» у пароля, «Истекает» у токена. Поле
      /// одно (`change_by`) — разные только подпись и готовые сроки:
      /// токены сервисы выдают на месяц, квартал или год.
      Widget dueRow(_Life l, {bool token = false}) {
        final presets = token ? const [30, 90, 365] : const [30, 90, 180];
        final key = token ? 'f_exp' : 'f_due';
        final preset = presets.indexWhere((n) => l.changeBy > 0 && dmy(dueIn(n)) == dmy(l.changeBy));
        final dueItems = [
          tr('f_due_none'),
          for (final n in presets) trs('f_due_in', nDays(n)),
          tr('f_due_pick'),
        ];
        final dueCur = l.changeBy == 0 ? 0 : (preset >= 0 ? preset + 1 : dueItems.length - 1);
        final pick = PickDd(
            label: l.changeBy == 0 ? tr('f_due_none') : dmy(l.changeBy),
            icon: 'clock', items: dueItems, current: dueCur,
            onPick: (i) async {
              if (i == 0) return setSheet(() => l.changeBy = 0);
              if (i <= presets.length) return setSheet(() => l.changeBy = dueIn(presets[i - 1]));
              final v = await askName(context, tr(key), tr('f_due_hint'),
                  initial: l.changeBy > 0 ? dmy(l.changeBy) : '');
              if (v == null || v.trim().isEmpty) return;
              final at = _parseDmy(v);
              if (at == null) {
                if (context.mounted) toast(context, tr('f_due_bad'));
                return;
              }
              setSheet(() => l.changeBy = at);
            },
          );
        // У токена рядом с датой — сколько осталось («через 10 дней»,
        // «истёк»): ради этого срок и ставят. Близкий — цветом.
        final left = token ? tokExpWords(l.changeBy, short: true) : '';
        final gone = l.changeBy > 0 && l.changeBy <= nowSecs();
        return lrow(key, Row(children: [
          pick,
          if (left.isNotEmpty) ...[
            const SizedBox(width: 10),
            Flexible(
              child: Text(left, maxLines: 1, overflow: TextOverflow.ellipsis,
                  style: ui(t, fMeta,
                      color: gone ? t.crit : (tokExpSoon(l.changeBy) ? t.warn : t.ink3))),
            ),
          ],
        ]));
      }

      List<Widget> lifeEditor(_Life l, String kind, {bool main = false}) {
        final token = kind == 'token';
        final everyOpts = {90, 180, 365, if (l.rotateDays > 0) l.rotateDays}.toList()..sort();
        final everyItems = [tr('f_every_none'), for (final n in everyOpts) trs('life_every', nDays(n))];
        return [
          if (!(token && main)) dueRow(l, token: token),
          if (!token) lrow('f_every', Align(
            alignment: Alignment.centerLeft,
            child: PickDd(
              label: everyItems[l.rotateDays == 0 ? 0 : everyOpts.indexOf(l.rotateDays) + 1],
              icon: 'rotate', items: everyItems,
              current: l.rotateDays == 0 ? 0 : everyOpts.indexOf(l.rotateDays) + 1,
              onPick: (i) => setSheet(() => l.rotateDays = i == 0 ? 0 : everyOpts[i - 1]),
            ),
          )),
          lrow('f_used', TextField(
              controller: l.used,
              style: ui(t, 12.5),
              cursorColor: t.acc,
              minLines: 1,
              maxLines: 4,
              onChanged: (_) => setSheet(() {}),
              decoration: deco(tr('f_used_hint')))),
        ];
      }

      // Прокручивается только содержимое: «Сохранить» и «Отмена»
      // закреплены снизу и не уезжают за край, когда раскрыта группа.
      return Column(mainAxisSize: MainAxisSize.min, children: [
        Flexible(
          child: SingleChildScrollView(
        child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              Row(children: [
                Lead(isNew ? 'plus' : 'pencil', on: true),
                const SizedBox(width: 11),
                Text(tr(isNew ? 'new_secret' : 'edit_secret'),
                    style: ui(t, 18, weight: 600)),
              ]),
              const SizedBox(height: 14),
              lrow('f_name', TextField(
                  controller: name,
                  style: ui(t, 12.5),
                  cursorColor: t.acc,
                  decoration: deco(tr('f_name_hint')))),
              lrow('f_addr', TextField(
                  controller: addr,
                  style: mono(t, 12.5),
                  cursorColor: t.acc,
                  keyboardType: TextInputType.url,
                  autocorrect: false,
                  decoration: deco(tr('f_addr_hint')))),
              lrow(tok ? 'f_account' : 'f_login', TextField(
                  controller: login,
                  style: mono(t, 12.5),
                  cursorColor: t.acc,
                  decoration: deco(tok ? tr('f_account_hint') : 'user'))),
              // Метод ПЕРВОГО доступа: рядом с логином, потому что вместе
              // они и есть один доступ. 'web' — обычный логин: карточка
              // остаётся плоской. Иной метод (или доп-доступы ниже) делает
              // её многодоступной.
              lrow('f_method', pick(
                options: methodOpts,
                isOn: (v) => v == primaryKind,
                onTap: (v) => primaryKind = v!,
              )),
              // Промежуточный хост — у всего, что не сайт: SSH, базы,
              // удалённые столы за бастионом ходят через него.
              if (primaryKind != 'web' && !tok)
                if (jumpPick(primaryJump, (v) => primaryJump = v) case final w?)
                  lrow('f_jump', w),
              // Срок токена — на виду, а не в свёрнутой группе: ради него
              // и заводят токен с датой (за 14 дней напомнит служба).
              if (tok && lifeOk) dueRow(primaryLife, token: true),
              label('f_secret'),
              // Генерация — первым делом и по умолчанию для новой записи.
              // Значение придумывает демон и сразу кладёт в Vault:
              // в приложение оно не заходит, поэтому и поля не нужно.
              // Токен выдаёт сервис — придумывать его нечего.
              if (isNew && !tok) ...[
                GestureDetector(
                  behavior: HitTestBehavior.opaque,
                  onTap: () => setSheet(() => gen = !gen),
                  child: Row(children: [
                    Sw(gen, (v) => setSheet(() => gen = v)),
                    const SizedBox(width: 9),
                    Expanded(
                      child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                        Text(tr('f_gen'), style: ui(t, 12.5, weight: 600)),
                        const SizedBox(height: 2),
                        Text(tr('f_gen_s'), style: ui(t, 11.5, color: t.ink3)),
                      ]),
                    ),
                  ]),
                ),
                const SizedBox(height: 10),
                // Вид и длина: капризные формы не принимают символов, а
                // PIN бывает только цифрами. Придумывает всё равно служба.
                if (gen) ...[
                  pick(
                    options: [
                      ('full', tr('gen_full'), null),
                      ('alnum', tr('gen_alnum'), null),
                      ('digits', tr('gen_digits'), null),
                      ('words', tr('gen_words'), null),
                    ],
                    isOn: (v) => v == genSet,
                    onTap: (v) {
                      genSet = v!;
                      genLen = genLen.clamp(genSet == 'digits' ? 4 : 8, 64);
                    },
                  ),
                  Row(children: [
                    SizedBox(width: 92, child: Text(tr(genSet == 'words' ? 'gen_len_words' : 'gen_len'),
                        style: ui(t, fMeta, color: t.ink3))),
                    Expanded(
                      child: SliderTheme(
                        data: SliderThemeData(
                          trackHeight: 3,
                          thumbShape: const RoundSliderThumbShape(enabledThumbRadius: 7),
                          overlayShape: SliderComponentShape.noOverlay,
                          activeTrackColor: t.acc,
                          inactiveTrackColor: t.surf3,
                          thumbColor: t.acc,
                        ),
                        child: Slider(
                          value: genLen.toDouble(),
                          min: genSet == 'digits' ? 4 : 8,
                          max: 64,
                          onChanged: (v) => setSheet(() => genLen = v.round()),
                        ),
                      ),
                    ),
                    SizedBox(width: 30,
                        child: Text('$genLen', textAlign: TextAlign.right, style: mono(t, 12.5))),
                  ]),
                  const SizedBox(height: 10),
                ],
              ],
              if (!genOn) TextField(
                controller: secret,
                obscureText: !showSecret,
                style: mono(t, 12.5),
                cursorColor: t.acc,
                decoration: deco(tr(isNew
                        ? (tok ? 'f_tok_new' : 'f_secret_new')
                        : (pa?.isSet ?? edit.isSet) ? 'f_secret_saved' : 'f_secret_edit'))
                    .copyWith(
                  suffixIcon: GestureDetector(
                    onTap: () => setSheet(() => showSecret = !showSecret),
                    child: Padding(
                      padding: const EdgeInsets.all(9),
                      child: Ic(showSecret ? 'unlock' : 'lock', 14, t.ink3),
                    ),
                  ),
                  suffixIconConstraints:
                      const BoxConstraints(minWidth: 32, minHeight: 14),
                ),
              ),
              // Закрытый ключ SSH — вместо пароля или вместе с ним (sudo).
              if (primaryKind == 'ssh') ...[
                const SizedBox(height: 12),
                label('f_sshkey'),
                keyEditor(primaryKey),
                const SizedBox(height: 5),
                Text(tr('f_sshkey_s'), style: ui(t, 11.5, color: t.ink3)),
              ],
              // Семя 2FA — своим полем, а не вместо секрета. Раньше
              // запись могла быть либо паролем, либо семенем: команда
              // кода считала его из самого секрета. У токена кода нет —
              // поле прячем, если семени уже не завели раньше.
              if (!tok || edit?.hasTotp == true) ...[
              const SizedBox(height: 12),
              label('f_totp'),
              if (dropTotp)
                Text(tr('f_totp_gone'), style: ui(t, 11.5, color: t.crit))
              else ...[
                TextField(
                  controller: totp,
                  style: mono(t, 12.5),
                  cursorColor: t.acc,
                  decoration: deco(tr(edit?.hasTotp == true
                      ? 'f_totp_have'
                      : 'f_totp_new')),
                ),
                const SizedBox(height: 5),
                Row(children: [
                  Expanded(
                      child: Text(tr('f_totp_s'),
                          style: ui(t, 11.5, color: t.ink3))),
                  if (edit?.hasTotp == true)
                    Btn(tr('f_totp_drop'), sm: true,
                        onTap: () => setSheet(() => dropTotp = true)),
                ]),
              ],
              ],
              const SizedBox(height: 12),
              label('f_tier'),
              Row(children: [
                Expanded(child: ChoiceTile(tr('tier_norm'), tr('v2_tier_norm'), tier == 'norm',
                    onTap: () => setSheet(() => tier = 'norm'))),
                const SizedBox(width: 8),
                Expanded(child: ChoiceTile(tr('tier_crit'), tr('v2_tier_crit'), tier == 'crit',
                    onTap: () => setSheet(() => tier = 'crit'))),
              ]),
              // Критичный уровень обещает: секрет не выдадут, пока не
              // доказано, что за компьютером человек. Доказать нечем —
              // обещание пустое, и сказать об этом надо ЗДЕСЬ, в тот
              // миг, когда человек ставит эту метку, а не потом в
              // готовности. У токена кнопки нет вовсе; у ключа касание
              // могло быть выключено.
              if (tier == 'crit' && model.status.presenceDegraded) ...[
                const SizedBox(height: 10),
                Container(
                  padding: const EdgeInsets.fromLTRB(11, 10, 11, 11),
                  decoration: BoxDecoration(
                    color: t.crit.withValues(alpha: .12),
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: t.crit.withValues(alpha: .5)),
                  ),
                  child: Column(crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                    Text(tr('f_crit_bare_t'),
                        style: ui(t, 12.5, weight: 600, color: t.crit)),
                    const SizedBox(height: 5),
                    Text(tr('f_crit_bare_s'), style: ui(t, 11.5, color: t.ink2)),
                    const SizedBox(height: 9),
                    Btn(tr('f_crit_bare_go'), sm: true, onTap: () async {
                      await openSetupWizard(context, model, focus: 'presence');
                      // Вернулись — состояние могло измениться, и плашка
                      // должна уйти сама, а не висеть до перезаписи формы.
                      setSheet(() {});
                    }),
                  ]),
                ),
              ],
              const SizedBox(height: 10),
              // Ещё доступы: второй/третий канал той же карточки (веб-пароль
              // рядом с SSH, RDP к тому же серверу). Каждый — свой логин,
              // секрет и уровень; карточка от этого становится
              // многодоступной. Группа открывается сама, когда доступы уже
              // есть (см. openGroup).
              group('more', 'f_more',
                  drafts.isEmpty ? tr('f_none') : moreSum, [
                for (var i = 0; i < drafts.length; i++)
                  accessEditor(i, drafts[i]),
                Btn(tr('f_add_access'), icon: 'plus', sm: true, onTap: () {
                  setSheet(() {
                    drafts.add(_AccessDraft());
                    openGroup = 'more';
                  });
                }),
              ]),
              // Срок смены и где ещё лежит пароль — свёрнуто: нужно не
              // каждый раз. У карточки с несколькими входами — по входу,
              // с подписью «SSH · root», чтобы было видно, чей срок.
              // У одного токена в группе остаются только места — так и
              // называем её, а не «Смена пароля».
              if (lifeOk)
                group('life', tok && drafts.isEmpty ? 'f_used' : 'f_life',
                    lifeSum.isEmpty
                        ? tr('f_none')
                        // Заголовок уже «Где используется» — без повтора.
                        : (tok && drafts.isEmpty && useds.isNotEmpty ? useds.join('; ') : lifeSum), [
                  for (final (i, l) in lives.indexed) ...[
                    if (lives.length > 1)
                      Padding(
                        padding: EdgeInsets.only(bottom: 6, top: i == 0 ? 0 : 4),
                        child: Text(
                            [
                              _kindWord(i == 0 ? primaryKind : drafts[i - 1].kind),
                              (i == 0 ? login : drafts[i - 1].login).text.trim(),
                            ].where((x) => x.isNotEmpty).join(' · '),
                            style: ui(t, fMeta, weight: 600, color: t.ink2)),
                      ),
                    ...lifeEditor(l, kinds[i], main: i == 0),
                  ],
                ]),
              // Дальше — свёрнутое. Имя, логин, секрет и уровень нужны
              // всегда; описание, раскладка и способы входа — не каждый
              // раз, и держать их развёрнутыми значит утопить «Сохранить»
              // ниже сгиба.
              group('about', 'g_about',
                  aboutSum.isEmpty ? tr('f_none') : aboutSum, [
                label('f_desc'),
                TextField(
                    controller: desc,
                    style: ui(t, 12.5),
                    cursorColor: t.acc,
                    decoration: deco(tr('f_desc_hint'))),
                const SizedBox(height: 10),
                label('f_note'),
                TextField(
                    controller: note,
                    style: ui(t, 12.5),
                    cursorColor: t.acc,
                    minLines: 2,
                    maxLines: 4,
                    decoration: deco(tr('f_note_hint'))),
              ]),
              group('place', 'g_place',
                  placeSum.isEmpty ? tr('f_none') : placeSum, [
                label('f_cat'),
                pick(
                  options: [
                    for (final e in catStore.entries) (e.key, e.value.name, null),
                    ('+', tr('f_cat_new'), 'plus'),
                  ],
                  isOn: (v) => v == cat,
                  // pick зовёт onTap внутри setState — поэтому здесь ничего
                  // не ждём: спрос имени уходит отдельной задачей.
                  onTap: (v) {
                    if (v != '+') {
                      cat = v!;
                      return;
                    }
                    () async {
                      final name = await askName(context, tr('f_cat_new'), tr('f_cat_new_hint'));
                      if (name == null || name.trim().isEmpty) return;
                      final id = 'c_${name.trim().toLowerCase().replaceAll(RegExp(r'\s+'), '_')}';
                      catStore[id] = CatMeta((name.hashCode % 360).abs().toDouble(), name.trim());
                      liveSettings?.save();
                      setSheet(() => cat = id);
                    }();
                  },
                ),
                const SizedBox(height: 10),
                label('f_folder'),
                Row(children: [
                  Expanded(
                    child: FolderPath(tagAt,
                        onUp: (p) => setSheet(() => tagAt = p)),
                  ),
                  const SizedBox(width: 8),
                  Btn(tr('fold_pick'), icon: 'folder', onTap: () async {
                    final p = await pickFolder(context, model.records, tagAt);
                    if (p != null) setSheet(() => tagAt = p);
                  }),
                ]),
              ]),
              // Способы входа у токена ничего не значат: его значение и
              // есть вход. Группу прячем — форма короче на строку.
              if (!tok) group('auth', 'f_auth',
                  authSum.isEmpty ? tr('f_none') : authSum, [
                pick(
                  options: [
                    for (final a in authKinds) (a, tr('auth_$a'), _authIcons[a])
                  ],
                  isOn: (v) => auth.contains(v),
                  onTap: (v) =>
                      auth.contains(v) ? auth.remove(v) : auth.add(v!),
                ),
              ]),
            ]),
          ),
        ),
        const SizedBox(height: 14),
        Row(children: [
                if (!isNew)
                  Btn(tr('delete'), icon: 'x', quiet: true, onTap: () async {
                    final yes = await _confirmDelete(context, edit.name);
                    if (yes != true) return;
                    final res = await model.deleteRecord(edit.name);
                    if (!context.mounted) return;
                    Navigator.of(context).pop();
                    toast(context,
                        res['ok'] == true ? tr('deleted') : errOf(res));
                  }),
                const Spacer(),
                Btn(tr('cancel'),
                    onTap: () => Navigator.of(context).pop()),
                const SizedBox(width: 8),
                Btn(tr('save'), icon: 'check', solid: true, onTap: () async {
                  // Проверяем ЗДЕСЬ, а не отправляем человека за ответом
                  // к службе. Он заполнял форму, жал «Сохранить» и только
                  // тогда узнавал, что имя пустое или занято, — а знать
                  // это можно было, не выходя из окна.
                  final want = name.text.trim();
                  if (want.isEmpty) {
                    toast(context, tr('f_need_name'));
                    return;
                  }
                  final taken = model.records.any((x) =>
                      x.name.toLowerCase() == want.toLowerCase() &&
                      (isNew || x.name != edit.name));
                  if (taken) {
                    toast(context, tr('f_name_taken'));
                    return;
                  }
                  // Плоско (как раньше) — только обычный веб-логин без
                  // доп-доступов, и НЕ правка уже-мультидоступной карточки:
                  // такую нельзя молча схлопнуть обратно в один доступ.
                  // Сроки у новой записи — только у входа, поэтому
                  // с ними она сразу заводится карточкой со входом.
                  final flat = drafts.isEmpty &&
                      primaryKind == 'web' &&
                      !(edit?.multi ?? false) &&
                      !primaryLife.isSet;
                  final seed = totp.text.trim();
                  final Map<String, dynamic> res;
                  if (flat) {
                    final r = VaultRecord(
                      want,
                      cat,
                      tier,
                      login.text.trim(),
                      tagOut(),
                      auth.toList(),
                      addr.text.trim(),
                      desc.text.trim(),
                      note.text.trim(),
                    );
                    // Генерация: значение придумывает демон и кладёт в
                    // Vault сам — через приложение оно не проходит.
                    res = isNew
                        ? (gen
                            ? await model.generateRecord(r, length: genLen, charset: genSet)
                            : await model.addRecord(r, secret.text,
                                totp: seed.isEmpty ? null : seed))
                        : await model.editRecord(edit.name, r,
                            secret: secret.text.isEmpty ? null : secret.text,
                            totp: dropTotp
                                ? ''
                                : (seed.isEmpty ? null : seed));
                  } else {
                    // Мультидоступ: запрос собираем НАПРЯМУЮ — семя 2FA
                    // первого доступа надо донести в creds[0].totp, а
                    // _recJson его не кладёт (модель семени не хранит).
                    // Верхний уровень записи повторяет первый доступ, как и
                    // в _recJson. secrets выровнены с creds ПО ИНДЕКСУ;
                    // пусто — служба перенесёт прежний. Доп-доступы (MVP)
                    // идут паролем под своим уровнем, без 2FA/пасскея.
                    // Значение токена лежит паролем входа — как у токенов,
                    // заведённых ИИ (`xfloat_add`): по метке «pass» строка
                    // во вкладке API и даёт «Копировать».
                    final primaryAuth = [...auth, if (tok && !auth.contains('pass')) 'pass'];
                    final creds = <Map<String, dynamic>>[
                      {
                        if (pa != null && pa.id.isNotEmpty) 'id': pa.id,
                        'kind': primaryKind,
                        'username': login.text.trim(),
                        'tier': tier,
                        'auth': primaryAuth,
                        'jump': primaryJump,
                        // Назначение основного входа формой не правится —
                        // переносим как было, иначе правка его стирала бы.
                        if (pa != null && pa.label.isNotEmpty) 'label': pa.label,
                        if (dropTotp)
                          'totp': ''
                        else if (seed.isNotEmpty)
                          'totp': seed,
                        ...primaryLife.json,
                      },
                      for (final d in drafts)
                        {
                          if (d.id.isNotEmpty) 'id': d.id,
                          'kind': d.kind,
                          'username': d.login.text.trim(),
                          if (d.addr.text.trim().isNotEmpty)
                            'addr': d.addr.text.trim(),
                          if (d.label.text.trim().isNotEmpty)
                            'label': d.label.text.trim(),
                          'tier': d.tier,
                          'jump': d.jump,
                          // Метки доступа держим в согласии с типом: SSH —
                          // это вход по ключу, и кнопка редактора не должна
                          // требовать пароль там, где его нет.
                          'auth': [
                            if (d.kind == 'ssh') 'ssh',
                            'pass',
                            if (d.admin) 'admin',
                          ],
                          ...d.life.json,
                        },
                    ];
                    final record = <String, dynamic>{
                      'name': want,
                      'category': cat,
                      'tag': tagOut(),
                      'tier': tier,
                      'auth': primaryAuth,
                      'username': login.text.trim(),
                      'addr': addr.text.trim(),
                      'desc': desc.text.trim(),
                      'note': note.text.trim(),
                      // id доступов присваивает служба — primary пусто,
                      // она возьмёт первый.
                      'primary': '',
                      'creds': creds,
                    };
                    final secrets = <String>[
                      secret.text,
                      for (final d in drafts) d.secret.text,
                    ];
                    // Ключ — только у SSH-входа: вход стал другим — ключ убираем.
                    String keyWire(String kind, _KeyDraft k) =>
                        kind == 'ssh' ? k.wire : (k.fp.isNotEmpty ? '-' : '');
                    final sshkeys = <String>[
                      keyWire(primaryKind, primaryKey),
                      for (final d in drafts) keyWire(d.kind, d.key),
                    ];
                    res = await model.saveCard(record,
                        oldName: isNew ? null : edit.name, secrets: secrets, sshkeys: sshkeys,
                        generate: isNew && genOn, length: genLen, charset: genSet);
                    for (final d in drafts) {
                      d.secret.clear();
                      d.key.fresh = '';
                    }
                    primaryKey.fresh = '';
                  }
                  secret.clear();
                  totp.clear();
                  if (!context.mounted) return;
                  if (res['ok'] == true) {
                    Navigator.of(context).pop();
                    toast(context, tr(isNew ? 'added' : 'saved'));
                  } else {
                    // Понижение уровня спрашивает присутствие так же, как
                    // выдача значения: сохранение может упереться во
                    // второй канал, и тогда человеку нужен путь дальше.
                    toast(context, errFrom(res));
                  }
                }),
        ]),
      ]);
    }),
  );
  secret.dispose();
  primaryLife.dispose();
  name.dispose();
  addr.dispose();
  desc.dispose();
  note.dispose();
  login.dispose();
  for (final d in drafts) {
    d.dispose();
  }
}

Future<bool?> _confirmDelete(BuildContext context, String name) {
  final t = Theme.of(context).extension<Tk>()!;
  return sheet<bool>(
    context,
    Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text('${tr('delete')} «$name»?', style: ui(t, 15, weight: 600)),
          const SizedBox(height: 8),
          Text(tr('del_ask'), style: ui(t, 12.5, color: t.ink2)),
          const SizedBox(height: 14),
          Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            Btn(tr('cancel'), quiet: true, sm: false,
                onTap: () => Navigator.of(context).pop(false)),
            const SizedBox(width: 8),
            Btn(tr('delete'), danger: true, sm: false,
                onTap: () => Navigator.of(context).pop(true)),
          ]),
        ]),
  );
}

Future<List<String>?> pickFolder(BuildContext context, List<VaultRecord> records,
    List<String> at) {
  var sel = [...at];
  // Раскрыты предки выбранной: она видна сразу, остальное — свёрнуто.
  final open = <String>{for (var i = 1; i < at.length; i++) at.take(i).join('/')};
  return sheet<List<String>>(context, StatefulBuilder(builder: (context, set) {
    final t = Theme.of(context).extension<Tk>()!;
    final all = knownFolders(records);
    final paths = [for (final r in records) if (!r.service) recTagPath(r)];
    int count(List<String> f) => paths.where((p) => p.isNotEmpty && inFolder(p, f)).length;
    final none = tr('no_folder');
    String where(List<String> f) => f.isEmpty ? none : f.join(' › ');

    Widget row(List<String> f, int depth, {bool kids = false}) {
      final key = f.join('/');
      final on = sel.join('/') == key;
      final isOpen = open.contains(key);
      return GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: () => set(() {
          sel = f;
          // Нажали на папку с вложенными — сразу видно, что внутри.
          if (kids) open.add(key);
        }),
        child: Container(
          height: kCtlH,
          margin: const EdgeInsets.only(bottom: 2),
          padding: EdgeInsets.only(left: 6.0 + depth * 18, right: 10),
          decoration: BoxDecoration(
            color: on ? t.acc.withValues(alpha: .13) : Colors.transparent,
            borderRadius: BorderRadius.circular(chipRadius),
            border: Border.all(color: on ? t.acc.withValues(alpha: .45) : Colors.transparent),
          ),
          child: Row(children: [
            // Стрелка — отдельная цель: свернуть, не меняя выбора.
            SizedBox(
              width: 20,
              child: kids
                  ? GestureDetector(
                      behavior: HitTestBehavior.opaque,
                      onTap: () => set(() => isOpen ? open.remove(key) : open.add(key)),
                      child: Center(
                        child: AnimatedRotation(
                          turns: isOpen ? .25 : 0,
                          duration: const Duration(milliseconds: 180),
                          child: Ic('chev', kIcMeta, t.ink3),
                        ),
                      ),
                    )
                  : null,
            ),
            Ic(f.isEmpty ? 'x' : 'folder', chipIcon, on ? t.acc : t.ink3),
            const SizedBox(width: 8),
            Expanded(
              child: Text(f.isEmpty ? none : f.last, maxLines: 1, overflow: TextOverflow.ellipsis,
                  style: ui(t, fBody, weight: on ? 600 : 400, color: on ? t.ink : t.ink2)),
            ),
            if (f.isNotEmpty) Text('${count(f)}', style: ui(t, fMeta, color: t.ink3)),
          ]),
        ),
      );
    }

    final rows = <Widget>[row(const [], 0)];
    void walk(List<String> at, int depth) {
      final kids = folderKids(all, at).keys.toList()..sort();
      for (final k in kids) {
        final f = [...at, k];
        final has = folderKids(all, f).isNotEmpty;
        rows.add(row(f, depth, kids: has));
        if (has && open.contains(f.join('/'))) walk(f, depth + 1);
      }
    }
    walk(const [], 0);

    return Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('fold_pick_t'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 4),
      Text(tr('fold_pick_sel').replaceAll('%s', where(sel)),
          maxLines: 1, overflow: TextOverflow.ellipsis, style: ui(t, fMeta, color: t.ink2)),
      const SizedBox(height: 10),
      Flexible(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxHeight: 320),
          child: ListView(shrinkWrap: true, children: rows),
        ),
      ),
      const SizedBox(height: 12),
      Row(children: [
        // «Новая папка» — слева, у дерева; выбор и отмена — справа.
        Expanded(
          child: Align(alignment: Alignment.centerLeft,
          child: Btn(tr('fold_new'), icon: 'plus', quiet: true, onTap: () async {
            final n = await askName(context, tr('fold_new'), tr('fold_new_hint'),
                sub: tr('fold_new_in').replaceAll('%s', where(sel)));
            final segs = tagSegs(n ?? '');
            if (segs.isEmpty) return;
            final path = [...sel, ...segs].join('/');
            // Папку помним в словаре: пустая она тоже должна находиться в
            // выборе. id — сам путь, тогда служба и агент видят у записи
            // ту же строку.
            if (tagForPath(path) == path && !tagStore.containsKey(path)) {
              tagStore[path] = CatMeta((path.hashCode % 360).abs().toDouble(), path);
              liveSettings?.save();
            }
            set(() {
              final p = tagSegs(path);
              for (var i = 1; i < p.length; i++) {
                open.add(p.take(i).join('/'));
              }
              sel = p;
            });
          })),
        ),
        const SizedBox(width: 8),
        Btn(tr('cancel'), quiet: true, sm: false, onTap: () => Navigator.of(context).pop()),
        const SizedBox(width: 8),
        Btn(tr('fold_pick'), solid: true, sm: false, onTap: () => Navigator.of(context).pop(sel)),
      ]),
    ]);
  }));
}
