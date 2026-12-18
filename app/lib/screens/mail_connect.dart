
import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../errors.dart';
import '../i18n.dart';
import '../models.dart';
import '../theme.dart';
import '../widgets/kit.dart';
import '../widgets/ui.dart';

/// Заготовки серверов. Gmail известен целиком; у Exchange сервер свой у
/// каждой компании, известны только обычные порты. Exchange по умолчанию
/// — через EWS: у локальных серверов наружу часто открыт только HTTPS.
const _presets = <String, (String, int, String, int)>{
  'gmail': ('imap.gmail.com', 993, 'smtp.gmail.com', 465),
  'exchange': ('', 993, '', 587),
};

/// Адрес EWS на сервере: так его публикует любой Exchange.
String _ewsOf(String host) => 'https://$host/EWS/Exchange.asmx';

bool _personal(String email) => RegExp(
        r'@(gmail|googlemail|proton|protonmail|pm|yandex|ya|mail|bk|inbox|list|rambler|icloud|me|outlook|hotmail|live|yahoo)\.')
    .hasMatch(email.toLowerCase());

/// Форма ящика: поля и то, что не правится руками (id, шифрование).
class _Form {
  final Map<String, dynamic> orig;
  final title = TextEditingController();
  final email = TextEditingController();
  final imapHost = TextEditingController();
  final imapPort = TextEditingController();
  final smtpHost = TextEditingController();
  final smtpPort = TextEditingController();
  final login = TextEditingController();
  final record = TextEditingController();
  final ewsUrl = TextEditingController();
  /// Пароль ящика, вписанный прямо в форме. Окно его не хранит: при
  /// сохранении он уходит службе в запись Vault (заводится сама), и поле
  /// тут же чистится.
  final password = TextEditingController();
  late bool fromRecord;
  String? access;
  String preset = 'other';
  /// 'imap' (IMAP + SMTP) или 'ews' (Exchange по HTTPS).
  String protocol = 'imap';
  /// Проверка нашла Exchange там, где IMAP/SMTP не пускают: адрес EWS.
  String? suggestEws;
  /// Итог проверки внутри формы: (удалось, текст).
  (bool, String)? result;
  bool busy = false;

  _Form(this.orig) {
    String s(String k) => (orig[k] ?? '').toString();
    title.text = s('title');
    email.text = s('email');
    imapHost.text = s('imap_host');
    imapPort.text = orig['imap_port']?.toString() ?? '993';
    smtpHost.text = s('smtp_host');
    smtpPort.text = orig['smtp_port']?.toString() ?? '587';
    login.text = s('login');
    record.text = s('secret_record');
    final a = s('secret_access');
    access = a.isEmpty ? null : a;
    ewsUrl.text = s('ews_url');
    if (s('protocol') == 'ews') protocol = 'ews';
    if (imapHost.text.endsWith('gmail.com')) preset = 'gmail';
    if (ews) preset = 'exchange';
    fromRecord = record.text.isNotEmpty;
  }

  /// Имя записи для пароля: уже привязанная, иначе «Почта — адрес».
  String get recName => record.text.trim().isNotEmpty
      ? record.text.trim()
      : '${tr('fam_mail')} — ${email.text.trim()}';

  /// Адрес входа в записи — то, что откроет «Войти»: веб-почта.
  String get webAddr {
    if (preset == 'gmail' || imapHost.text.contains('gmail.com')) return 'https://mail.google.com';
    if (ews) {
      final h = ewsUrl.text.trim().replaceFirst(RegExp(r'^https?://'), '').split('/').first;
      if (h.isNotEmpty) return 'https://$h/owa';
    }
    return imapHost.text.trim();
  }

  bool get ews => protocol == 'ews';

  /// Предложить переход на EWS: проверка нашла Exchange, а ящик ещё IMAP.
  bool get offerEws => suggestEws != null && !ews;

  /// Сервер для адреса EWS: набранный сервер, иначе домен адреса.
  void fillEws() {
    if (ewsUrl.text.trim().isNotEmpty) return;
    var host = imapHost.text.trim();
    if (host.isEmpty && email.text.contains('@')) host = email.text.split('@').last.trim();
    if (host.isNotEmpty) ewsUrl.text = _ewsOf(host);
  }

  bool get isNew => (orig['id'] ?? '').toString().isEmpty;

  void apply(String p) {
    preset = p;
    final v = _presets[p];
    if (v == null) return;
    protocol = p == 'exchange' ? 'ews' : 'imap';
    if (ews) fillEws();
    if (v.$1.isNotEmpty || imapHost.text.endsWith('gmail.com')) imapHost.text = v.$1;
    imapPort.text = '${v.$2}';
    if (v.$3.isNotEmpty || smtpHost.text.endsWith('gmail.com')) smtpHost.text = v.$3;
    smtpPort.text = '${v.$4}';
  }

  /// Запись выбрана — берём из неё всё, что можно: логин входа с «@» —
  /// это и есть адрес ящика, а адрес входа (mail0.example.com) — сервер
  /// и входящих, и отправки (так у Exchange и почти у всех своих
  /// серверов). Заполняем только пустое: набранное руками не трогаем.
  void fillFrom(VaultRecord rec, Access? a) {
    final user = (a?.username ?? '').isNotEmpty ? a!.username : rec.username;
    if (email.text.trim().isEmpty && user.contains('@')) email.text = user.trim();
    if (preset == 'gmail') return;
    var host = (a?.addr ?? '').isNotEmpty ? a!.addr : rec.addr;
    host = host.trim().replaceFirst(RegExp(r'^[a-z]+://'), '').split('/').first.split(':').first;
    if (host.isEmpty && email.text.contains('@')) host = email.text.split('@').last.trim();
    if (host.isEmpty) return;
    if (imapHost.text.trim().isEmpty) imapHost.text = host;
    if (smtpHost.text.trim().isEmpty) smtpHost.text = host;
    if (ewsUrl.text.trim().isEmpty) ewsUrl.text = _ewsOf(host);
  }

  bool get filled =>
      email.text.trim().contains('@') &&
      (ews
          ? ewsUrl.text.trim().isNotEmpty
          : imapHost.text.trim().isNotEmpty && smtpHost.text.trim().isNotEmpty) &&
      (fromRecord ? record.text.trim().isNotEmpty : password.text.isNotEmpty);

  /// Ящик для службы. Неизвестные форме поля (шифрование, копия в
  /// «Отправленные») переезжают как были — форма их не теряет.
  Map<String, dynamic> toJson() => {
        ...orig,
        'title': title.text.trim(),
        'email': email.text.trim(),
        'imap_host': imapHost.text.trim(),
        'imap_port': int.tryParse(imapPort.text.trim()) ?? 0,
        'smtp_host': smtpHost.text.trim(),
        'smtp_port': int.tryParse(smtpPort.text.trim()) ?? 0,
        'login': login.text.trim(),
        'secret_record': record.text.trim(),
        'secret_access': access,
        'protocol': protocol,
        'ews_url': ewsUrl.text.trim(),
      };

  void dispose() {
    password.clear();
    for (final c in [title, email, imapHost, imapPort, smtpHost, smtpPort, login, record, ewsUrl, password]) {
      c.dispose();
    }
  }
}

/// Итог проверки словами: (удалось, текст).
(bool, String) _testResult(Map<String, dynamic> r) {
  if (r['ok'] == true) return (true, tr('ml_ok'));
  final e = r['ews'];
  if (e is Map) return (false, errHuman(e['error']));
  final i = r['imap'], o = r['smtp'];
  if (i is! Map && o is! Map) return (false, errOf(r));
  return (false, [
    if (i is Map && i['ok'] != true) trs('ml_bad_in', errHuman(i['error'])),
    if (o is Map && o['ok'] != true) trs('ml_bad_out', errHuman(o['error'])),
  ].join('\n'));
}

/// Лист ящиков. [edit] — сразу форма этого ящика, [add] — форма нового;
/// тогда «Назад» и «Сохранить» закрывают лист (его открыли с карточки
/// «Связи», список ящиков там уже есть).
Future<void> mailAccountsSheet(BuildContext context, AppModel model,
    {Map<String, dynamic>? edit, bool add = false}) async {
  final t = Theme.of(context).extension<Tk>()!;
  final direct = edit != null || add;
  var accounts = direct ? const <Map<String, dynamic>>[] : await model.mailAccounts();
  if (!context.mounted) return;
  _Form? form = edit != null ? _Form(Map.of(edit)) : add ? _Form(<String, dynamic>{}) : null;
  String? askDelete; // какой ящик переспрашиваем перед удалением
  final results = <String, (bool, String)>{};
  final testing = <String>{};

  InputDecoration deco(String h) => InputDecoration(
        hintText: h, hintStyle: ui(t, 12.5, color: t.ink3), isDense: true,
        contentPadding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
        filled: true, fillColor: t.surf,
        enabledBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.line)),
        focusedBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(9), borderSide: BorderSide(color: t.acc)),
      );

  Widget field(TextEditingController c, String hint,
          {bool mono_ = false, void Function(String)? onChanged}) =>
      TextField(controller: c, cursorColor: t.acc, onChanged: onChanged,
          style: mono_ ? mono(t, 12.5) : ui(t, 12.5), decoration: deco(hint));

  Widget pill(String text, bool on, VoidCallback onTap) => GestureDetector(
        onTap: onTap,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 6),
          decoration: BoxDecoration(
            color: on ? t.accWash : t.surf3.withValues(alpha: .55),
            borderRadius: BorderRadius.circular(999),
            border: Border.all(color: on ? t.accDim : t.lineSoft),
          ),
          child: Text(text, style: ui(t, 11.5, color: on ? t.acc : t.ink2)),
        ),
      );

  Widget result((bool, String) r) => Padding(
        padding: const EdgeInsets.only(top: 6),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Ic(r.$1 ? 'check' : 'x', 13, r.$1 ? t.acc : t.crit),
          const SizedBox(width: 6),
          Expanded(child: Text(r.$2,
              style: ui(t, 11.5, color: r.$1 ? t.ink2 : t.crit))),
        ]),
      );

  await sheet(context, StatefulBuilder(builder: (context, set) {
    // ── форма ящика ──
    final f = form;
    if (f != null) {
      // Подсказки записей: по набранному, а пока пусто — по адресу и
      // почтовым словам. Не больше шести: лист не должен листаться.
      final q = f.record.text.trim().toLowerCase();
      // «Почта» — словом языка окна: так записи обычно и называют.
      final mailWords = ['mail', 'gmail', 'exchange', 'imap', 'smtp',
          tr('fam_mail').toLowerCase()];
      final dom = f.email.text.contains('@')
          ? f.email.text.split('@').last.split('.').first.toLowerCase()
          : '';
      final hints = <VaultRecord>[
        for (final r in model.records)
          if (q.isNotEmpty
              ? r.name.toLowerCase().contains(q) && r.name != f.record.text.trim()
              : (dom.isNotEmpty && r.name.toLowerCase().contains(dom)) ||
                  mailWords.any((w) => r.name.toLowerCase().contains(w)))
            r
      ].take(6).toList();
      final chosen = model.records
          .where((r) => r.name == f.record.text.trim())
          .firstOrNull;
      final accesses = chosen?.creds ?? const <Access>[];

      Future<Map<String, dynamic>?> save() async {
        if (!f.filled) {
          set(() => f.result = (false,
              tr(!f.fromRecord ? 'ml_need_pw' : f.ews ? 'ml_need_ews' : 'ml_need')));
          return null;
        }
        // Пароль вписан здесь — сперва в Vault. Записи нет — заводим
        // «Почта — адрес» в «Дом/Почта» или «Работа/Почта»; есть —
        // меняем пароль её основного входа. В настройку ящика уходит
        // только имя записи, как и раньше.
        if (!f.fromRecord) {
          final name = f.recName;
          final email = f.email.text.trim();
          final have = model.records.where((r) => r.name == name).firstOrNull;
          final Map<String, dynamic> w;
          if (have == null) {
            final addr = f.webAddr;
            w = await model.saveCard({
              'name': name,
              'category': 'mail',
              'tag': tagForPath(tr(_personal(email) ? 'ml_dir_home' : 'ml_dir_work')),
              'tier': 'norm',
              'auth': ['pass'],
              'username': email,
              'addr': addr,
              'desc': '',
              'note': '',
              'primary': '',
              'creds': [
                {'kind': 'web', 'username': email, 'addr': addr, 'tier': 'norm',
                 'jump': '', 'auth': ['pass'], 'label': tr('ml_rec_label')},
              ],
            }, secrets: [f.password.text]);
          } else {
            final at = have.creds.indexWhere((a) => a.id == (f.access ?? have.primary));
            final i = at < 0 ? 0 : at;
            w = await model.editRecord(name, have, secrets: [
              for (var k = 0; k < (have.creds.isEmpty ? 1 : have.creds.length); k++)
                k == i ? f.password.text : '',
            ]);
          }
          if (!context.mounted) return null;
          if (w['ok'] != true) {
            set(() => f.result = (false, errOf(w)));
            return null;
          }
          f.password.clear();
          f.record.text = name;
          f.fromRecord = true;
        }
        final r = await model.mailSave(f.toJson());
        if (!context.mounted) return null;
        if (r['ok'] != true) {
          set(() => f.result = (false, errOf(r)));
          return null;
        }
        // Новый ящик получил имя от службы — дальше правим уже его.
        f.orig['id'] = r['id'];
        accounts = [
          for (final a in (r['accounts'] as List? ?? const []))
            (a as Map).cast<String, dynamic>()
        ];
        return r;
      }

      return Column(mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text(f.isNew ? tr('ml_new') : (f.orig['title'] ?? '').toString(),
            style: ui(t, 15, weight: 600)),
        const SizedBox(height: 10),
        Wrap(spacing: 7, children: [
          pill(tr('ml_gmail'), f.preset == 'gmail', () => set(() => f.apply('gmail'))),
          pill(tr('ml_exchange'), f.preset == 'exchange', () => set(() => f.apply('exchange'))),
          pill(tr('ml_other'), f.preset == 'other', () => set(() => f.preset = 'other')),
        ]),
        if (f.preset == 'gmail') ...[
          const SizedBox(height: 6),
          Text(tr('ml_gmail_h'), style: ui(t, 11.5, color: t.ink3)),
        ],
        if (f.preset == 'exchange') ...[
          const SizedBox(height: 6),
          Text(tr('ml_exchange_h'), style: ui(t, 11.5, color: t.ink3)),
        ],
        // «Другой» сервер может оказаться Exchange — протокол выбирается
        // здесь. Пока проверка предлагает «Перейти на EWS», выбор прячем:
        // кнопка делает то же, а узкое окно не вмещает обоих.
        if (f.preset == 'other' && !f.offerEws) ...[
          const SizedBox(height: 7),
          Row(children: [
            Text(tr('ml_proto'), style: ui(t, 11.5, color: t.ink3)),
            const SizedBox(width: 8),
            pill(tr('ml_proto_ews'), f.ews, () => set(() {
                  f.protocol = 'ews';
                  f.fillEws();
                })),
            const SizedBox(width: 6),
            pill(tr('ml_proto_imap'), !f.ews, () => set(() => f.protocol = 'imap')),
          ]),
        ],
        const SizedBox(height: 10),
        Row(children: [
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text(tr('ml_email').toUpperCase(), style: lbl(t)),
            const SizedBox(height: 5),
            field(f.email, 'name@example.com', onChanged: (_) => set(() {})),
          ])),
          const SizedBox(width: 10),
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text(tr('ml_title').toUpperCase(), style: lbl(t)),
            const SizedBox(height: 5),
            field(f.title, tr('ml_gmail')),
          ])),
        ]),
        const SizedBox(height: 10),
        // Серверы — без отдельных подписей: протокол стоит в самом поле.
        // Так форма влезает в самое узкое окно без прокрутки. У EWS
        // сервер один — адрес веб-службы, и он заменяет обе строки.
        if (f.ews) ...[
          TextField(controller: f.ewsUrl, cursorColor: t.acc,
              style: mono(t, 12.5),
              decoration: deco(tr('ml_ews_h')).copyWith(
                  prefixIcon: Padding(
                    padding: const EdgeInsets.only(left: 10, right: 8),
                    child: Text(tr('ml_proto_ews'), style: mono(t, 10.5, color: t.ink3)),
                  ),
                  prefixIconConstraints:
                      const BoxConstraints(minWidth: 0, minHeight: 0))),
          const SizedBox(height: 8),
        ],
        if (!f.ews)
        for (final (key, proto, host, port) in [
          ('ml_imap', 'IMAP', f.imapHost, f.imapPort),
          ('ml_smtp', 'SMTP', f.smtpHost, f.smtpPort),
        ]) ...[
          Row(children: [
            Expanded(child: TextField(controller: host, cursorColor: t.acc,
                style: mono(t, 12.5),
                decoration: deco(tr(key)).copyWith(
                    // Значком, а не prefixText: тот проявляется анимацией
                    // и у пустого поля прячется вовсе.
                    prefixIcon: Padding(
                      padding: const EdgeInsets.only(left: 10, right: 8),
                      child: Text(proto, style: mono(t, 10.5, color: t.ink3)),
                    ),
                    prefixIconConstraints:
                        const BoxConstraints(minWidth: 0, minHeight: 0)))),
            const SizedBox(width: 8),
            SizedBox(width: 74, child: field(port, '993', mono_: true)),
          ]),
          const SizedBox(height: 8),
        ],
        Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text(tr('ml_login').toUpperCase(), style: lbl(t)),
            const SizedBox(height: 5),
            field(f.login, tr('ml_login_h'), mono_: true),
          ])),
          const SizedBox(width: 10),
          if (!f.fromRecord)
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text(tr('ml_pw').toUpperCase(), style: lbl(t)),
            const SizedBox(height: 5),
            TextField(controller: f.password, cursorColor: t.acc, obscureText: true,
                autocorrect: false, enableSuggestions: false,
                onChanged: (_) => set(() {}),
                style: mono(t, 12.5), decoration: deco(tr('ml_pw_h'))),
          ]))
          else
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text(tr('ml_rec').toUpperCase(), style: lbl(t)),
            const SizedBox(height: 5),
            field(f.record, tr('ml_rec_h'), onChanged: (v) => set(() {
                  f.access = null;
                  final r = model.records.where((x) => x.name == v.trim()).firstOrNull;
                  if (r != null) {
                    f.fillFrom(r, r.creds.where((a) => a.id == r.primary).firstOrNull ??
                        r.creds.firstOrNull);
                  }
                })),
          ])),
        ]),
        // Переключатель: пароль здесь ↔ из записи. Под ним — куда ляжет
        // пароль, чтобы запись в Секретах не была сюрпризом. Отступы
        // ужаты: строка добавилась, а форма обязана влезать в 380×460.
        const SizedBox(height: 3),
        Row(children: [
          if (!f.fromRecord && f.email.text.contains('@'))
            Expanded(child: Text(trs('ml_pw_note', f.recName),
                style: ui(t, 11.5, color: t.ink3), overflow: TextOverflow.ellipsis))
          else
            const Spacer(),
          GestureDetector(
            onTap: () => set(() {
              f.fromRecord = !f.fromRecord;
              f.password.clear();
              f.result = null;
            }),
            child: Text(
                tr(!f.fromRecord ? 'ml_pw_rec'
                    : f.record.text.trim().isEmpty ? 'ml_pw_here' : 'ml_pw_change'),
                style: ui(t, 11.5, color: t.acc)),
          ),
        ]),
        if (f.fromRecord && hints.isNotEmpty) ...[
          const SizedBox(height: 7),
          Wrap(spacing: 6, runSpacing: 6, children: [
            for (final r in hints)
              pill(r.name, false, () => set(() {
                f.record.text = r.name;
                f.access = null;
                f.fillFrom(r, r.creds.where((a) => a.id == r.primary).firstOrNull ??
                    r.creds.firstOrNull);
              })),
          ]),
        ],
        if (accesses.length > 1) ...[
          const SizedBox(height: 10),
          Text(tr('ml_acc').toUpperCase(), style: lbl(t)),
          const SizedBox(height: 6),
          Wrap(spacing: 6, runSpacing: 6, children: [
            for (final a in accesses)
              pill(
                  [a.label, a.username]
                      .where((x) => x.isNotEmpty)
                      .join(' · ')
                      .ifEmpty(a.kind),
                  (f.access ?? chosen?.primary) == a.id,
                  () => set(() {
                        // Другой вход — другой адрес: подставленное
                        // прежним входом меняем, набранное руками — нет.
                        final prev = accesses.where((x) => x.id == (f.access ?? chosen?.primary)).firstOrNull;
                        if (prev != null && f.email.text.trim() == prev.username.trim()) f.email.clear();
                        f.access = a.id;
                        if (chosen != null) f.fillFrom(chosen, a);
                      })),
          ]),
        ],
        if (f.result != null) result(f.result!),
        const SizedBox(height: 9),
        Row(children: [
          // Проверка убедилась, что сервер — Exchange: переход одним
          // нажатием на месте «Проверить» (отдельная строка не влезала
          // в самое узкое окно).
          if (f.offerEws)
            Btn(tr('ml_to_ews'), onTap: () => set(() {
                  f.protocol = 'ews';
                  if (f.ewsUrl.text.trim().isEmpty) f.ewsUrl.text = f.suggestEws!;
                  f.suggestEws = null;
                  f.result = null;
                }))
          else
          Btn(f.busy ? tr('ml_testing') : tr('ml_test'),
              onTap: f.busy ? null : () async {
            set(() { f.busy = true; f.result = null; });
            final saved = await save();
            if (saved == null || !context.mounted) {
              if (context.mounted) set(() => f.busy = false);
              return;
            }
            final r = await model.mailTest(saved['id'].toString());
            if (!context.mounted) return;
            set(() {
              f.busy = false;
              f.result = _testResult(r);
              f.suggestEws = r['suggest'] == 'ews' ? '${r['ews_url'] ?? ''}' : null;
            });
          }),
          const Spacer(),
          Btn(direct ? tr('cancel') : tr('back'), quiet: true, sm: false, onTap: () {
            if (direct) {
              Navigator.of(context).pop();
              return;
            }
            set(() {
              _later(f.dispose);
              form = null;
            });
          }),
          const SizedBox(width: 8),
          Btn(tr('save'), solid: true, sm: false, onTap: () async {
            if (await save() == null || !context.mounted) return;
            if (direct) {
              toast(context, tr('gs_saved'));
              Navigator.of(context).pop();
              return;
            }
            set(() {
              _later(f.dispose);
              form = null;
            });
            toast(context, tr('gs_saved'));
          }),
        ]),
      ]);
    }

    // ── список ящиков ──
    return Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Text(tr('ml_t'), style: ui(t, 15, weight: 600)),
      const SizedBox(height: 6),
      Text(tr('ml_hint'), style: ui(t, 12.5, color: t.ink2)),
      const SizedBox(height: 12),
      if (accounts.isEmpty)
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 10),
          child: Text(tr('ml_empty'), style: ui(t, 12.5, color: t.ink3)),
        ),
      for (final a in accounts)
        Container(
          margin: const EdgeInsets.only(bottom: 8),
          padding: const EdgeInsets.all(11),
          decoration: BoxDecoration(
            color: t.surf,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: t.lineSoft),
          ),
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Row(children: [
              Ic(mailIconOf('${a['email'] ?? ''} ${a['imap_host'] ?? ''}'), 15, t.ink2),
              const SizedBox(width: 8),
              Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text('${a['title'] ?? ''}', style: ui(t, 12.5, weight: 600),
                    overflow: TextOverflow.ellipsis),
                Text('${a['email'] ?? ''} · ${a['id'] ?? ''}',
                    style: mono(t, 10.5, color: t.ink3), overflow: TextOverflow.ellipsis),
              ])),
              if (askDelete == a['id']) ...[
                Btn(tr('cancel'), quiet: true, onTap: () => set(() => askDelete = null)),
                const SizedBox(width: 6),
                Btn(tr('delete'), danger: true, onTap: () async {
                  final r = await model.mailDelete('${a['id']}');
                  if (!context.mounted) return;
                  if (r['ok'] != true) {
                    toast(context, errOf(r));
                    return;
                  }
                  set(() {
                    askDelete = null;
                    accounts = [
                      for (final x in (r['accounts'] as List? ?? const []))
                        (x as Map).cast<String, dynamic>()
                    ];
                  });
                }),
              ] else ...[
                // В карточке — короткое «Проверить»: длинная подпись
                // съедала имя ящика в узком окне.
                Btn(testing.contains(a['id']) ? '…' : tr('tok_verify'),
                    onTap: testing.contains(a['id']) ? null : () async {
                  final id = '${a['id']}';
                  set(() { testing.add(id); results.remove(id); });
                  final r = await model.mailTest(id);
                  if (!context.mounted) return;
                  set(() { testing.remove(id); results[id] = _testResult(r); });
                }),
                const SizedBox(width: 6),
                Btn('', icon: 'pencil', tip: tr('edit'),
                    onTap: () => set(() => form = _Form(Map.of(a)))),
                const SizedBox(width: 6),
                Btn('', icon: 'x', tip: tr('delete'),
                    onTap: () => set(() => askDelete = '${a['id']}')),
              ],
            ]),
            if (askDelete == a['id']) ...[
              const SizedBox(height: 6),
              Text(tr('ml_del_q'), style: ui(t, 11.5, color: t.ink2)),
            ],
            if (results[a['id']] != null) result(results[a['id']]!),
          ]),
        ),
      const SizedBox(height: 6),
      Row(children: [
        Btn(tr('ml_add'), icon: 'plus',
            onTap: () => set(() => form = _Form(<String, dynamic>{}))),
        const Spacer(),
        Btn(tr('close'), quiet: true, sm: false,
            onTap: () => Navigator.of(context).pop()),
      ]),
    ]);
  }));
  form?.dispose();
}

/// Поля формы ещё на экране в этом кадре — гасим их после него.
void _later(VoidCallback f) =>
    WidgetsBinding.instance.addPostFrameCallback((_) => f());

extension on String {
  String ifEmpty(String other) => isEmpty ? other : this;
}
