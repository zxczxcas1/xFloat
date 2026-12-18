// Лист почтовых ящиков рисуется целиком в обоих видах: список, итог
// проверки, форма с подсказками записей. Служба не нужна — модель
// подменяет ответы, и ни один запрос в сокет не уходит.
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/i18n.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/mail_connect.dart';
import 'package:xfloat/theme.dart';

class _M extends AppModel {
  final saved = <Map<String, dynamic>>[];
  var tested = 0;
  _M() {
    records = const [
      VaultRecord('Gmail app password', 'mail', 'norm', 'owner@example.com',
          null, ['pass']),
      VaultRecord('Exchange mail0', 'mail', 'crit', 'CORP\\owner', null,
          ['pass']),
      VaultRecord('NAS', 'srv', 'norm', 'admin', null, ['pass']),
    ];
  }

  final _accounts = <Map<String, dynamic>>[
    {'id': 'gmail', 'title': 'Gmail', 'email': 'owner@example.com',
     'imap_host': 'imap.gmail.com', 'imap_port': 993,
     'smtp_host': 'smtp.gmail.com', 'smtp_port': 465,
     'login': '', 'secret_record': 'Gmail app password'},
    {'id': 'work', 'title': 'Work mailbox with a rather long label',
     'email': 'owner.with.long.address@corp.example.net',
     'imap_host': 'mail0.corp.example.net', 'imap_port': 993,
     'smtp_host': 'mail0.corp.example.net', 'smtp_port': 587,
     'login': 'CORP\\owner', 'secret_record': 'Exchange mail0'},
  ];

  // Google не подключён: в сокет службы тест не ходит.
  @override
  Future<Map<String, dynamic>> googleStatus() async => {'ok': true, 'clients': const [], 'accounts': const []};

  @override
  Future<List<Map<String, dynamic>>> mailAccounts() async => _accounts;

  @override
  Future<Map<String, dynamic>> mailSave(Map<String, dynamic> account) async {
    saved.add(account);
    return {'ok': true, 'id': account['id'] ?? 'new', 'accounts': _accounts};
  }

  @override
  Future<Map<String, dynamic>> mailTest(String id) async {
    tested++;
    // Второй раз — как у настоящего Exchange: IMAP закрыт, у SMTP
    // самоподписанный сертификат. Длинный итог тоже обязан влезть.
    if (tested > 1) {
      return {
        'ok': false,
        'imap': {'ok': false, 'error': 'port 993 is closed or not answering. '
            'Exchange answers over HTTPS — switch the mailbox to EWS'},
        'smtp': {'ok': false, 'error': 'port 587 presents a self-signed '
            'certificate "CN=EXCH01" — the system does not trust it'},
        'suggest': 'ews',
        'ews_url': 'https://mail0.corp.example.net/EWS/Exchange.asmx',
      };
    }
    return {
      'ok': false,
      'imap': {'ok': true},
      'smtp': {'ok': false, 'error': 'the outgoing server refused: 535 5.7.8 '
          'Username and Password not accepted for this mailbox, try again'},
      // Служба убедилась, что на сервере Exchange по HTTPS.
      'suggest': 'ews',
      'ews_url': 'https://mail0.corp.example.net/EWS/Exchange.asmx',
    };
  }
}

Future<void> _fonts() async {
  for (final (family, path) in const [
    ('Golos Text', 'assets/fonts/GolosText.ttf'),
    ('IBM Plex Mono', 'assets/fonts/IBMPlexMono-Regular.ttf'),
  ]) {
    final loader = FontLoader(family)
      ..addFont(rootBundle.load(path)
          .then((d) => ByteData.sublistView(d.buffer.asUint8List())));
    await loader.load();
  }
}

void main() {
  setUpAll(_fonts);
  final settings = AppSettings();

  for (final size in const [Size(380, 460), Size(380, 620), Size(1180, 820)]) {
    testWidgets('почта: лист и форма влезают в ${size.width.toInt()}',
        (tester) async {
      await tester.binding.setSurfaceSize(size);
      final model = _M();
      await tester.pumpWidget(MaterialApp(
        theme: ThemeData(extensions: [settings.tk]),
        home: Scaffold(body: Builder(builder: (context) => TextButton(
            onPressed: () => mailAccountsSheet(context, model),
            child: const Text('open')))),
      ));
      await tester.tap(find.text('open'));
      await tester.pump(const Duration(milliseconds: 400));
      expect(find.text(tr('ml_t')), findsOneWidget);
      expect(tester.takeException(), isNull, reason: 'список');

      // Проверка — итог прямо в карточке, с причиной отказа.
      await tester.tap(find.text(tr('tok_verify')).first);
      await tester.pump(const Duration(milliseconds: 400));
      expect(model.tested, 1);
      expect(find.textContaining('535 5.7.8'), findsOneWidget);
      expect(tester.takeException(), isNull, reason: 'итог проверки');

      // Новый ящик: заготовка Gmail заполняет серверы, запись — подсказкой.
      await tester.tap(find.text(tr('ml_add')));
      await tester.pump(const Duration(milliseconds: 400));
      await tester.tap(find.text(tr('ml_gmail')).first);
      await tester.pump();
      expect(find.text('imap.gmail.com'), findsOneWidget);
      // Новый ящик по умолчанию — с паролем прямо в форме; к записи —
      // переключателем «Пароль уже в записи — выбрать».
      await tester.tap(find.text(tr('ml_pw_rec')));
      await tester.pump();
      await tester.tap(find.text('Gmail app password'));
      await tester.pump();
      expect(tester.takeException(), isNull, reason: 'форма');

      // Адрес подставился из логина записи — запись выбрана, вписывать
      // руками нечего.
      expect(find.text('owner@example.com'), findsOneWidget);

      // Стёртый адрес — не сохраняем, объясняем почему.
      await tester.enterText(find.text('owner@example.com'), '');
      await tester.pump();
      await tester.tap(find.text(tr('save')));
      await tester.pump();
      expect(model.saved, isEmpty);
      expect(find.text(tr('ml_need')), findsOneWidget);
      expect(tester.takeException(), isNull, reason: 'форма с ошибкой');

      await tester.tap(find.text(tr('back')));
      await tester.pump(const Duration(milliseconds: 400));
      expect(find.text(tr('ml_t')), findsOneWidget);

      // «Другой» сервер: протокол выбирается тут же, по умолчанию IMAP.
      await tester.tap(find.text(tr('ml_add')));
      await tester.pump(const Duration(milliseconds: 400));
      expect(find.text(tr('ml_proto')), findsOneWidget);
      expect(find.text('IMAP'), findsOneWidget);
      await tester.enterText(
          find.ancestor(of: find.text('name@example.com'), matching: find.byType(TextField)),
          'owner@corp.example.net');
      await tester.pump();
      await tester.tap(find.text(tr('ml_pw_rec')));
      await tester.pump();
      await tester.tap(find.text('Exchange mail0'));
      await tester.pump();
      expect(find.text('corp.example.net'), findsNWidgets(2), reason: 'сервер из адреса');
      expect(tester.takeException(), isNull, reason: 'форма «Другой»');

      // Проверка нашла Exchange — переход на EWS одной кнопкой.
      await tester.tap(find.text(tr('ml_test')));
      await tester.pump(const Duration(milliseconds: 400));
      expect(model.saved.last['protocol'], 'imap');
      expect(find.textContaining('CN=EXCH01'), findsOneWidget);
      // Кнопка перехода заменяет выбор протокола: она и есть этот выбор.
      expect(find.text(tr('ml_proto')), findsNothing);
      expect(tester.takeException(), isNull, reason: 'итог проверки в форме');
      await tester.tap(find.text(tr('ml_to_ews')));
      await tester.pump();
      expect(find.text('IMAP'), findsNothing, reason: 'у EWS строк IMAP/SMTP нет');
      // Адрес EWS заполнен ещё записью — из сервера записи, он и остаётся.
      expect(find.text('https://corp.example.net/EWS/Exchange.asmx'), findsOneWidget);
      await tester.tap(find.text(tr('ml_test')));
      await tester.pump(const Duration(milliseconds: 400));
      expect(model.saved.last['protocol'], 'ews');
      expect(model.saved.last['ews_url'], 'https://corp.example.net/EWS/Exchange.asmx');
      expect(find.text(tr('ml_to_ews')), findsNothing);
      expect(find.text(tr('ml_proto')), findsOneWidget, reason: 'выбор протокола вернулся');

      // Заготовка Exchange — сразу EWS, с пояснением.
      await tester.tap(find.text(tr('ml_exchange')).first);
      await tester.pump();
      expect(find.text(tr('ml_exchange_h')), findsOneWidget);
      expect(find.text(tr('ml_proto')), findsNothing);
      expect(tester.takeException(), isNull, reason: 'форма Exchange');
      await tester.tap(find.text(tr('back')));
      await tester.pump(const Duration(milliseconds: 400));
      await tester.tap(find.text(tr('close')));
      await tester.pump(const Duration(milliseconds: 400));
      await tester.binding.setSurfaceSize(null);
    });
  }
}
