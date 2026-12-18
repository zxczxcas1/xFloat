// Волна 5B: ключи людей на серверах и закрытый ключ входа — на выдуманных
// данных, без службы: модель отдаёт ответы сама. Имена и ключи выдуманы.
//
// Снимки: `XFLOAT_SHOTS=1 XFLOAT_SHOTS_DIR=<папка> flutter test
// test/wave5b_render_test.dart` — иначе в build/screens/.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/ssh_cmd.dart';
import 'package:xfloat/screens/people_pane.dart';
import 'package:xfloat/screens/record_form.dart';
import 'package:xfloat/screens/servers_pane.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/kit.dart' show openCard;

const _fp = 'SHA256:q3RzV0bH2mJ8kXcN1pLwYt5uE9aFgD4sZ7oIvB6nM0e';

final _rec = VaultRecord(
  'Портал — прод', 'srv', 'norm', 'deploy', 'work', const ['ssh', 'pass'], 'portal.example.net',
  'Nginx + портал', '', 1756000000, false, false, 0, false, false, false,
  const [
    Access('a1', 'ssh', 'deploy', 'norm', ['ssh', 'pass'], keyFp: _fp, isSet: true),
    Access('a2', 'ssh', 'backup', 'crit', ['ssh']),
  ],
  'a1',
);

const _people = [
  {'id': 'p-1', 'name': 'Иван Петров', 'position': 'DevOps', 'git_login': 'ipetrov',
   'ssh_pubkey': 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHqf2O7bXujFj+LCTfB1+0dzBBzSEX83tBSP3/AyzcfY ivan@laptop'},
  {'id': 'p-2', 'name': 'Анна Смирнова', 'position': 'подрядчик, сайт',
   'ssh_pubkey': 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJuS8gnoKlEeWxJ6nVHZ+zS8KnL1UnyIKrRWIkdNIJqB anna'},
  {'id': 'p-3', 'name': 'Олег Сидоров', 'position': 'бухгалтер', 'email': 'oleg@example.com'},
];

class _M extends AppModel {
  final List<Map<String, dynamic>> granted = [];
  _M() {
    status = const DaemonStatus(Gate.unlocked, records: 1, serial: '12345678', proof: 'touch');
    records = [_rec];
  }

  @override
  Future<Map<String, dynamic>> peopleList() async => {'ok': true, 'people': _people, 'shares': const []};

  @override
  Future<Map<String, dynamic>> peopleAccess() async => {
        'ok': true,
        'grants': [
          {'person': 'p-1', 'name': 'Иван Петров', 'host': 'portal.example.net', 'port': 22, 'login': 'ipetrov'},
          {'person': 'p-1', 'name': 'Иван Петров', 'host': '10.0.0.5', 'port': 2222, 'login': 'root'},
          {'person': 'p-2', 'name': 'Анна Смирнова', 'host': 'site.example.net', 'port': 22, 'login': 'anna'},
        ],
      };

  @override
  Future<Map<String, dynamic>> serverKeys(String host, String user, int port,
          {String login = '', String password = '', SshAs? as_}) async => {
        'ok': true,
        'accounts': [
          {'login': 'root', 'keys': [
            {'fingerprint': 'SHA256:7Hc2pQ…xK0', 'alg': 'ssh-rsa', 'comment': 'xfloat', 'ours': true, 'who': 'ours', 'name': ''},
            {'fingerprint': 'SHA256:Lm4sZ…9aQ', 'alg': 'ssh-rsa', 'comment': 'spare', 'ours': false, 'who': 'backup', 'name': '31415926'},
            {'fingerprint': 'SHA256:Yt5uE…D4s', 'alg': 'ssh-ed25519', 'comment': 'old-laptop', 'ours': false, 'who': 'unknown', 'name': ''},
          ]},
          {'login': 'ipetrov', 'keys': [
            {'fingerprint': 'SHA256:q8Wn1…Lr2', 'alg': 'ssh-ed25519', 'comment': 'Иван Петров', 'ours': false,
             'who': 'person', 'name': 'Иван Петров', 'person': 'p-1', 'expiry': ''},
          ]},
        ],
      };

  // Пароль сервера для sudo — «из записи», без службы.
  @override
  Future<Map<String, dynamic>> reveal(VaultRecord r, {List<int>? digits, String? access}) async =>
      {'ok': true, 'value': 'pw'};

  @override
  Future<Map<String, dynamic>> personKeyGrant(String host, String user, int port, String person,
      {String login = '', String password = '', SshAs? as_}) async {
    granted.add({'host': host, 'person': person, 'login': login});
    return {'ok': true, 'login': login.isEmpty ? user : login};
  }
}

Future<void> _fonts() async {
  for (final (family, path) in const [
    ('Golos Text', 'assets/fonts/GolosText.ttf'),
    ('IBM Plex Mono', 'assets/fonts/IBMPlexMono-Regular.ttf'),
  ]) {
    final loader = FontLoader(family)
      ..addFont(rootBundle.load(path).then((d) => ByteData.sublistView(d.buffer.asUint8List())));
    await loader.load();
  }
}

void main() {
  final shots = Platform.environment['XFLOAT_SHOTS'] == '1';
  final dir = Platform.environment['XFLOAT_SHOTS_DIR'] ?? 'build/screens';
  final key = GlobalKey();

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    await _fonts();
    if (shots) Directory(dir).createSync(recursive: true);
  });

  Future<void> shot(WidgetTester tester, String name) async {
    if (!shots) return;
    final b = key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    await tester.runAsync(() async {
      final img = await b.toImage();
      final png = await img.toByteData(format: ui.ImageByteFormat.png);
      File('$dir/$name.png').writeAsBytesSync(png!.buffer.asUint8List());
      img.dispose();
    });
  }

  Future<void> settle(WidgetTester tester, [int n = 6]) async {
    for (var i = 0; i < n; i++) {
      await tester.pump(const Duration(milliseconds: 150));
    }
  }

  Future<void> host(WidgetTester tester, AppSettings settings, Size size, Widget child) async {
    await tester.binding.setSurfaceSize(size);
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(MaterialApp(
      theme: ThemeData(extensions: [settings.tk], scaffoldBackgroundColor: settings.tk.ground),
      builder: (context, nav) => RepaintBoundary(key: key, child: nav),
      home: Scaffold(backgroundColor: settings.tk.ground, body: child),
    ));
    await settle(tester, 4);
  }

  Future<void> done(WidgetTester tester) async {
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pump(const Duration(seconds: 5));
    await tester.binding.setSurfaceSize(null);
  }

  for (final (name, size, compact) in const [
    ('narrow', Size(380, 620), true),
    ('wide', Size(1180, 820), false),
  ]) {
    testWidgets('Люди ($name): вход на серверах', (tester) async {
      await host(tester, AppSettings(), size, PeoplePane(model: _M(), compact: compact));
      expect(tester.takeException(), isNull);
      expect(find.textContaining('portal.example.net (ipetrov)', findRichText: true), findsOneWidget);
      expect(find.textContaining('10.0.0.5:2222 (root)', findRichText: true), findsOneWidget);
      await shot(tester, 'people-access-$name');
      final last = tester.getRect(find.textContaining('Олег Сидоров', findRichText: true).last);
      expect(last.bottom, lessThan(size.height), reason: 'нижняя карточка ушла под край');
      await done(tester);
    });

    testWidgets('Доступы сервера ($name): чьи ключи и выдача сотруднику', (tester) async {
      // Раскрытая карточка — общая на окно: прошлый прогон её оставил.
      openCard.value = null;
      final settings = AppSettings();
      settings.servers
        ..clear()
        ..add({'host': 'portal.example.net', 'user': 'root', 'port': 22, 'deployed': true});
      final m = _M();
      await host(tester, settings, size, ServersPane(model: m, settings: settings, compact: compact));
      await tester.tap(find.textContaining('portal.example.net').first, warnIfMissed: false);
      await settle(tester);
      await tester.tap(find.text('Доступы').last, warnIfMissed: false);
      await settle(tester);
      expect(tester.takeException(), isNull);
      expect(find.textContaining('Иван Петров', findRichText: true), findsWidgets);
      expect(find.textContaining('резервный ключ 31415926', findRichText: true), findsOneWidget);
      expect(find.textContaining('неизвестный', findRichText: true), findsOneWidget);
      await shot(tester, 'server-keys-$name');
      await tester.tap(find.text('Выдать сотруднику'));
      await settle(tester);
      // В выборе — только люди с открытым ключом.
      expect(find.text('Олег Сидоров'), findsNothing);
      await tester.tap(find.text('Иван Петров').last);
      await settle(tester, 2);
      expect(find.widgetWithText(TextField, 'ipetrov'), findsOneWidget, reason: 'аккаунт подсказан из логина Git');
      expect(tester.takeException(), isNull);
      await shot(tester, 'server-keys-grant-$name');
      await tester.tap(find.text('Выдать'));
      await settle(tester);
      expect(m.granted.single, {'host': 'portal.example.net', 'person': 'p-1', 'login': 'ipetrov'});
      await tester.pump(const Duration(seconds: 3));
      await done(tester);
    });

    testWidgets('Форма ($name): закрытый ключ входа', (tester) async {
      final settings = AppSettings();
      final m = _M();
      // Буфер обмена: «вставили» закрытый ключ.
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'Clipboard.getData') {
          return {'text': '-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n'};
        }
        return null;
      });
      addTearDown(() => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, null));
      await host(tester, settings, size, Builder(builder: (context) => Center(
          child: TextButton(
              onPressed: () => openRecordForm(context, m, edit: _rec),
              child: const Text('go')))));
      await tester.tap(find.text('go'));
      await settle(tester);
      expect(tester.takeException(), isNull);
      expect(find.textContaining(_fp), findsOneWidget, reason: 'сохранённый ключ — только отпечатком');
      await tester.ensureVisible(find.textContaining(_fp));
      await settle(tester, 2);
      await shot(tester, 'form-key-saved-$name');
      // Ко второму входу (SSH без ключа) — вставить ключ из буфера.
      await tester.ensureVisible(find.text('Вставить').last);
      await settle(tester, 2);
      await tester.tap(find.text('Вставить').last);
      await settle(tester, 2);
      expect(find.text('Новый ключ — сохранится вместе с записью'), findsOneWidget);
      expect(find.textContaining('AAAA'), findsNothing, reason: 'текст ключа не показывается');
      expect(tester.takeException(), isNull);
      await shot(tester, 'form-key-$name');
      await done(tester);
    });
  }
}
