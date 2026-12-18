// Лист «Доступ к серверам» у человека: выданное с «Отозвать», выдача
// новых — на выдуманных данных, без службы.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/people_access.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/ui.dart';

const _ivan = {'id': 'p-2', 'name': 'Иван Смирнов', 'position': 'разработчик', 'email': 'ivan@example.com'};

class _M extends AppModel {
  final List<List<String>> granted = [];
  final List<String> revoked = [];
  _M() {
    status = const DaemonStatus(Gate.unlocked, records: 4, proof: 'touch');
    records = const [
      VaultRecord('Сервер БД', 'srv', 'norm', 'root', 'work', ['ssh'], '10.0.0.52', '', '', 0, false, false, 0, false,
          false, false, [Access('d1', 'ssh', 'root', 'norm', ['ssh'], addr: '10.0.0.52', isSet: true)], 'd1'),
      VaultRecord('Сайт · прод', 'srv', 'norm', 'deploy', 'work', ['ssh'], 'web.example.net', '', '', 0, false, false, 0,
          false, false, false, [Access('w1', 'ssh', 'deploy', 'norm', ['ssh'], addr: 'web.example.net:2222', isSet: true)], 'w1'),
      VaultRecord('Winsrv', 'srv', 'norm', 'user', 'work', ['ssh'], '10.0.0.30', '', '', 0, false, false, 0, false,
          false, false, [Access('l1', 'ssh', 'user', 'norm', ['ssh'], addr: '10.0.0.30', jump: 'Forge', isSet: true)], 'l1'),
      VaultRecord('CRM отдела', 'web', 'norm', 'manager', 'work', ['pass'], 'crm.example.net'),
    ];
  }

  @override
  Future<Map<String, dynamic>> personAccessGrant(String person, String record, String access, String login) async {
    granted.add([person, record, access, login]);
    return {'ok': true, 'card': 'Доступ к серверам — Иван Смирнов', 'cards': ['Доступ к серверам — Иван Смирнов'], 'login': login};
  }

  @override
  Future<Map<String, dynamic>> personAccessRevoke(String person, {String record = ''}) async {
    revoked.add(record);
    return {'ok': true, 'removed': [{'server': record.isEmpty ? 'все' : record, 'login': 'ivan'}]};
  }

  @override
  Future<Map<String, dynamic>> peopleAccess() async => {'ok': true, 'grants': const []};

  // После выдачи открывается «Поделиться» — без службы.
  @override
  Future<Map<String, dynamic>> peopleList() async => {'ok': true, 'people': [_ivan], 'shares': const []};
  @override
  Future<Map<String, dynamic>> tgAccounts() async => {'ok': true, 'installed': true, 'accounts': const [], 'bots': const []};
  @override
  Future<Map<String, dynamic>> googleStatus() async => {'ok': true, 'clients': const [], 'accounts': const []};
  @override
  Future<List<Map<String, dynamic>>> mailAccounts() async => [{'id': 'gmail', 'title': 'Почта', 'email': 'owner@example.com'}];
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
  final settings = AppSettings();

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

  test('логин из имени', () {
    expect(loginFromName('Иван Смирнов'), 'ivan');
    expect(loginFromName('Юлия'), 'yuliya');
    expect(loginFromName('Anna B.'), 'anna');
    expect(loginFromName('123'), '');
  });

  testWidgets('Доступ к серверам: выданное, выдача новых, отзыв', (tester) async {
    const size = Size(1180, 820);
    await tester.binding.setSurfaceSize(size);
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final m = _M();
    await tester.pumpWidget(MaterialApp(
      theme: ThemeData(extensions: [settings.tk], scaffoldBackgroundColor: settings.tk.ground),
      builder: (context, nav) => RepaintBoundary(key: key, child: nav),
      home: Scaffold(backgroundColor: settings.tk.ground, body: Builder(builder: (context) => Center(
        child: TextButton(onPressed: () => peopleAccessSheet(context, m, _ivan, const [
          {'person': 'p-2', 'name': 'Иван Смирнов', 'host': '10.0.0.52', 'port': 22, 'login': 'ivan',
           'record': 'Сервер БД#d1'},
        ]), child: const Text('open')),
      ))),
    ));
    await tester.tap(find.text('open'));
    for (var i = 0; i < 6; i++) {
      await tester.pump(const Duration(milliseconds: 150));
    }
    expect(tester.takeException(), isNull);
    expect(find.text('Отозвать везде'), findsOneWidget);
    expect(find.text('доступ уже выдан'), findsOneWidget);
    expect(find.textContaining('через «Forge»'), findsOneWidget, reason: 'промежуточный хост подписан');
    await shot(tester, 'people-access');
    // Выдать на «Сайт · прод»: включить и нажать «Выдать и отправить».
    await tester.tap(find.byType(Sw).first);
    await tester.pump(const Duration(milliseconds: 200));
    await shot(tester, 'people-access-picked');
    await tester.tap(find.text('Выдать и отправить'));
    for (var i = 0; i < 4; i++) {
      await tester.pump(const Duration(milliseconds: 150));
    }
    expect(m.granted.single, ['p-2', 'Сайт · прод', 'w1', 'ivan']);
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.binding.setSurfaceSize(null);
  });
}
