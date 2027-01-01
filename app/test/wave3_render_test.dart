// Волна 3 картинкой: рельс с «Секретами» наверху, «Доступы» по людям,
// папки в «Секретах» и в форме записи — в узком (380×620) и широком
// (1180×820) окне, на выдуманных данных.
//
// Служба здесь ПОДДЕЛЬНАЯ (_FakeClient): реестр доступов отдаём сами, всё
// остальное — «нет связи». К живой службе тест не ходит.
//
// Без флага тест проверяет только переполнение «Доступов» и фильтра
// папок. `XFLOAT_WAVE3=<папка> flutter test test/wave3_render_test.dart`
// кладёт PNG в эту папку и заодно снимает рельс и шторки формы (они в
// общем прогоне не нужны и долго гасят таймеры).
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/daemon/client.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/access_pane.dart';
import 'package:xfloat/screens/record_form.dart';
import 'package:xfloat/screens/shell.dart';
import 'package:xfloat/screens/vault_pane.dart';
import 'package:xfloat/theme.dart';

const _portal = 'Claude Code · OpsPortal';
const _home = 'Claude Code · Project';

int _now() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

Map<String, dynamic> _registry() {
  final now = _now();
  return {
    'ok': true,
    'grants': [
      {
        'agent': _portal, 'who': _portal, 'active': true, 'until': now + 3 * 3600,
        'scope': {'kind': 'tags', 'values': ['Проекты/Сервисы', 'Проекты/Demo/Прод']},
        'reveal': false, 'edit': true, 'crit': true,
        'tg': ['Портал · дежурные'], 'mail': ['ops@ops.example/INBOX'],
      },
    ],
    'history': [
      {'ts': now - 600, 'ev': 'ai_grant', 'agent': _portal, 'ok': true, 'who': 'app', 'client': 'app',
          'detail': '240 мин; теги: Проекты/Сервисы; правка; одно касание'},
      {'ts': now - 700, 'ev': 'ai_request', 'agent': _portal, 'ok': true, 'who': 'ai',
          'client': 'ai:$_portal', 'detail': 'выкатка портала'},
      {'ts': now - 26 * 3600, 'ev': 'ai_grant', 'agent': _home, 'ok': true, 'who': 'app', 'client': 'app',
          'detail': '60 мин; теги: Дом; правка'},
      {'ts': now - 27 * 3600, 'ev': 'ai_request', 'agent': _home, 'ok': true, 'who': 'ai',
          'client': 'ai:$_home', 'detail': 'настроить NAS'},
    ],
    'ssh_keys': [
      {'ts': now - 300, 'ev': 'key_grant', 'target': 'deploy@10.0.0.211', 'agent': _portal, 'ok': true},
      {'ts': now - 320, 'ev': 'key_grant', 'target': 'root@portal-db', 'agent': _portal, 'ok': true},
    ],
    'roles': {_portal: 'DevOps портала'},
  };
}

class _FakeClient extends DaemonClient {
  @override
  Future<Map<String, dynamic>> ask(Map<String, dynamic> req,
      {Duration patience = const Duration(seconds: 3)}) async {
    if (req['action'] == 'access_registry') return _registry();
    return {'ok': false, 'error': 'offline'};
  }
}

class _M extends AppModel {
  @override
  DaemonClient get client => _fake;
  final DaemonClient _fake = _FakeClient();
  _M(List<VaultRecord> r) {
    status = const DaemonStatus(Gate.unlocked, records: 6, serial: '12345678', fw: '5.4.3', proof: 'touch');
    records = r;
  }
}

List<VaultRecord> _records() => const [
      VaultRecord('Портал — прод', 'srv', 'crit', 'deploy', 'Проекты/Сервисы', ['pass', 'ssh'], 'portal.example'),
      VaultRecord('Портал — стейдж', 'srv', 'norm', 'deploy', 'Проекты/Сервисы', ['pass'], 'stage.portal.example'),
      VaultRecord('Demo API', 'srv', 'crit', 'api', 'Проекты/Demo/Прод', ['token'], 'api.demo.example'),
      VaultRecord('NAS', 'srv', 'norm', 'admin', 'Дом', ['pass', 'ssh'], 'nas.local'),
      VaultRecord('Роутер', 'net', 'norm', 'admin', 'Дом', ['pass'], '10.0.0.1'),
      VaultRecord('Почта', 'mail', 'crit', 'me@example.org', null, ['pass'], 'https://mail.example.org'),
    ];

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
  final out = Platform.environment['XFLOAT_WAVE3'] ?? '';
  final shots = out.isNotEmpty;
  final key = GlobalKey();
  final settings = AppSettings()
    ..people = {
      _portal: {'role': 'DevOps портала'},
    };

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    await _fonts();
    if (shots) Directory(out).createSync(recursive: true);
  });

  Future<void> shot(WidgetTester tester, String name) async {
    if (!shots) return;
    final b = key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    await tester.runAsync(() async {
      final img = await b.toImage(pixelRatio: 2);
      final png = await img.toByteData(format: ui.ImageByteFormat.png);
      File('$out/$name.png').writeAsBytesSync(png!.buffer.asUint8List());
      img.dispose();
    });
  }

  Future<void> mount(WidgetTester tester, Widget child, bool compact) async {
    await tester.binding.setSurfaceSize(compact ? const Size(380, 620) : const Size(1180, 820));
    await tester.pumpWidget(MaterialApp(
      theme: ThemeData(extensions: [settings.tk], scaffoldBackgroundColor: settings.tk.ground),
      builder: (context, c) => RepaintBoundary(key: key, child: c!),
      home: Scaffold(backgroundColor: settings.tk.ground, body: child),
    ));
    await tester.pump(const Duration(milliseconds: 350));
  }

  Future<void> unmount(WidgetTester tester) async {
    await tester.pumpWidget(const SizedBox.shrink());
    for (var i = 0; i < 4; i++) {
      await tester.pump(const Duration(seconds: 10));
    }
  }

  String sz(bool c) => c ? '380x620' : '1180x820';

  for (final compact in [true, false]) {
    testWidgets('Доступы по людям — ${sz(compact)}', (tester) async {
      final model = _M(_records());
      await mount(tester, AccessPane(model: model, settings: settings, compact: compact), compact);
      await tester.pump(const Duration(milliseconds: 100));
      expect(tester.takeException(), isNull, reason: 'Доступы вылезли за край');
      expect(find.textContaining('DevOps портала'), findsOneWidget);
      expect(find.text('истёк'), findsOneWidget);
      await shot(tester, 'access-${sz(compact)}');
      await unmount(tester);
    });

    testWidgets('Папки в Секретах — ${sz(compact)}', (tester) async {
      final model = _M(_records());
      await mount(tester, VaultPane(model: model, settings: settings, compact: compact), compact);
      expect(tester.takeException(), isNull);
      await shot(tester, 'vault-root-${sz(compact)}');
      expect(find.text('Внутри:'), findsNothing);
      await tester.tap(find.text('Все папки'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 350));
      expect(tester.takeException(), isNull, reason: 'меню папок вылезло за край');
      for (final name in ['Проекты', 'Сервисы', 'Demo', 'Прод', 'Дом']) {
        expect(find.text(name), findsOneWidget, reason: 'в дереве нет папки «$name»');
      }
      await shot(tester, 'vault-folders-menu-${sz(compact)}');
      await tester.tap(find.text('Проекты'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 350));
      expect(tester.takeException(), isNull, reason: 'фильтр папок вылез за край');
      // Кнопка названа открытой папкой, в списке — только её записи.
      expect(find.text('Все папки'), findsNothing);
      expect(find.text('Проекты'), findsOneWidget);
      expect(find.text('Портал — прод'), findsOneWidget);
      expect(find.text('Demo API'), findsOneWidget, reason: 'вложенная папка входит в открытую');
      expect(find.text('NAS'), findsNothing, reason: 'запись из другой папки ушла из списка');
      await shot(tester, 'vault-projects-${sz(compact)}');
      await unmount(tester);
    });

    testWidgets('Рельс: Секреты отдельным блоком — ${sz(compact)}', (tester) async {
      final model = _M(_records());
      await mount(tester, Shell(model: model, settings: settings), compact);
      await shot(tester, 'shell-${sz(compact)}');
      await unmount(tester);
    }, skip: !shots);

    testWidgets('Форма: папка и выбор деревом — ${sz(compact)}', (tester) async {
      final model = _M(_records());
      final rec = model.records.first;
      await mount(tester, Builder(builder: (context) {
        WidgetsBinding.instance.addPostFrameCallback(
            (_) => openRecordForm(context, model, edit: rec, open: 'place'));
        return const SizedBox.shrink();
      }), compact);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      expect(tester.takeException(), isNull);
      await tester.ensureVisible(find.text('ПАПКА'));
      await tester.pump();
      await shot(tester, 'form-folder-${sz(compact)}');
      await tester.tap(find.text('Выбрать'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      // Раскрыть Demo — видно третий уровень.
      await tester.tap(find.text('Demo'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));
      expect(tester.takeException(), isNull, reason: 'выбор папки вылез за край');
      await shot(tester, 'folder-picker-${sz(compact)}');
      await tester.tap(find.text('Новая папка'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await shot(tester, 'folder-new-${sz(compact)}');
      await unmount(tester);
    }, skip: !shots);
  }
}
