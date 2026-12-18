// Волна 5A: сроки смены паролей и «где используется» — карточка, форма,
// фильтры «Пора сменить» в Секретах и в Смене паролей. Данные выдуманы,
// служба не нужна: модель отдаёт записи сама.
//
// Снимки: `XFLOAT_SHOTS=1 XFLOAT_SHOTS_DIR=<папка> flutter test
// test/wave5a_render_test.dart` — иначе в build/screens/.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/record_form.dart';
import 'package:xfloat/screens/rotation_pane.dart';
import 'package:xfloat/screens/vault_pane.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/kit.dart';

const _day = 86400;

List<VaultRecord> _records() {
  final now = nowSecs();
  return [
    VaultRecord('Портал — прод', 'srv', 'norm', 'root', 'Работа/Demo/Прод', const ['pass', 'ssh'],
        'portal.example.com', 'Nginx + портал', '', now - 400 * _day, false, false, 0, false, false, false, [
      Access('a1', 'ssh', 'root', 'crit', const ['ssh', 'pass', 'admin'],
          changed: now - 400 * _day, changeBy: now - 3 * _day, dueAt: now - 3 * _day, isSet: true,
          usedIn: const ['.env портала /srv/portal/.env', 'служба postgres на 10.0.0.50']),
      Access('a2', 'web', 'admin', 'norm', const ['pass'],
          changed: now - 20 * _day, rotateDays: 90, dueAt: now + 70 * _day, isSet: true, label: 'панель'),
    ], 'a1'),
    VaultRecord('Почта отдела', 'mail', 'norm', 'otdel@example.com', 'Работа', const ['pass'],
        'mail.example.com', '', '', now - 30 * _day, false, false, 0, false, false, false, [
      Access('b1', 'web', 'otdel@example.com', 'norm', const ['pass'],
          changed: now - 30 * _day, changeBy: now + 10 * _day, dueAt: now + 10 * _day, isSet: true),
    ], 'b1'),
    VaultRecord('NAS — дом', 'srv', 'norm', 'admin', 'Дом', const ['pass', 'ssh'], 'nas.local', '', '',
        now - 5 * _day, false, false, 0, false, false, false, [
      Access('c1', 'ssh', 'admin', 'norm', const ['ssh', 'pass'], changed: now - 5 * _day, isSet: true),
    ], 'c1'),
    const VaultRecord('Роутер', 'net', 'norm', 'admin', 'Дом', ['pass'], '10.0.0.1', 'роутер'),
  ];
}

class _M extends AppModel {
  _M() {
    status = const DaemonStatus(Gate.unlocked, records: 4, serial: '12345678', fw: '5.7.1', proof: 'touch');
    records = _records();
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
      final img = await b.toImage(pixelRatio: 2);
      final png = await img.toByteData(format: ui.ImageByteFormat.png);
      File('$dir/$name.png').writeAsBytesSync(png!.buffer.asUint8List());
      img.dispose();
    });
  }

  Future<void> mount(WidgetTester tester, Widget child, Size size) async {
    await tester.binding.setSurfaceSize(size);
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
    await tester.binding.setSurfaceSize(null);
  }

  test('сроки: ближайший и «пора сменить»', () {
    final r = _records();
    expect(r[0].dueSoon, isTrue, reason: 'срок прошёл');
    expect(r[0].creds.first.overdue, isTrue);
    expect(r[1].dueSoon, isTrue, reason: 'срок через 10 дней — в пределах $kDueSoonDays');
    expect(r[2].dueSoon, isFalse);
    expect(r[3].dueSoon, isFalse, reason: 'плоской записи сроки не ставятся');
    expect(r[0].dueAt, r[0].creds.first.dueAt);
    final a = Access.from({'id': 'x', 'change_by': 5, 'rotate_days': 90, 'due_at': 5, 'used_in': ['a', 'b']});
    expect((a.changeBy, a.rotateDays, a.dueAt), (5, 90, 5));
    expect(a.usedIn, ['a', 'b']);
    expect(Access.from({'id': 'y'}).usedIn, isEmpty, reason: 'старая служба — без полей');
  });

  for (final (name, size, compact) in const [
    ('380x620', Size(380, 620), true),
    ('1180x820', Size(1180, 820), false),
  ]) {
    testWidgets('Секреты: фильтр «Пора сменить» и сроки в карточке — $name', (tester) async {
      final model = _M();
      openCard.value = null; // общий на всё окно — сбросить с прошлого прогона
      await mount(tester, VaultPane(model: model, settings: settings, compact: compact), size);
      expect(tester.takeException(), isNull);
      expect(find.text('Пора сменить 2'), findsOneWidget);
      await shot(tester, 'vault-filters-$name');
      await tester.tap(find.text('Пора сменить 2'));
      await tester.pump(const Duration(milliseconds: 350));
      expect(find.text('NAS — дом'), findsNothing, reason: 'без срока — не в фильтре');
      expect(find.text('Портал — прод'), findsOneWidget);
      await tester.tap(find.text('Портал — прод'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 600));
      expect(tester.takeException(), isNull, reason: 'карточка со сроками вылезла за край');
      final used = find.textContaining('Используется:');
      expect(used, findsOneWidget);
      // Строку «Используется» — к низу экрана: над ней видны оба входа.
      await tester.runAsync(() => Scrollable.ensureVisible(tester.element(used), alignment: .85));
      await tester.pump(const Duration(milliseconds: 100));
      await shot(tester, 'card-life-$name');
      await unmount(tester);
    });

    testWidgets('Форма: срок смены и где используется — $name', (tester) async {
      final model = _M();
      final rec = model.records.first;
      await mount(tester, Builder(builder: (context) {
        WidgetsBinding.instance.addPostFrameCallback(
            (_) => openRecordForm(context, model, edit: rec, open: 'life'));
        return const SizedBox.shrink();
      }), size);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      expect(tester.takeException(), isNull, reason: 'форма со сроками вылезла за край');
      expect(find.text('Сменить до'), findsNWidgets(2), reason: 'по строке на каждый вход');
      await tester.ensureVisible(find.text('Смена пароля'));
      await tester.pump();
      await shot(tester, 'form-life-$name');
      // Срок первого входа — «через 90 дней» из списка.
      await tester.tap(find.text(dmy(rec.creds.first.changeBy)));
      await tester.pump(const Duration(milliseconds: 300));
      await shot(tester, 'form-life-due-menu-$name');
      await tester.tap(find.widgetWithText(MenuItemButton, 'через 90 дней'));
      for (var i = 0; i < 4; i++) {
        await tester.pump(const Duration(milliseconds: 150));
      }
      expect(tester.takeException(), isNull);
      expect(find.text(dmy(dueIn(90))), findsOneWidget, reason: 'срок пересчитан от сегодня');
      await unmount(tester);
    });

    testWidgets('Смена паролей: «Пора сменить» — $name', (tester) async {
      final model = _M();
      await mount(tester, RotationPane(model: model, compact: compact), size);
      expect(tester.takeException(), isNull);
      await shot(tester, 'rotation-$name');
      await tester.tap(find.text('Пора сменить 2'));
      await tester.pump(const Duration(milliseconds: 350));
      expect(find.text('NAS — дом'), findsNothing);
      expect(find.textContaining('сменить до'), findsNWidgets(2));
      await shot(tester, 'rotation-due-$name');
      await unmount(tester);
    });
  }
}
