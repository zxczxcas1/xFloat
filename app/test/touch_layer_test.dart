import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/key_art.dart';
import 'package:xfloat/widgets/key_stage.dart';
import 'package:xfloat/widgets/pin_pad.dart';
import 'package:xfloat/widgets/touch_layer.dart';
import 'package:xfloat/widgets/ui.dart';

/// Модель без службы: сцене нужны только флаги ожидания, а звать
/// слушателей снаружи ChangeNotifier не даёт.
class _M extends AppModel {
  /// По умолчанию Vault открыт: сцена нужна ВНУТРИ программы, а на
  /// воротах у ожидания своя, и наша там не поднимается вовсе.
  _M() {
    status = const DaemonStatus(Gate.unlocked, proof: 'touch');
  }

  void wait(String why, String what, int seconds) {
    awaitingTouch = true;
    touchHidden = false;
    touchWhy = why;
    touchWhat = what;
    touchSeconds = seconds;
    touchUntil = DateTime.now().add(Duration(seconds: seconds));
    notifyListeners();
  }

  void be(DaemonStatus s) {
    status = s;
    notifyListeners();
  }

  void done() {
    awaitingTouch = false;
    notifyListeners();
  }
}

Widget _app(_M m, GlobalKey<NavigatorState> nav) => MaterialApp(
      navigatorKey: nav,
      theme: ThemeData(extensions: [themes.first.tk]),
      home: Scaffold(
        body: Stack(children: [
          const Center(child: Text('содержимое окна')),
          TouchLayer(model: m),
        ]),
      ),
    );

void main() {
  testWidgets('сцены нет, пока железка никого не ждёт', (tester) async {
    final m = _M();
    await tester.pumpWidget(_app(m, GlobalKey<NavigatorState>()));
    expect(find.byType(TouchScene), findsNothing);
  });

  testWidgets('сцену видно ПОВЕРХ открытой шторки', (tester) async {
    final m = _M();
    final nav = GlobalKey<NavigatorState>();
    await tester.pumpWidget(_app(m, nav));

    // Шторка правки: её затемнение и прятало чип в шапке.
    var tapped = false;
    showDialog<void>(
      context: nav.currentContext!,
      builder: (_) => Center(
        child: TextButton(
            onPressed: () => tapped = true, child: const Text('Сохранить')),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Сохранить'), findsOneWidget);

    m.wait('Сохранить в Vault', 'mail3.acme.example', 30);
    await tester.pump();
    await tester.pump();

    // Сцена на экране, и на ней написано ЗАЧЕМ ждут.
    expect(find.byType(TouchScene), findsOneWidget);
    expect(find.text('Сохранить в Vault'), findsOneWidget);
    expect(find.text('mail3.acme.example'), findsOneWidget);

    // Поверх — значит поверх: нажатие в шторку до неё не доходит.
    await tester.tap(find.text('Сохранить'), warnIfMissed: false);
    await tester.pump();
    expect(tapped, isFalse, reason: 'сцена обязана глушить нажатия в шторку');

    m.done();
    await tester.pump();
    // Сцена уходит плавно — гаснет за четверть секунды.
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.byType(TouchScene), findsNothing);
  });

  testWidgets('«Свернуть» убирает сцену, ожидание остаётся', (tester) async {
    final m = _M();
    await tester.pumpWidget(_app(m, GlobalKey<NavigatorState>()));
    m.wait('Показать секрет', 'nas.local', 20);
    await tester.pump();
    await tester.pump();
    expect(find.byType(TouchScene), findsOneWidget);

    await tester.tap(find.text('Свернуть'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.byType(TouchScene), findsNothing);
    // Сцену свернули, но железка всё ещё ждёт — иначе шапке нечего было
    // бы показывать пульсом.
    expect(m.awaitingTouch, isTrue);
    expect(m.touchHidden, isTrue);
  });

  testWidgets('на воротах сцену не поднимаем — там своя', (tester) async {
    final m = _M();
    await tester.pumpWidget(_app(m, GlobalKey<NavigatorState>()));
    // Ворота: Vault ещё заперт, и у них СВОЯ сцена с тем же ключом и
    // теми же словами. Наложение давало два ключа друг поверх друга.
    m.be(const DaemonStatus(Gate.locked, proof: 'touch'));
    m.wait('Обратиться к ключу', '', 30);
    await tester.pump();
    await tester.pump();
    expect(find.byType(TouchScene), findsNothing);

    // Волт открылся — сцена снова нужна: внутри программы своей нет.
    m.be(const DaemonStatus(Gate.unlocked, proof: 'touch'));
    await tester.pump();
    await tester.pump();
    expect(find.byType(TouchScene), findsOneWidget);
  });

  testWidgets('Рутокену — свой рисунок и свои слова', (tester) async {
    final m = _M();
    await tester.pumpWidget(_app(m, GlobalKey<NavigatorState>()));
    // Токен без второго фактора: от человека сейчас ничего не нужно.
    m.be(const DaemonStatus(Gate.unlocked,
        device: 'rutoken', touch: false, proof: ''));
    m.wait('Сохранить в Vault', 'nas.local', 30);
    await tester.pump();
    await tester.pump();

    expect(find.text('Рутокен работает'), findsOneWidget);
    // Площадку касания токену не рисуем и пальцем его не зовём: её у
    // него нет вовсе.
    final icons = tester.widgetList<Ic>(find.byType(Ic)).map((e) => e.name);
    expect(icons.contains('touch'), isFalse);
    expect(
        tester
            .widgetList<KeyArt>(find.byType(KeyArt))
            .every((k) => k.device == 'rutoken'),
        isTrue);
  });

  testWidgets('ключу с площадкой — зовём палец', (tester) async {
    final m = _M();
    await tester.pumpWidget(_app(m, GlobalKey<NavigatorState>()));
    m.be(const DaemonStatus(Gate.unlocked, proof: 'touch'));
    m.wait('Показать секрет', 'panel.lab.example', 20);
    await tester.pump();
    await tester.pump();

    expect(find.text('Коснитесь ключа'), findsOneWidget);
    final icons = tester.widgetList<Ic>(find.byType(Ic)).map((e) => e.name);
    expect(icons.contains('touch'), isTrue);
  });

  testWidgets('PIN и касание — один экран: сначала пад, потом ключ на том же месте',
      (tester) async {
    final m = _M();
    await tester.pumpWidget(_app(m, GlobalKey<NavigatorState>()));
    m.wait('Показать секрет', 'nas.local', 20);
    final got = KeyStage.instance.ask('Критичная запись', 'Введите PIN');
    await tester.pump();
    await tester.pump();
    expect(find.byType(TouchScene), findsOneWidget);
    expect(find.byType(PinPad), findsOneWidget);
    expect(find.text('Коснитесь ключа'), findsNothing);

    for (final d in [1, 2, 3, 4, 5, 6]) {
      await tester.tap(find.text('$d'));
      await tester.pump();
    }
    expect(await got, [1, 2, 3, 4, 5, 6]);
    await tester.pump(const Duration(milliseconds: 500));
    // Пад ушёл, на его месте — касание, сцена та же.
    expect(find.byType(PinPad), findsNothing);
    expect(find.text('Коснитесь ключа'), findsOneWidget);
    expect(find.byType(TouchScene), findsOneWidget);
    m.done();
    await tester.pump(const Duration(seconds: 2));
    await tester.pump(const Duration(milliseconds: 300));
  });
}
