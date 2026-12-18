import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/detector.dart';
import 'package:xfloat/widgets/ui.dart';

Widget _scene(Widget child) => MaterialApp(
      theme: ThemeData(extensions: [themes.first.tk]),
      home: Scaffold(body: Center(child: child)),
    );

/// Имена значков, показанных на сцене.
List<String> _icons(WidgetTester t) =>
    t.widgetList<Ic>(find.byType(Ic)).map((e) => e.name).toList();

void main() {
  testWidgets('без ожидания сцена не зовёт никуда', (t) async {
    await t.pumpWidget(_scene(const Detector(found: true)));
    await t.pump(const Duration(milliseconds: 100));
    expect(_icons(t), isNot(contains('touch')));
    expect(_icons(t), isNot(contains('clock')));
    expect(_icons(t), isNot(contains('mail')));
  });

  testWidgets('ждём касания — на сцене площадка', (t) async {
    await t.pumpWidget(_scene(const Detector(found: true, awaiting: 'touch')));
    await t.pump(const Duration(milliseconds: 100));
    expect(_icons(t), contains('touch'));
  });

  testWidgets('ждём код — часы, а не площадка', (t) async {
    await t.pumpWidget(_scene(const Detector(found: true, awaiting: 'code')));
    await t.pump(const Duration(milliseconds: 100));
    expect(_icons(t), contains('clock'));
    // У Рутокена площадки нет вовсе — звать пальцем нельзя.
    expect(_icons(t), isNot(contains('touch')));
  });

  testWidgets('ждём чат — письмо, а не площадка', (t) async {
    await t.pumpWidget(_scene(const Detector(found: true, awaiting: 'channel')));
    await t.pump(const Duration(milliseconds: 100));
    expect(_icons(t), contains('mail'));
    expect(_icons(t), isNot(contains('touch')));
  });
}
