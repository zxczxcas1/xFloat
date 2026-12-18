import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/ui.dart';

Widget _scene(Widget child) => MaterialApp(
      theme: ThemeData(extensions: [themes.first.tk]),
      home: Scaffold(body: Center(child: child)),
    );

void main() {
  testWidgets('выключенная кнопка приглушена, рабочая — нет', (t) async {
    await t.pumpWidget(_scene(const Btn('нельзя', onTap: null)));
    await t.pump();
    final off = t.widgetList<Opacity>(find.byType(Opacity)).toList();
    expect(off.any((o) => o.opacity < 1), isTrue,
        reason: 'кнопка без действия рисуется как обычная');

    await t.pumpWidget(_scene(Btn('можно', onTap: () {})));
    await t.pump();
    final on = t.widgetList<Opacity>(find.byType(Opacity)).toList();
    expect(on.any((o) => o.opacity < 1), isFalse,
        reason: 'рабочая кнопка приглушена');
  });

  testWidgets('выключенная кнопка не показывает курсор-руку', (t) async {
    await t.pumpWidget(_scene(const Btn('нельзя', onTap: null)));
    await t.pump();
    final r = t.widget<MouseRegion>(find.descendant(
        of: find.byType(Btn), matching: find.byType(MouseRegion)).first);
    expect(r.cursor, SystemMouseCursors.basic,
        reason: 'курсор обещает нажатие там, где его не будет');
  });
}
