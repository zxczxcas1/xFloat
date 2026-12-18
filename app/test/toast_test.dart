import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/errors.dart';
import 'package:xfloat/i18n.dart';
import 'package:xfloat/tabs.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/ui.dart';

void main() {
  testWidgets('кнопка ошибки закрывает модалку и ведёт на вкладку', (t) async {
    int? went;
    errOpenTab = (i) => went = i;
    addTearDown(() => errOpenTab = null);

    late BuildContext ctx;
    await t.pumpWidget(MaterialApp(
      theme: ThemeData(extensions: [themes.first.tk]),
      home: Builder(builder: (c) {
        ctx = c;
        return const Scaffold(body: SizedBox.expand());
      }),
    ));

    // Открываем модалку — как это делает мастер рабочего места.
    showDialog<void>(
      context: ctx,
      builder: (_) => const Dialog(child: Text('мастер')),
    );
    await t.pumpAndSettle();
    expect(find.text('мастер'), findsOneWidget);

    // Ошибка с адресом: у неё есть куда идти, значит есть и кнопка.
    toast(ctx, tr('e_no_ssh'));
    await t.pump();
    await t.pump(const Duration(milliseconds: 450));
    expect(find.text(tr('open')), findsOneWidget);

    await t.tap(find.text(tr('open')));
    await t.pumpAndSettle();

    // Модалки больше нет — человек видит то, куда его позвали.
    expect(find.text('мастер'), findsNothing);
    expect(went, Tabs.set);

    // Всплывашка сама гаснет по таймеру; дождёмся, иначе тест уйдёт с
    // незакрытым таймером и упадёт не на том, что проверяет.
    await t.pump(const Duration(seconds: 8));
  });
}
