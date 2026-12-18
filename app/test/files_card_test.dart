import 'package:flutter/gestures.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/i18n.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/vault_pane.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/kit.dart';

const _cat = 'web/Работа/Сервисы';

final _files = VaultRecord.from({
  'name': 'Files', 'category': _cat, 'tier': 'crit', 'username': 'files',
  'addr': r'198.51.100.30\files$', 'auth': ['pass'], 'set': true, 'primary': 'a1',
  'creds': [
    {'id': 'a1', 'kind': 'smb', 'username': 'files', 'tier': 'crit', 'auth': ['pass'], 'set': true},
    {'id': 'a2', 'kind': 'smb', 'username': 'files', 'addr': r'\\198.51.100.30\files$',
     'label': r'шара files$', 'tier': 'crit', 'auth': ['pass'], 'set': true,
     'changed': DateTime.now().millisecondsSinceEpoch ~/ 1000, 'rotate_days': 90},
  ],
});

VaultRecord _web(String name, String addr) => VaultRecord.from({
      'name': name, 'category': _cat, 'tier': 'norm', 'username': 'admin',
      'addr': addr, 'auth': ['pass'], 'set': true,
    });

class _M extends AppModel {
  _M() {
    status = const DaemonStatus(Gate.unlocked, records: 5, serial: '12345678', fw: '5.4.3', proof: 'touch');
    records = [
      _web('Alpha', 'alpha.example.net'),
      _web('Beta', 'beta.example.net'),
      _files,
      _web('Gamma', 'gamma.example.net'),
      _web('Panel', 'panel.example.net'),
    ];
  }
}

/// Настройки без записи на диск: звезда сохраняет избранное, а файл
/// настроек — боевой, рядом с Vault.
class _S extends AppSettings {
  @override
  void save() {}
}

/// Раскрыта ли карточка Files: подпись её второго входа видна только в ней.
Finder get _legalCard => find.textContaining(r'шара files$');

Future<void> _tapLegal(WidgetTester tester) async {
  // Последняя «Files» — строка списка (плитка «Избранного» стоит выше).
  await tester.tap(find.text('Files').last, warnIfMissed: false);
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 900));
}

void main() {
  setUp(() => openCard.value = null);

  Future<_S> pumpPane(WidgetTester tester, {List<String> favs = const []}) async {
    final settings = _S()..favorites.addAll(favs);
    await tester.binding.setSurfaceSize(const Size(560, 1600));
    await tester.pumpWidget(MaterialApp(
      theme: ThemeData(extensions: [settings.tk], scaffoldBackgroundColor: settings.tk.ground),
      home: Scaffold(body: VaultPane(model: _M(), settings: settings, compact: true)),
    ));
    await tester.pump(const Duration(milliseconds: 600));
    return settings;
  }

  Future<void> done(WidgetTester tester) async {
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pump(const Duration(seconds: 5));
  }

  testWidgets('карточка Files раскрывается', (tester) async {
    await pumpPane(tester, favs: ['Files']);
    await _tapLegal(tester);
    expect(tester.takeException(), isNull);
    expect(_legalCard, findsOneWidget, reason: 'нажатие не открыло карточку');
    await done(tester);
  });

  testWidgets('Files раскрывается и после того, как её отметили звездой', (tester) async {
    final settings = await pumpPane(tester);
    await _tapLegal(tester);
    expect(_legalCard, findsOneWidget);

    // Звезда видна под мышью: наводим на строку и жмём её.
    final mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
    await mouse.addPointer(location: Offset.zero);
    await mouse.moveTo(tester.getCenter(find.text('Files').last));
    await tester.pump();
    await tester.tap(find.text('☆'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 900));
    await mouse.removePointer();
    expect(settings.favorites, contains('Files'));

    // Над списком вырос раздел «Избранное». Раскрытой должна остаться
    // Files — и только она, а не сосед, доставший её состояние.
    expect(_legalCard, findsOneWidget, reason: 'раскрытость уехала к соседней строке');
    expect(find.text(tr('edit')), findsOneWidget, reason: 'раскрыта чужая карточка');

    // Свернуть и снова раскрыть — нажатие должно работать в обе стороны.
    await _tapLegal(tester);
    expect(_legalCard, findsNothing, reason: 'нажатие не свернуло карточку');
    await _tapLegal(tester);
    expect(_legalCard, findsOneWidget, reason: 'нажатие не открыло карточку');
    expect(tester.takeException(), isNull);
    await done(tester);
  });
}
