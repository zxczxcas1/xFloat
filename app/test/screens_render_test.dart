// Обход всех панелей: рисуем каждую в самом узком и в широком виде и
// требуем, чтобы ни одна строка не вылезла за край.
//
// Зачем. Правка размеров текста трогает четыреста мест разом, и тесты на
// ступени ловят число, но не съехавшую строку. Flutter сам сообщает о
// переполнении («RenderFlex overflowed») — здесь мы это сообщение просто
// не прощаем.
//
// Заодно обход умеет ВЫГРУЖАТЬ снимки: `XFLOAT_SHOTS=1 flutter test
// test/screens_render_test.dart` кладёт PNG в build/screens/. Ключ, служба
// и Vault для этого не нужны — панели рисуются на выдуманном волте.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/help_pane.dart';
import 'package:xfloat/screens/keys_pane.dart';
import 'package:xfloat/screens/rotation_pane.dart';
import 'package:xfloat/screens/servers_pane.dart';
import 'package:xfloat/screens/set_pane.dart';
import 'package:xfloat/screens/vault_pane.dart';
import 'package:xfloat/screens/playbooks_pane.dart';
import 'package:xfloat/screens/work_pane.dart';
import 'package:xfloat/theme.dart';

/// Выдуманный волт: имена и адреса разной длины, оба уровня, служебная
/// запись, 2FA и файл-секрет — чтобы обход задел все ветки разметки.
List<VaultRecord> _records() => const [
      VaultRecord('🖥️ Proxmox — Main', 'srv', 'crit', 'root', 'acme',
          ['pass', 'ssh'], 'https://panel.acme.example:8006', 'гипервизор', '',
          1756000000, false, false, 0, false, true),
      VaultRecord('📮 Почта — owner', 'mail', 'crit', 'owner@acme.example',
          'работа', ['pass'], 'https://mail3.acme.example/owa/auth/logon.aspx',
          '', 'запасной адрес — в договоре', 1750000000),
      VaultRecord('🌐 Очень длинное имя записи, какое человек и пишет',
          'net', 'norm', 'admin', 'дом', ['pass'], '10.0.0.1', 'роутер'),
      VaultRecord('💾 NAS', 'srv', 'norm', 'anna', 'дом', ['pass', 'ssh'],
          'nas.local'),
      VaultRecord('claude-oauth', 'srv', 'crit', '', 'code', ['token'], '',
          'токен Claude Code', '', 1756100000, false, false, 0, true),
    ];

class _M extends AppModel {
  _M(DaemonStatus s, List<VaultRecord> r) {
    status = s;
    records = r;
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
  final key = GlobalKey();

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    await _fonts();
    if (shots) Directory('build/screens').createSync(recursive: true);
  });

  final settings = AppSettings();
  final model = _M(
      const DaemonStatus(Gate.unlocked,
          records: 115, serial: '12345678', fw: '5.4.3', proof: 'touch'),
      _records());

  /// Снимок — ТОЛЬКО через runAsync: кодирование PNG идёт на растровом
  /// потоке, а внутри поддельного времени проверки его future не
  /// завершается никогда, и обход встаёт намертво.
  Future<void> shot(WidgetTester tester, String name) async {
    if (!shots) return;
    final b = key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    await tester.runAsync(() async {
      final img = await b.toImage();
      final png = await img.toByteData(format: ui.ImageByteFormat.png);
      File('build/screens/$name.png').writeAsBytesSync(png!.buffer.asUint8List());
      img.dispose();
    });
  }

  /// Одна панель в одном виде: нарисовать, потребовать отсутствия
  /// переполнения, при просьбе — снять.
  Future<void> pane(WidgetTester tester, String name, Widget child,
      {required bool compact}) async {
    final size = compact ? const Size(380, 620) : const Size(1180, 820);
    await tester.binding.setSurfaceSize(size);
    await tester.pumpWidget(MaterialApp(
      theme: ThemeData(
        extensions: [settings.tk],
        scaffoldBackgroundColor: settings.tk.ground,
      ),
      home: RepaintBoundary(
        key: key,
        child: Scaffold(backgroundColor: settings.tk.ground, body: child),
      ),
    ));
    // pumpAndSettle здесь не годится: фон и ключ анимируются вечно.
    await tester.pump(const Duration(milliseconds: 350));
    expect(tester.takeException(), isNull,
        reason: '$name (${compact ? 'узкий' : 'широкий'}) — что-то вылезло за край');
    await shot(tester, '$name-${compact ? 'narrow' : 'wide'}');
    // Снимаем панель со сцены: её таймеры (пульс, фон, отсчёты) живут,
    // пока она смонтирована, а тестовая среда не прощает висящих
    // таймеров в конце проверки.
    await tester.pumpWidget(const SizedBox.shrink());
    // Панели спрашивают службу прямо при построении (готовность, политика,
    // цели резерва), и каждый такой запрос оставляет за собой таймер
    // ожидания — прокручиваем время, чтобы он отработал.
    //
    // Крутим с запасом: у «готовности» терпение 20 секунд (сперва сокет
    // на 10, затем бинарь на 20), и прежних 5+5 не хватало — проверка
    // настроек падала «A Timer is still pending» на каждом прогоне.
    // Заодно оговорка: служба на машине разработчика ЗАПУЩЕНА, и запрос
    // уходит в неё по-настоящему — рассчитывать на то, что соединения не
    // будет, нельзя.
    for (var i = 0; i < 5; i++) {
      await tester.pump(const Duration(seconds: 10));
    }
  }

  final panes = <String, Widget Function(bool)>{
    'vault': (c) => VaultPane(model: model, settings: settings, compact: c),
    'keys': (c) => KeysPane(model: model, settings: settings, compact: c),
    'rotation': (c) => RotationPane(model: model, compact: c),
    'servers': (c) => ServersPane(model: model, settings: settings, compact: c),
    'settings': (c) => SetPane(model: model, settings: settings, compact: c),
    'work': (c) => WorkPane(model: model, settings: settings, compact: c),
    'playbooks': (c) => PlaybooksPane(model: model, settings: settings, compact: c),
    'help': (c) => HelpPane(compact: c),
  };

  for (final e in panes.entries) {
    testWidgets('${e.key}: ничего не вылезает за край', (tester) async {
      await pane(tester, e.key, e.value(true), compact: true);
      await pane(tester, e.key, e.value(false), compact: false);
      await tester.binding.setSurfaceSize(null);
    });
  }
}
