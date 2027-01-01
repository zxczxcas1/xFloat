import 'dart:io';
import 'dart:ui' as dui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/daemon/agent_bin.dart';
import 'package:xfloat/daemon/client.dart';
import 'package:xfloat/i18n.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/keys_pane.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/widgets/rail.dart';
import 'package:xfloat/widgets/ui.dart';

class _M extends AppModel {
  _M({bool recovery = true}) {
    status = DaemonStatus(Gate.unlocked,
        records: 20, serial: '12345678', fw: '5.7.1', proof: 'touch', recovery: recovery);
  }
}

/// Рабочий ключ и сведённый резервный — как на макете.
Map<String, dynamic> _two({bool stale = false}) => {
      'ok': true,
      'cards': [
        {
          // Счётчик попыток у рабочего ключа служба не отдаёт нарочно:
          // запрос сбросил бы проверку PIN на открытой сессии.
          'serial': '12345678', 'fw': '5.7.1', 'has_vault': true, 'current': true,
          'factory': false, 'slot_vault': true, 'slot_ssh': true,
          'curve': 'P-384', 'bits': 384, 'at_ceiling': true,
        },
        {
          'serial': '87654321', 'fw': '5.7.1', 'has_vault': true, 'current': false,
          'pin_retries': 3, 'factory': false, 'slot_vault': true, 'slot_ssh': true,
          'synced': 1798362720, 'stale': stale,
          'curve': 'P-384', 'bits': 384, 'at_ceiling': true,
        },
      ],
      'tokens': [],
      'known': [
        {'serial': '87654321', 'synced': 1798362720, 'stale': stale},
      ],
      'others': [],
    };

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
  final tag = Platform.environment['XFLOAT_SHOTS_TAG'] ?? 'stalo';
  final key = GlobalKey();
  final settings = AppSettings();
  var targets = _two();
  final asked = <String>[];

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    await _fonts();
    if (shots) Directory(dir).createSync(recursive: true);
  });

  setUp(() {
    targets = _two();
    asked.clear();
    DaemonClient.fake = (req) async {
      asked.add('${req['action']}');
      return switch (req['action']) {
        'backup_targets' => targets,
        'passkeys_info' => {'ok': true, 'rk': true, 'pin_set': true},
        _ => {'ok': false, 'error': 'test'},
      };
    };
    AgentBin.fake = (args) async => const AgentRun(false, '', 'test: no agent binary');
  });

  tearDown(() {
    DaemonClient.fake = null;
    AgentBin.fake = null;
  });

  Future<void> shot(WidgetTester tester, String name) async {
    if (!shots) return;
    final b = key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    await tester.runAsync(() async {
      final img = await b.toImage(pixelRatio: 2);
      final png = await img.toByteData(format: dui.ImageByteFormat.png);
      File('$dir/$name.png').writeAsBytesSync(png!.buffer.asUint8List());
      img.dispose();
    });
  }

  /// Экран в рамке окна: сверху полоса заголовка, слева рельс. Полоса
  /// здесь пустая — заголовок окна рисует shell, не этот экран.
  Future<_M> draw(WidgetTester tester, Size size,
      {double top = 34, _M? model, bool rail = true}) async {
    final m = model ?? _M();
    await tester.binding.setSurfaceSize(size);
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final t = settings.tk;
    await tester.pumpWidget(MaterialApp(
      theme: ThemeData(extensions: [t], scaffoldBackgroundColor: t.ground),
      builder: (context, nav) => RepaintBoundary(key: key, child: nav),
      home: Scaffold(
        backgroundColor: t.ground,
        body: Column(children: [
          Container(
              height: top,
              decoration: BoxDecoration(border: Border(bottom: BorderSide(color: t.lineSoft)))),
          Expanded(
            child: Row(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              // Рельсу в низком окне тесно самому, и это не забота экрана:
              // там ставим пустую полосу той же ширины.
              if (!rail) const SizedBox(width: 56) else
              Rail(
                top: const [
                  RailItem('lock', 'a'), RailItem('plane', 'b'), RailItem('ai', 'c'),
                  RailItem('globe', 'd'), RailItem('term', 'e'),
                  RailItem('key', 'f'), RailItem('people', 'g'), RailItem('swap', 'h'),
                  RailItem('rotate', 'i'),
                ],
                bottom: const [RailItem('help', 'j'), RailItem('sliders', 'k')],
                current: 5,
                sepAfter: const {0, 2, 4},
                onPick: (_) {},
              ),
              Expanded(
                child: LayoutBuilder(
                    builder: (context, box) => KeysPane(
                        model: m, settings: settings, compact: box.maxWidth < 560)),
              ),
            ]),
          ),
        ]),
      ),
    ));
    for (var i = 0; i < 4; i++) {
      await tester.pump(const Duration(milliseconds: 150));
    }
    return m;
  }

  /// Снять экран со сцены и дать отработать таймерам ожидания службы.
  Future<void> drop(WidgetTester tester) async {
    await tester.pumpWidget(const SizedBox.shrink());
    for (var i = 0; i < 5; i++) {
      await tester.pump(const Duration(seconds: 10));
    }
    await tester.binding.setSurfaceSize(null);
  }

  /// Открылся ли мастер: у каждого своя метка затемнения.
  Finder wizard(String label) => find.byWidgetPredicate(
      (w) => w is ModalBarrier && w.semanticsLabel == label, description: 'мастер «$label»');

  /// Низ списка не уехал под прокрутку, и ни одна строка не обрезана.
  void fits(WidgetTester tester, String why) {
    final pos = tester.state<ScrollableState>(find.byType(Scrollable).first).position;
    expect(pos.maxScrollExtent, 0, reason: '$why: список не должен прокручиваться');
    final cut = tester
        .renderObjectList<RenderParagraph>(
            find.descendant(of: find.byType(KeysPane), matching: find.byType(RichText)))
        .where((p) => p.didExceedMaxLines)
        .map((p) => p.text.toPlainText())
        .toList();
    expect(cut, isEmpty, reason: '$why: текст обрезан многоточием');
  }

  const acts = ['act-backup', 'act-recovery', 'act-merge', 'act-move', 'act-enroll', 'act-lost'];

  testWidgets('снимки: узкое и широкое окно', (tester) async {
    await draw(tester, const Size(420, 760));
    expect(tester.takeException(), isNull, reason: 'узкое: что-то вылезло за край');
    await shot(tester, 'klyuchi-$tag-420');
    await drop(tester);
    await draw(tester, const Size(1180, 820));
    expect(tester.takeException(), isNull, reason: 'широкое: что-то вылезло за край');
    await shot(tester, 'klyuchi-$tag-1180');
    await drop(tester);
  });

  testWidgets('узкое окно: оба ключа и все действия видны сразу', (tester) async {
    // 34 — заголовок окна; 90 — он же вместе с нынешней полосой ключа под
    // ним. Влезать обязано и так, и так.
    for (final top in const [34.0, 90.0]) {
      await draw(tester, const Size(420, 760), top: top);
      expect(tester.takeException(), isNull);
      expect(find.text('YubiKey 12345678'), findsOneWidget);
      expect(find.text('YubiKey 87654321'), findsOneWidget);
      expect(find.text(tr('primary')), findsOneWidget);
      expect(find.text(tr('kl_backup')), findsOneWidget);
      expect(find.text(tr('keys_sub')), findsOneWidget);
      expect(find.widgetWithText(Btn, tr('pinc_btn')), findsOneWidget);
      expect(find.widgetWithText(Btn, tr('kl_update')), findsOneWidget);
      for (final k in [...acts, if (Platform.isMacOS) 'act-oslogin']) {
        final r = tester.getRect(find.byKey(ValueKey(k)));
        expect(r.bottom, lessThanOrEqualTo(760), reason: '$k ниже края окна (верх $top)');
      }
      fits(tester, 'верх $top');
      // Таблицы характеристик на первом экране больше нет.
      expect(find.byType(KvRow), findsNothing);
      // Карточки про passkey и прежних карточек с кнопками — тоже.
      expect(find.textContaining('Passkey'), findsNothing);
      expect(find.byType(InfoCard), findsNothing);
      await drop(tester);
    }
  });

  testWidgets('«Ключ потерян» — последней строкой', (tester) async {
    await draw(tester, const Size(420, 760));
    final lost = tester.getRect(find.byKey(const ValueKey('act-lost')));
    for (final k in [...acts.where((k) => k != 'act-lost'), if (Platform.isMacOS) 'act-oslogin']) {
      expect(tester.getRect(find.byKey(ValueKey(k))).bottom, lessThanOrEqualTo(lost.top),
          reason: '$k должен стоять выше «Ключ потерян»');
    }
    // Ниже неё на экране нет ничего, что можно нажать.
    for (final b in tester.widgetList<Btn>(find.byType(Btn))) {
      expect(tester.getRect(find.byWidget(b)).bottom, lessThan(lost.top));
    }
    // И она красная.
    final title = tester.widget<Text>(find.descendant(
        of: find.byKey(const ValueKey('act-lost')), matching: find.text(tr('lk_card'))));
    expect(title.style!.color, settings.tk.crit);
    await drop(tester);
  });

  testWidgets('«подробнее» раскрывает характеристики и остальные действия', (tester) async {
    await draw(tester, const Size(420, 760));
    expect(find.text(tr('fw')), findsNothing);

    // Рабочий ключ: строки «что — значение», лишних кнопок нет.
    await tester.tap(find.text('YubiKey 12345678'));
    for (var i = 0; i < 4; i++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
    expect(tester.takeException(), isNull);
    for (final k in ['fw', 'tok_codes', 'tok_tries', 'rec_count', 'tok_wrap', 'slot9d', 'slot9a',
        'tok_presence']) {
      expect(find.text(tr(k)), findsOneWidget, reason: 'у рабочего ключа пропала строка $k');
    }
    expect(find.text('P-384 · 384 ${tr('tok_bits')}'), findsOneWidget);
    expect(find.text('20'), findsOneWidget, reason: 'сколько секретов в Vault');

    // Свернули — и раскрыли резервный: там ещё и действия над ним.
    await tester.tap(find.text('YubiKey 12345678'));
    for (var i = 0; i < 4; i++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
    expect(find.text(tr('fw')), findsNothing);
    await tester.tap(find.text('YubiKey 87654321'));
    for (var i = 0; i < 4; i++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
    expect(tester.takeException(), isNull);
    for (final k in ['fw', 'tok_codes', 'tok_tries', 'rec_count', 'tok_wrap', 'slot9d', 'slot9a',
        'fr_card']) {
      expect(find.text(tr(k)), findsOneWidget, reason: 'у резервного ключа пропала строка $k');
    }
    expect(find.text('3'), findsOneWidget, reason: 'попыток PIN у резервного');
    for (final k in ['tok_make_current', 'ssb_spread', 'tok_verify', 'tok_wipe']) {
      expect(find.widgetWithText(Btn, tr(k)), findsOneWidget, reason: 'пропало действие $k');
    }
    await shot(tester, 'klyuchi-$tag-420-podrobnee');
    await drop(tester);
  });

  testWidgets('строка действия открывает то же, что прежняя кнопка', (tester) async {
    // Что должно открыться по нажатию: метка затемнения мастера.
    final opens = {
      'act-backup': 'backup',
      'act-merge': 'sync',
      'act-move': 'migrate',
      'act-enroll': 'enroll',
      'act-lost': 'lost',
    };
    for (final e in opens.entries) {
      await draw(tester, const Size(420, 760));
      expect(wizard(e.value), findsNothing);
      await tester.tap(find.byKey(ValueKey(e.key)));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      expect(wizard(e.value), findsOneWidget, reason: '${e.key} не открыл мастер «${e.value}»');
      await drop(tester);
    }

    // Резервный код: записан — проверка, не записан — мастер.
    await draw(tester, const Size(420, 760));
    expect(find.text(tr('kl_rec_on')), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('act-recovery')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(find.text(tr('rc_title')), findsOneWidget);
    expect(wizard('recovery'), findsNothing);
    await drop(tester);

    await draw(tester, const Size(420, 760), model: _M(recovery: false));
    expect(find.text(tr('kl_rec_off')), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('act-recovery')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(wizard('recovery'), findsOneWidget);
    expect(find.text(tr('rc_title')), findsNothing);
    await drop(tester);

    // Вход в систему по ключу — только на Маке.
    if (Platform.isMacOS) {
      await draw(tester, const Size(420, 760));
      await tester.tap(find.byKey(const ValueKey('act-oslogin')));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      expect(find.text(tr('oc_title')), findsOneWidget);
      await drop(tester);
    }
  });

  testWidgets('кнопка в строке ключа: смена PIN и обновление резервного', (tester) async {
    await draw(tester, const Size(420, 760));
    await tester.tap(find.widgetWithText(Btn, tr('pinc_btn')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(wizard('pin'), findsOneWidget);
    // Кнопка — не «подробнее»: характеристики от неё не раскрываются.
    expect(find.byType(KvRow), findsNothing);
    await drop(tester);

    await draw(tester, const Size(420, 760));
    await tester.tap(find.widgetWithText(Btn, tr('kl_update')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    // Тот же запрос PIN резервного, что был у «Обновить резервный ключ».
    expect(find.text(tr('fr_update')), findsOneWidget);
    expect(find.text(trs('fr_update_s', '87654321')), findsOneWidget);
    await drop(tester);
  });

  testWidgets('что требует внимания — видно в строке, а не под раскрытием', (tester) async {
    // Резерв отстал: сказано словами, кнопка сплошная.
    targets = _two(stale: true);
    await draw(tester, const Size(420, 760));
    expect(find.text(tr('kl_stale')), findsOneWidget);
    expect(tester.widget<Btn>(find.widgetWithText(Btn, tr('kl_update'))).solid, isTrue);
    fits(tester, 'резерв отстал');
    await drop(tester);

    // Резервов нет вовсе: строка так и говорит и зовёт завести первый.
    targets = {
      ..._two(),
      'cards': [(_two()['cards'] as List).first],
      'known': [],
    };
    await draw(tester, const Size(420, 760), model: _M(recovery: false));
    expect(find.text(tr('second_key')), findsOneWidget);
    expect(find.text(tr('kl_bk_more')), findsNothing);
    expect(find.text(tr('kl_bk_none')), findsOneWidget);
    expect(find.text(tr('kl_rec_off')), findsOneWidget);
    fits(tester, 'резервов нет');
    await drop(tester);
  });

  testWidgets('служба не ответила — про резервы не гадаем', (tester) async {
    targets = {'ok': false, 'error': 'test'};
    await draw(tester, const Size(420, 760));
    expect(tester.takeException(), isNull);
    expect(find.text(tr('second_key')), findsOneWidget);
    expect(find.text(tr('kl_bk_none')), findsNothing);
    // Действия доступны и без списка ключей.
    for (final k in acts) {
      expect(find.byKey(ValueKey(k)), findsOneWidget);
    }
    await drop(tester);
  });

  testWidgets('резерв не в порту, чужой считыватель и Рутокен — тоже строки', (tester) async {
    targets = {
      'ok': true,
      'cards': [(_two()['cards'] as List).first],
      'tokens': [
        {
          'serial': '3901664000', 'model': 'Rutoken ECP', 'has_vault': true, 'current': false,
          'device': 'rutoken', 'mem_free': 61440, 'mem_total': 131072,
          'curve': 'GOST-256', 'bits': 256, 'at_ceiling': true,
        },
      ],
      'known': [
        {'serial': '87654321', 'synced': 1798362720, 'stale': true},
      ],
      'others': ['ACS ACR39U'],
    };
    await draw(tester, const Size(420, 760));
    expect(tester.takeException(), isNull);
    // Длинное имя не режется: состояние уходит ниже.
    expect(find.text('Rutoken ECP 3901664000'), findsOneWidget);
    expect(find.text(tr('tok_own_chip')), findsOneWidget);
    expect(find.widgetWithText(Btn, tr('tok_make_current')), findsOneWidget);
    // Резерв, которого нет в порту: отстал — сказано в строке.
    expect(find.text('${tr('bk_title')} 87654321'), findsOneWidget);
    expect(find.text(tr('kl_away')), findsOneWidget);
    expect(find.text(tr('kl_stale')), findsOneWidget);
    // Считыватель, с которым работать не умеем, не спрятан.
    expect(find.text(tr('tok_other')), findsOneWidget);
    expect(find.text('ACS ACR39U'), findsOneWidget);
    fits(tester, 'четыре строки ключей');
    await shot(tester, 'klyuchi-$tag-420-raznye');

    // У токена под раскрытием свои строки и «Снять Vault», а не «Стереть».
    await tester.tap(find.text('Rutoken ECP 3901664000'));
    for (var i = 0; i < 4; i++) {
      await tester.pump(const Duration(milliseconds: 100));
    }
    expect(tester.takeException(), isNull);
    expect(find.text(tr('tok_pin_only')), findsOneWidget);
    expect(find.text(tr('tok_wrapkey')), findsOneWidget);
    expect(find.text(tr('tok_mem')), findsOneWidget);
    expect(find.widgetWithText(Btn, tr('tok_wipe_ours')), findsOneWidget);
    expect(find.widgetWithText(Btn, tr('tok_verify')), findsOneWidget);
    await drop(tester);
  });

  testWidgets('низкое окно: действия в один ряд, «Ключ потерян» не под прокруткой',
      (tester) async {
    // «Компактно» на экране ноутбука: 540 в ширину и около 62% высоты.
    await draw(tester, const Size(540, 540), rail: false);
    expect(tester.takeException(), isNull);
    for (final k in [...acts, if (Platform.isMacOS) 'act-oslogin']) {
      expect(tester.getRect(find.byKey(ValueKey(k))).bottom, lessThanOrEqualTo(540));
    }
    fits(tester, '540×540');
    // Пояснения ушли в подсказки, названия остались.
    expect(find.text(tr('second_key_s')), findsNothing);
    expect(find.text(tr('kl_bk_more')), findsOneWidget);
    await shot(tester, 'klyuchi-$tag-540x540');
    await drop(tester);
  });

  testWidgets('по-английски в узком окне ничего не обрезано', (tester) async {
    uiLang = 'en';
    addTearDown(() => uiLang = 'ru');
    await draw(tester, const Size(420, 760));
    expect(tester.takeException(), isNull);
    expect(find.text('What you can do'.toUpperCase()), findsOneWidget);
    fits(tester, 'en');
    await drop(tester);
    // Самые длинные строки — когда нет ни резервного ключа, ни кода.
    targets = {
      ..._two(stale: true),
      'known': [],
    };
    await draw(tester, const Size(420, 760), model: _M(recovery: false));
    expect(tester.takeException(), isNull);
    fits(tester, 'en, ничего не заведено');
    await drop(tester);
  });

  testWidgets('крупный текст и самое узкое окно: ничего не вылезает за край', (tester) async {
    uiScale = 1.3;
    addTearDown(() => uiScale = 1.0);
    for (final size in const [Size(420, 760), Size(380, 460), Size(1180, 820)]) {
      await draw(tester, size, rail: false);
      expect(tester.takeException(), isNull, reason: 'крупный текст, $size');
      await tester.tap(find.text('YubiKey 87654321'));
      for (var i = 0; i < 4; i++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      expect(tester.takeException(), isNull, reason: 'крупный текст, раскрыто, $size');
      await drop(tester);
    }
  });

  testWidgets('между «низким» и «высоким» окном нет высоты, где список прокручивается',
      (tester) async {
    // Переход от строк в один ряд к строкам с пояснением — по высоте.
    // Ошибись порог на десяток пикселей, и появится полоса высот, где
    // пояснения уже показаны, а «Ключ потерян» ещё не влез.
    for (var h = 480.0; h <= 760; h += 10) {
      await draw(tester, Size(420, h), rail: false);
      expect(tester.takeException(), isNull, reason: 'высота $h');
      fits(tester, 'высота $h');
      await drop(tester);
    }
  });
}
