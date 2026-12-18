// Графика для промо-ролика — рисуется ТЕМ ЖЕ движком и той же темой, что
// и приложение.
//
// Почему не в редакторе: кадры ролика и кадры программы иначе разъедутся
// по шрифту, цвету и толщине линий, и глаз это ловит мгновенно — ролик
// начинает выглядеть склеенным из чужих кусков. Здесь один источник
// правды: `Tk` из theme.dart, «Golos Text» и «IBM Plex Mono» из бандла.
//
// `XFLOAT_PROMO=1 flutter test test/promo_render_test.dart` кладёт PNG
// 3840×2160 в build/promo — ровно тот размер, в котором монтаж их и
// возьмёт.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/theme.dart';
import 'package:xfloat/app_model.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/widgets/detector.dart';
import 'package:xfloat/widgets/touch_layer.dart';

Future<void> _fonts() async {
  for (final (family, path) in const [
    ('Golos Text', 'assets/fonts/GolosText.ttf'),
    ('IBM Plex Mono', 'assets/fonts/IBMPlexMono-Regular.ttf'),
  ]) {
    final loader = FontLoader(family)..addFont(rootBundle.load(path));
    await loader.load();
  }
  // Шрифт значков Material проверка не подключает сама, и зелёная
  // галочка «ключ найден» рисовалась пустым квадратом. Берём его из
  // самого SDK: путь ищем от исполняемого dart, чтобы не зависеть от
  // того, куда именно установлен Flutter на этой машине.
  for (final root in [
    Platform.environment['FLUTTER_ROOT'],
    File(Platform.resolvedExecutable).parent.parent.parent.parent.path,
  ]) {
    if (root == null) continue;
    final f = File('$root/bin/cache/artifacts/material_fonts/MaterialIcons-Regular.otf');
    if (!f.existsSync()) continue;
    final loader = FontLoader('MaterialIcons')
      ..addFont(Future.value(ByteData.sublistView(f.readAsBytesSync())));
    await loader.load();
    return;
  }
}

/// Фон ролика: тот же градиент, что в окне программы.
///
/// Material снаружи обязателен, и это не украшение: без него Flutter
/// рисует текст «отладочным» стилем — жёлтым, с двойным подчёркиванием.
/// Первый прогон так и вышел, и кадр читался как ошибка вёрстки.
Widget _bg(Tk t, Widget child) => Material(
      color: Colors.transparent,
      child: DecoratedBox(
        decoration: BoxDecoration(
          gradient: LinearGradient(
            begin: Alignment.topLeft,
            end: Alignment.bottomRight,
            colors: [t.deep, t.ground, t.deep],
            stops: const [0, .55, 1],
          ),
        ),
        child: child,
      ),
    );

/// Сцена 1 — боль. Пять строк, у каждой справа счётчик; последняя
/// красная: она про то, чего человек про себя не знает.
Widget _pain(Tk t) {
  const rows = [
    ('один пароль', '12 сервисов', false),
    ('мастер-пароль', 'на этом же ноутбуке', false),
    ('коды двухфакторки', 'там же, где пароли', false),
    ('~/.ssh/id_ed25519', 'без пароля', false),
    ('последняя смена пароля', 'неизвестно', true),
  ];
  return _bg(t, Center(
    child: SizedBox(
      width: 1380,
      child: Column(mainAxisSize: MainAxisSize.min, children: [
        for (final (left, right, bad) in rows) ...[
          Container(
            margin: const EdgeInsets.symmetric(vertical: 11),
            padding: const EdgeInsets.fromLTRB(34, 26, 34, 26),
            decoration: BoxDecoration(
              color: t.surf.withValues(alpha: .72),
              borderRadius: BorderRadius.circular(18),
              border: Border.all(
                  color: bad ? t.crit.withValues(alpha: .75) : t.lineSoft),
            ),
            child: Row(children: [
              Expanded(
                child: Text(left,
                    style: TextStyle(
                        fontFamily: left.startsWith('~') ? 'IBM Plex Mono' : 'Golos Text',
                        fontSize: 42,
                        height: 1.2,
                        color: bad ? t.crit : t.ink)),
              ),
              Text(right,
                  style: TextStyle(
                      fontFamily: 'Golos Text',
                      fontSize: 38,
                      height: 1.2,
                      color: bad ? t.crit : t.ink3)),
            ]),
          ),
        ],
      ]),
    ),
  ));
}

/// Сцена 2 — что происходит с украденным файлом. Три плитки и стрелки:
/// объяснять словами «офлайн-перебор» нельзя, а показать — можно.
Widget _steal(Tk t) {
  Widget box(String title, String sub, Color line) => Container(
        width: 380,
        padding: const EdgeInsets.fromLTRB(28, 26, 28, 26),
        decoration: BoxDecoration(
          color: t.surf.withValues(alpha: .8),
          borderRadius: BorderRadius.circular(20),
          border: Border.all(color: line, width: 2),
        ),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(title,
              style: TextStyle(
                  fontFamily: 'Golos Text', fontSize: 36, height: 1.2, color: t.ink)),
          const SizedBox(height: 10),
          Text(sub,
              style: TextStyle(
                  fontFamily: 'Golos Text', fontSize: 26, height: 1.35, color: t.ink3)),
        ]),
      );
  Widget arrow(String label) => SizedBox(
        width: 190,
        child: Column(children: [
          Text(label,
              style: TextStyle(
                  fontFamily: 'Golos Text', fontSize: 24, color: t.ink3)),
          const SizedBox(height: 8),
          Container(height: 2, color: t.line),
        ]),
      );
  return _bg(t, Center(
    child: Row(mainAxisSize: MainAxisSize.min, children: [
      box('файл хранилища', 'лежит у вас на диске', t.lineSoft),
      arrow('украли'),
      box('их компьютер', 'копия файла у них', t.lineSoft),
      arrow('подбирают'),
      box('попытки никто\nне считает', 'перебирают, пока\nне сойдётся', t.crit),
    ]),
  ));
}

/// Сцена 7 — сравнение. Врать нельзя ни в одну сторону: строки выбраны
/// так, чтобы каждую можно было проверить, открыв документацию соседей.
Widget _compare(Tk t) {
  const cols = ['xFloat', 'Bitwarden', '1Password', 'KeePassXC'];
  const rows = [
    ('Корень доверия', ['аппаратный ключ', 'мастер-пароль', 'мастер-пароль\n+ файл', 'мастер-пароль'], 0),
    ('Касание на каждую\nважную выдачу', ['да, требует железо', 'нет', 'нет', 'нет'], 0),
    ('SSH и электронная\nподпись тем же ключом', ['да', 'нет', 'нет', 'частично'], 0),
    ('Чьё облако', ['ваш git', 'их', 'их', 'ваше хранилище'], 0),
    ('Управление серверами', ['да, плейбуки', 'нет', 'нет', 'нет'], 0),
  ];
  TextStyle head = TextStyle(
      fontFamily: 'Golos Text', fontSize: 34, height: 1.2,
      fontVariations: const [FontVariation('wght', 600)], color: t.ink);
  TextStyle cell(bool ours) => TextStyle(
      fontFamily: 'Golos Text', fontSize: 30, height: 1.25,
      color: ours ? t.acc : t.ink3);
  return _bg(t, Center(
    child: SizedBox(
      width: 1700,
      child: Column(mainAxisSize: MainAxisSize.min, children: [
        Row(children: [
          const SizedBox(width: 430),
          for (var i = 0; i < cols.length; i++)
            Expanded(
              child: Text(cols[i],
                  textAlign: TextAlign.center,
                  style: head.copyWith(color: i == 0 ? t.acc : t.ink2)),
            ),
        ]),
        const SizedBox(height: 18),
        for (final (name, vals, _) in rows) ...[
          Container(
            padding: const EdgeInsets.symmetric(vertical: 22),
            decoration: BoxDecoration(
              border: Border(top: BorderSide(color: t.lineSoft)),
            ),
            child: Row(crossAxisAlignment: CrossAxisAlignment.center, children: [
              SizedBox(width: 430, child: Text(name, style: head)),
              for (var i = 0; i < vals.length; i++)
                Expanded(
                  child: Text(vals[i],
                      textAlign: TextAlign.center, style: cell(i == 0)),
                ),
            ]),
          ),
        ],
      ]),
    ),
  ));
}


Widget _stack(Tk t) {
  Widget chip(String s) => Container(
        margin: const EdgeInsets.only(right: 14, top: 14),
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 11),
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(999),
          border: Border.all(color: t.lineSoft),
          color: t.surf.withValues(alpha: .6),
        ),
        child: Text(s,
            style: TextStyle(
                fontFamily: 'IBM Plex Mono', fontSize: 24, color: t.ink3)),
      );

  Widget line(String s, {bool mono = false, bool dim = true}) => Padding(
        padding: const EdgeInsets.only(bottom: 12),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Container(
            margin: const EdgeInsets.only(top: 13, right: 14),
            width: 7, height: 7,
            decoration: BoxDecoration(
                color: dim ? t.ink3 : t.acc, shape: BoxShape.circle),
          ),
          Expanded(
            child: Text(s,
                style: TextStyle(
                    fontFamily: mono ? 'IBM Plex Mono' : 'Golos Text',
                    fontSize: 27, height: 1.3,
                    color: dim ? t.ink2 : t.ink)),
          ),
        ]),
      );

  Widget column(String title, String sub, List<Widget> body, {bool hero = false}) =>
      Container(
        width: 430,
        padding: const EdgeInsets.fromLTRB(30, 30, 30, 32),
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(26),
          color: hero ? t.accWash : t.surf.withValues(alpha: .72),
          border: Border.all(
              color: hero ? t.acc : t.lineSoft, width: hero ? 2.5 : 1.5),
          boxShadow: hero
              ? [BoxShadow(color: t.acc.withValues(alpha: .18), blurRadius: 64, spreadRadius: 6)]
              : null,
        ),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(title,
              style: TextStyle(
                  fontFamily: 'Golos Text', fontSize: 34, height: 1.2,
                  fontVariations: const [FontVariation('wght', 600)],
                  color: hero ? t.acc : t.ink)),
          const SizedBox(height: 6),
          Text(sub,
              style: TextStyle(
                  fontFamily: 'Golos Text', fontSize: 23, height: 1.3, color: t.ink3)),
          const SizedBox(height: 26),
          ...body,
        ]),
      );

  Widget bridge(String top, String bottom) => SizedBox(
        width: 190,
        child: Column(mainAxisAlignment: MainAxisAlignment.center, children: [
          Text(top,
              textAlign: TextAlign.center,
              style: TextStyle(
                  fontFamily: 'Golos Text', fontSize: 25, height: 1.25, color: t.ink2)),
          const SizedBox(height: 12),
          Row(children: [
            Expanded(child: Container(height: 2, color: t.accDim)),
            Container(width: 12, height: 12,
                decoration: BoxDecoration(color: t.accDim, shape: BoxShape.circle)),
          ]),
          const SizedBox(height: 12),
          Text(bottom,
              textAlign: TextAlign.center,
              style: TextStyle(
                  fontFamily: 'IBM Plex Mono', fontSize: 21, height: 1.25, color: t.ink3)),
        ]),
      );

  return _bg(t, Padding(
    padding: const EdgeInsets.fromLTRB(70, 64, 70, 64),
    child: Column(children: [
      Text('Ключ шифрования не выходит из железа',
          style: TextStyle(
              fontFamily: 'Golos Text', fontSize: 44, height: 1.2,
              fontVariations: const [FontVariation('wght', 600)], color: t.ink)),
      const SizedBox(height: 8),
      Text('на компьютере его нет ни в одном виде',
          style: TextStyle(
              fontFamily: 'Golos Text', fontSize: 27, color: t.ink3)),
      const Spacer(),
      Row(mainAxisAlignment: MainAxisAlignment.center,
          crossAxisAlignment: CrossAxisAlignment.center, children: [
        column('Аппаратный ключ', 'YubiKey или Рутокен', [
          line('Vault — только шифротекст', dim: false),
          line('ключ P-384 в слоте, неизвлекаем', dim: false),
          line('PIN · три попытки'),
          line('касание на важное'),
        ], hero: true),
        bridge('согласование\nна карте', 'ECDH'),
        column('Служба', 'работает на вашем компьютере', [
          line('секреты в защищённой памяти'),
          line('пускает только своих —\nпо подписи программы'),
          line('SSH-агент: подпись делает ключ'),
        ]),
        bridge('свой канал,\nне сеть', 'unix-сокет'),
        column('Чем вы пользуетесь', 'окно, браузер, терминал', [
          line('окно и расширение браузера'),
          line('терминал, папки, редактор'),
          line('плейбуки — по тому же SSH'),
        ]),
      ]),
      const Spacer(),
      Wrap(alignment: WrapAlignment.center, children: [
        for (final s in const ['Rust', 'Flutter', 'PIV', 'ECDH P-384',
                               'AES-256-GCM', 'Argon2id', 'Ansible', 'ваш git'])
          chip(s),
      ]),
    ]),
  ));
}


/// Сцены с ЖИВОЙ анимацией — кадр за кадром.
///
/// Снимать их записью экрана значило бы отдать ролику курсор, сжатие и
/// чужие окна. Здесь анимация рисуется тем же движком, что в программе,
/// и выгружается последовательностью PNG: дальше `scripts/seq2mp4.swift`
/// собирает из неё видео без потерь и без посторонних.
///
/// Пружина и «дыхание» ведут ТАЙМЕРЫ (см. KeyArt и Detector), а в
/// проверке время поддельное — значит pump на 1/60 секунды двигает их
/// ровно так же, как настоящие кадры на живой машине.
/// Модель без службы: сцене ожидания нужны только флаги и повод.
class _M extends AppModel {
  _M(String why, String what, int seconds) {
    status = const DaemonStatus(Gate.unlocked, proof: 'touch');
    awaitingTouch = true;
    touchWhy = why;
    touchWhat = what;
    touchSeconds = seconds;
    touchUntil = DateTime.now().add(Duration(seconds: seconds));
  }
}

class _Anim {
  final String name;
  final int frames;
  /// Кадр, на котором сцена «встречает» ключ. −1 — состояние не меняется.
  final int meetAt;
  final Widget Function(Tk, bool) build;
  const _Anim(this.name, this.frames, this.meetAt, this.build);
}

void main() {
  final on = Platform.environment['XFLOAT_PROMO'] == '1';
  final anim = Platform.environment['XFLOAT_ANIM'] == '1';
  final key = GlobalKey();

  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    await _fonts();
    if (on) Directory('build/promo').createSync(recursive: true);
  });

  final t = themes.first.tk;
  final cards = <String, Widget Function(Tk)>{
    'pain': _pain,
    'steal': _steal,
    'compare': _compare,
    'stack': _stack,
  };

  for (final e in cards.entries) {
    testWidgets('кадр ${e.key} рисуется целиком', (tester) async {
      await tester.binding.setSurfaceSize(const Size(1920, 1080));
      await tester.pumpWidget(MaterialApp(
        theme: ThemeData(extensions: [t]),
        home: RepaintBoundary(key: key, child: e.value(t)),
      ));
      await tester.pump(const Duration(milliseconds: 120));
      expect(tester.takeException(), isNull,
          reason: '${e.key} — что-то вылезло за край кадра');
      if (on) {
        final b = key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
        await tester.runAsync(() async {
          final img = await b.toImage(pixelRatio: 2);
          final png = await img.toByteData(format: ui.ImageByteFormat.png);
          File('build/promo/${e.key}.png')
              .writeAsBytesSync(png!.buffer.asUint8List());
          img.dispose();
        });
      }
      await tester.binding.setSurfaceSize(null);
    });
  }

  // ── живые сцены ────────────────────────────────────────────────────
  final anims = <_Anim>[
    // Ключ найден: висел в воздухе — доворачивается лицом и вспыхивает.
    _Anim('detector-vstrecha', 150, 20, (t, met) => _bg(t, Center(
      child: Detector(found: met, size: 460),
    ))),
    // Железка ждёт человека: тот самый ритм «двойной удар».
    _Anim('detector-kasanie', 150, -1, (t, _) => _bg(t, Center(
      child: Detector(found: true, size: 460, awaiting: 'touch'),
    ))),
    // Главная сцена: железка ждёт человека — и говорит, ЗАЧЕМ. Кольцо
    // отсчёта тает на глазах.
    _Anim('scena-kasaniya', 180, -1, (t, _) => _bg(t, TouchScene(
      model: _M('Сохранить в Vault', 'mail3.acme.example', 30),
    ))),
    // Рутокен: свой корпус, свой ритм, площадки у него нет.
    _Anim('detector-rutoken', 150, -1, (t, _) => _bg(t, Center(
      child: Detector(
          found: true, size: 460, awaiting: 'channel', device: 'rutoken'),
    ))),
  ];

  for (final a in anims) {
    testWidgets('анимация ${a.name}', (tester) async {
      if (!anim) return;
      final dir = Directory('build/promo/anim/${a.name}')
        ..createSync(recursive: true);
      await tester.binding.setSurfaceSize(const Size(1920, 1080));

      /// Дерево строим РЕДКО, а кадры гоним pump'ом. Если перестраивать
      /// его на каждый кадр, значки (они SVG и грузятся асинхронно) не
      /// успевают появиться ни разу — первый прогон дал на месте галочки
      /// пустой квадрат.
      Future<void> mount(bool met) async {
        await tester.pumpWidget(MaterialApp(
          theme: ThemeData(extensions: [t]),
          home: RepaintBoundary(key: key, child: a.build(t, met)),
        ));
        await tester.runAsync(() => Future<void>.delayed(
            const Duration(milliseconds: 250)));
        await tester.pump();
      }

      await mount(a.meetAt < 0);
      for (var i = 0; i < a.frames; i++) {
        if (i == a.meetAt) await mount(true);
        await tester.pump(const Duration(milliseconds: 16));
        final b = key.currentContext!.findRenderObject()! as RenderRepaintBoundary;
        await tester.runAsync(() async {
          final img = await b.toImage();
          final png = await img.toByteData(format: ui.ImageByteFormat.png);
          File('${dir.path}/${i.toString().padLeft(4, '0')}.png')
              .writeAsBytesSync(png!.buffer.asUint8List());
          img.dispose();
        });
      }
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump(const Duration(seconds: 2));
      await tester.binding.setSurfaceSize(null);
    });
  }
}
