// Дизайн-система — перенос токенов прототипа один в один.
// Пять тем, шесть акцентов, живые фоны. Прототип — источник правды.
import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import 'i18n.dart';
import 'models.dart';
import 'platform.dart' as plat;

/// Токены темы. Имена — как CSS-переменные прототипа.
class Tk extends ThemeExtension<Tk> {
  final Color deep, ground, surf, surf2, surf3, line, lineSoft;
  final Color ink, ink2, ink3, acc, accHot, accDim, ok, warn, crit, onAcc, bgInk;
  final double bgA; // множитель яркости живого фона
  final double lmS, lmBg, lmFg, lmBr; // HSL-параметры марок категорий, %
  final bool light;

  const Tk({
    required this.deep, required this.ground, required this.surf,
    required this.surf2, required this.surf3, required this.line,
    required this.lineSoft, required this.ink, required this.ink2,
    required this.ink3, required this.acc, required this.accHot,
    required this.accDim, required this.ok, required this.warn,
    required this.crit, required this.onAcc, required this.bgInk,
    required this.bgA, required this.lmS, required this.lmBg,
    required this.lmFg, required this.lmBr, required this.light,
  });

  Color get accWash => acc.withValues(alpha: light ? .13 : .14);

  /// Марка категории: цвет из оттенка, параметры — из темы.
  Color markBg(double h) => HSLColor.fromAHSL(1, h, lmS / 100, lmBg / 100).toColor();
  Color markFg(double h) => HSLColor.fromAHSL(1, h, .60, lmFg / 100).toColor();
  Color markBr(double h) => HSLColor.fromAHSL(1, h, lmS / 100, lmBr / 100).toColor();
  Color tagDot(double h) => HSLColor.fromAHSL(1, h, .55, .60).toColor();

  Tk withAccent(Color a, Color hot, Color dim) => Tk(
        deep: deep, ground: ground, surf: surf, surf2: surf2, surf3: surf3,
        line: line, lineSoft: lineSoft, ink: ink, ink2: ink2, ink3: ink3,
        acc: a, accHot: hot, accDim: dim, ok: ok, warn: warn, crit: crit,
        onAcc: onAcc, bgInk: a, bgA: bgA,
        lmS: lmS, lmBg: lmBg, lmFg: lmFg, lmBr: lmBr, light: light,
      );

  @override
  Tk copyWith() => this;
  @override
  Tk lerp(Tk? other, double t) => t < .5 ? this : (other ?? this);
}

const _brass = Tk(
  deep: Color(0xFF0A0908), ground: Color(0xFF121010), surf: Color(0xFF1A1714),
  surf2: Color(0xFF232019), surf3: Color(0xFF2F2A22),
  line: Color(0xFF4A4239), lineSoft: Color(0xFF312C25),
  ink: Color(0xFFF7F2E8), ink2: Color(0xFFCBC2B2), ink3: Color(0xFF9C9384),
  acc: Color(0xFFDCB669), accHot: Color(0xFFF5D89A), accDim: Color(0xFF8C7439),
  ok: Color(0xFF8EDB86), warn: Color(0xFFDBA05B), crit: Color(0xFFD26F61),
  onAcc: Color(0xFF141110), bgInk: Color(0xFFDCB669), bgA: 1,
  lmS: 34, lmBg: 21, lmFg: 76, lmBr: 33, light: false,
);
const _graphite = Tk(
  deep: Color(0xFF0C0D0E), ground: Color(0xFF131516), surf: Color(0xFF1A1C1E),
  surf2: Color(0xFF232628), surf3: Color(0xFF2D3134),
  line: Color(0xFF5C6165), lineSoft: Color(0xFF34383B),
  ink: Color(0xFFF2F3F4), ink2: Color(0xFFC2C6C9), ink3: Color(0xFF969CA1),
  acc: Color(0xFF9DC2DC), accHot: Color(0xFFC6DFEF), accDim: Color(0xFF54788F),
  ok: Color(0xFF86DDA2), warn: Color(0xFFD9B36A), crit: Color(0xFFDA8E84),
  onAcc: Color(0xFF141719), bgInk: Color(0xFF9DC2DC), bgA: 1,
  lmS: 18, lmBg: 22, lmFg: 76, lmBr: 34, light: false,
);
const _midnight = Tk(
  deep: Color(0xFF060910), ground: Color(0xFF0A0F18), surf: Color(0xFF0F151F),
  surf2: Color(0xFF151D29), surf3: Color(0xFF1D2735),
  line: Color(0xFF4A5F7B), lineSoft: Color(0xFF1C2634),
  ink: Color(0xFFEAF0F8), ink2: Color(0xFFB0C0D4), ink3: Color(0xFF7E8FA6),
  acc: Color(0xFF5FB2F2), accHot: Color(0xFF93CDF8), accDim: Color(0xFF2F6E9E),
  ok: Color(0xFF6FEBB3), warn: Color(0xFFE0C476), crit: Color(0xFFE28C8A),
  onAcc: Color(0xFF080D16), bgInk: Color(0xFF5FB2F2), bgA: 1,
  lmS: 32, lmBg: 20, lmFg: 76, lmBr: 32, light: false,
);
const _mist = Tk(
  deep: Color(0xFFC8CFD7), ground: Color(0xFFDCE2E8), surf: Color(0xFFEEF1F5),
  surf2: Color(0xFFFFFFFF), surf3: Color(0xFFE5EAEF),
  line: Color(0xFF96A1AC), lineSoft: Color(0xFFCCD4DC),
  ink: Color(0xFF14181C), ink2: Color(0xFF414A53), ink3: Color(0xFF576069),
  acc: Color(0xFF2563A8), accHot: Color(0xFF2F7BC7), accDim: Color(0xFF6C8EAB),
  ok: Color(0xFF2E6A40), warn: Color(0xFF7D500F), crit: Color(0xFF8E2F26),
  onAcc: Color(0xFFFDFEFF), bgInk: Color(0xFF44688C), bgA: 1.7,
  lmS: 34, lmBg: 85, lmFg: 27, lmBr: 64, light: true,
);
const _paper = Tk(
  deep: Color(0xFFDAD4C6), ground: Color(0xFFE8E3D7), surf: Color(0xFFF7F5EF),
  surf2: Color(0xFFFFFFFF), surf3: Color(0xFFF0EDE3),
  line: Color(0xFFA99C84), lineSoft: Color(0xFFDBD4C4),
  ink: Color(0xFF171410), ink2: Color(0xFF4A4239), ink3: Color(0xFF6C6356),
  acc: Color(0xFF755611), accHot: Color(0xFF96721C), accDim: Color(0xFFA58B4C),
  ok: Color(0xFF356034), warn: Color(0xFF7C4A12), crit: Color(0xFF812C22),
  onAcc: Color(0xFFFFFDF7), bgInk: Color(0xFF96793A), bgA: 1.7,
  lmS: 38, lmBg: 86, lmFg: 26, lmBr: 66, light: true,
);

class ThemeMeta {
  final String id;
  final Tk tk;
  final List<Color> sw;
  const ThemeMeta(this.id, this.tk, this.sw);
}

const themes = [
  ThemeMeta('brass', _brass,
      [Color(0xFF121010), Color(0xFF232019), Color(0xFFDCB669)]),
  ThemeMeta('midnight', _midnight,
      [Color(0xFF0A0F18), Color(0xFF151D29), Color(0xFF5FB2F2)]),
  ThemeMeta('graphite', _graphite,
      [Color(0xFF131516), Color(0xFF232628), Color(0xFF9DC2DC)]),
  ThemeMeta('paper', _paper,
      [Color(0xFFE8E3D7), Color(0xFFFFFFFF), Color(0xFF8A6A1F)]),
  ThemeMeta('mist', _mist,
      [Color(0xFFDCE2E8), Color(0xFFFFFFFF), Color(0xFF2563A8)]),
];

const accents = [
  (Color(0xFFDCB669), Color(0xFFF5D89A), Color(0xFF8C7439)),
  (Color(0xFF81CBA5), Color(0xFFA9E2C3), Color(0xFF3D7059)),
  (Color(0xFF7CBBE8), Color(0xFFB4DAF7), Color(0xFF356383)),
  (Color(0xFFA6CE6B), Color(0xFFC8E698), Color(0xFF5A7433)),
  (Color(0xFFE9CB92), Color(0xFFF8E4BC), Color(0xFFA08758)),
  (Color(0xFF9D8CF0), Color(0xFFC3B7FA), Color(0xFF544990)),
];

/// Те же шесть акцентов В ТЁМНОМ исполнении — для светлых тем: основной
/// тёмный (текст и solid читаются), «горячий» — светлее (ховер), dim —
/// он же. Подобраны до ≥4.6 к светлым поверхностям и к onAcc.
const accentsLight = [
  (Color(0xFF7B6632), Color(0xFF8C7439), Color(0xFF7B6632)),
  (Color(0xFF3D7059), Color(0xFF4C8A6E), Color(0xFF3D7059)),
  (Color(0xFF356383), Color(0xFF41799F), Color(0xFF356383)),
  (Color(0xFF487331), Color(0xFF5A7433), Color(0xFF487331)),
  (Color(0xFF786642), Color(0xFF8A7650), Color(0xFF786642)),
  (Color(0xFF544990), Color(0xFF6557AC), Color(0xFF544990)),
];

/// Фирменные кривые прототипа.
const ease = Cubic(.22, 1, .36, 1);
const spring = Cubic(.34, 1.2, .5, 1); // близко к --spring

double uiScale = 1.0;

/// Включено ли движение. Читают виджеты, до которых настройки не
/// дотягиваются: переход между экранами, сцена с ключом, сам ключ.
///
/// Настройка «Движение» была, но действовала ОДНОМУ фону: человек её
/// выключал, а экран всё так же нырял, ключ парил, строки вылетали.
/// Тому, кому анимация мешает по-настоящему, мешают именно эти движения,
/// а не звёзды на фоне.
bool uiMotion = true;

int uiDense = 2;

int uiSep = 2;

/// Отступ по нынешней плотности. Числа подобраны так, чтобы на второй
/// ступени блоки ещё дышали: ниже 0.45 строки начинают слипаться в один
/// серый прямоугольник, и компактность оборачивается нечитаемостью.
double dens(double normal) =>
    normal * (uiDense == 0 ? 1.0 : uiDense == 1 ? 0.65 : 0.45);

/// Ступени размера — их СЕМЬ на всё приложение, и других быть не должно:
/// 10.5 (метка) · 11.5 (подпись) · 12.5 (текст) · 15 (заголовок раздела) ·
/// 18 (заголовок экрана) · 22 и 26 (крупные цифры — код 2FA, PIN).
///
/// Было двадцать восемь. Половина отличалась на полпункта — 11 и 11.5,
/// 12 и 12.5, 13 и 13.5, 16 и 17: глазом такую разницу не увидеть, но
/// каждая лишняя ступень это ещё один способ, которым два соседних блока
/// не совпадут. Ступени держит проверка (type_scale_test).
const typeSteps = [10.5, 11.5, 12.5, 15.0, 18.0, 22.0, 26.0];

/// Межстрочный интервал ПО РОЛИ, а не «как получится».
///
/// Прежде `height` задавался в шести местах из четырёхсот, и заголовок с
/// абзацем шли с одинаковым интервалом самого шрифта: заголовки
/// выглядели разреженными, а абзацы тесноватыми. Роль читается по
/// размеру; место, которому нужен свой интервал, по-прежнему задаёт его
/// само.
double _lead(double size) => size >= 15
    ? 1.18
    : size >= 12.5
        ? 1.45
        : 1.35;

/// Весов ДВА: 400 — текст, 600 — всё, что должно выделяться. Пятисотый
/// от четырёхсотого на экране не отличить, и шесть его случаев были
/// случайностью, а не ступенью.
TextStyle ui(Tk t, double size, {double weight = 400, Color? color, double? height}) =>
    TextStyle(
      fontFamily: 'Golos Text',
      fontVariations: [FontVariation('wght', weight)],
      fontSize: size * uiScale,
      color: color ?? t.ink,
      height: height ?? _lead(size),
    );

TextStyle mono(Tk t, double size, {FontWeight weight = FontWeight.w400, Color? color, double? spacing}) =>
    TextStyle(
      fontFamily: 'IBM Plex Mono',
      fontWeight: weight,
      fontSize: size * uiScale,
      color: color ?? t.ink,
      letterSpacing: spacing,
      height: _lead(size),
      fontFeatures: const [FontFeature.tabularFigures()],
    );

/// lbl прототипа: мелкий моно-заголовок в разрядку.
TextStyle lbl(Tk t) => mono(t, 10.5, color: t.ink3, spacing: 1.3);

// ── настройки оформления и поведения ────────────────────────────────────

/// Настройки окна, которыми живёт приложение сейчас (ставит main):
/// форма записи сохраняет через них новую категорию.
AppSettings? liveSettings;

class AppSettings extends ChangeNotifier {
  /// Почему не сохранилось на диск. null — сохранилось.
  ///
  /// Настройки живут файлом рядом с Vault; запись может не пройти по
  /// правам или из-за полного диска, и тогда всё, что человек настроил,
  /// пропадёт при перезапуске. Он имеет право узнать об этом сразу, а не
  /// обнаружить потерю потом.
  String? saveError;

  String themeId = 'brass';
  int accent = 0;
  String bg = 'dust'; // dust | glow | pix | none
  bool motion = true;
  String view = 'dock'; // dock | half | wide | free
  double textScale = 1.0;
  String lang = 'ru';
  /// Реестр серверов, где развёрнут наш ключ: [{host,user,port,hardened}].
  /// Пароль здесь НЕ хранится — только куда ходить и что уже укреплено.
  List<Map<String, dynamic>> servers = [];
  /// Избранные записи «Секретов» (имена). Свойство ЭТОГО компьютера, как
  /// тема и вид: на другой машине избранное может быть своим.
  List<String> favorites = [];
  List<String> hiddenTabs = [];

  void setHiddenTabs(List<String> v) {
    hiddenTabs = v;
    save();
    notifyListeners();
  }
  String grantPreset = 'use';
  /// «Полный доступ»: почта, Google и Telegram — без вопроса. Запоминается
  /// вместе с выбором.
  bool grantAuto = false;

  Map<String, Map<String, String>> people = {};

  String personName(String id) {
    final n = people[id]?['name']?.trim() ?? '';
    return n.isNotEmpty ? n : id;
  }

  String personPos(String id) {
    final p = people[id]?['pos']?.trim() ?? '';
    return p.isNotEmpty ? p : (people[id]?['role']?.trim() ?? '');
  }

  /// Запомнить роль, которой агент назвался. true — что-то поменялось
  /// и настройки стоит сохранить.
  bool rememberRole(String id, String role) {
    final r = role.trim();
    if (id.isEmpty || r.isEmpty || people[id]?['role'] == r) return false;
    (people[id] ??= {})['role'] = r;
    return true;
  }

  Tk get tk {
    final base = themes.firstWhere((m) => m.id == themeId, orElse: () => themes.first).tk;
    if (accent == 0) return base;
    // Светлой теме — тёмное исполнение того же акцента: пастель на
    // светлом фоне со светлым onAcc не читалась вовсе.
    final (a, h, d) = (base.light ? accentsLight : accents)[accent];
    return base.withAccent(a, h, d);
  }

  static String _path() {
    // Окно показа (lib/proto) работает с копией, чтобы не перезаписать
    // настоящие настройки устаревшим снимком.
    final o = Platform.environment['XFLOAT_SETTINGS_FILE'];
    if (o != null && o.isNotEmpty) return o;
    final dir = Directory(plat.configDir());
    if (!dir.existsSync()) dir.createSync(recursive: true);
    return '${dir.path}/app-settings.json';
  }

  void apply() {
    uiScale = textScale;
    uiMotion = motion;
  }

  /// Перечитать файл: синк мог привезти общие настройки (серверы,
  /// категории, теги, реестр), и держать в памяти прежние — значит
  /// затереть приехавшее первым же сохранением.
  void reload() {
    load();
    notifyListeners();
  }

  void load() {
    try {
      final j = jsonDecode(File(_path()).readAsStringSync()) as Map<String, dynamic>;
      themeId = j['theme'] as String? ?? themeId;
      themeId = switch (themeId) {
        'term' => 'graphite',
        'sand' => 'brass',
        _ => themeId,
      };
      accent = (j['accent'] as num?)?.toInt() ?? accent;
      bg = j['bg'] as String? ?? bg;
      motion = j['motion'] as bool? ?? motion;
      view = j['view'] as String? ?? view;
      textScale = (j['textScale'] as num?)?.toDouble() ?? textScale;
      lang = j['lang'] as String? ?? lang;
      if (j['hidden_tabs'] is List) {
        hiddenTabs = [for (final x in (j['hidden_tabs'] as List)) x.toString()];
      }
      grantPreset = j['grant_preset'] == 'full' ? 'full' : 'use';
      grantAuto = j['grant_auto'] == true;
      if (j['favorites'] is List) {
        favorites = [for (final x in (j['favorites'] as List)) x.toString()];
      }
      if (j['people'] is Map) {
        people = {
          for (final e in (j['people'] as Map).entries)
            if (e.value is Map)
              e.key as String: {
                for (final f in (e.value as Map).entries) f.key as String: f.value.toString()
              }
        };
      }
      if (j['servers'] is List) {
        servers = [for (final x in (j['servers'] as List)) (x as Map).cast<String, dynamic>()];
      }
      uiScale = textScale;
      uiMotion = motion;
    uiMotion = motion;
      uiLang = lang;
      if (j['cats'] is Map) {
        catStore = {
          for (final e in (j['cats'] as Map).entries)
            e.key as String: CatMeta.fromJson((e.value as Map).cast())
        };
        if (catStore['web']?.name == '\u0412\u0435\u0431-\u0441\u0435\u0440\u0432\u0438\u0441\u044b') {
          catStore['web']!.name = tr('cat_web');
        }
      }
      if (j['tags'] is Map) {
        tagStore = {
          for (final e in (j['tags'] as Map).entries)
            e.key as String: CatMeta.fromJson((e.value as Map).cast())
        };
      }
      if (j['reg'] is Map) {
        regChoice = {
          for (final e in (j['reg'] as Map).entries) e.key as String: e.value as String
        };
      }
      if (j['regOff'] is List) {
        regOff = {for (final x in (j['regOff'] as List)) x as String};
      }
      hideTipShown = j['hideTipShown'] == true;
      if (j['regExtra'] is Map) {
        regExtra = {
          for (final e in (j['regExtra'] as Map).entries)
            e.key as String: [for (final a in (e.value as List)) a as String]
        };
      }
    } catch (_) {/* первого запуска файла нет — это норма */}
  }

  bool hideTipShown = false;

  void save() {
    try {
      File(_path()).writeAsStringSync(jsonEncode({
        'theme': themeId, 'accent': accent, 'bg': bg,
        'motion': motion, 'view': view, 'textScale': textScale, 'lang': lang,
        'cats': {for (final e in catStore.entries) e.key: e.value.toJson()},
        'tags': {for (final e in tagStore.entries) e.key: e.value.toJson()},
        'servers': servers,
        'favorites': favorites,
        'hidden_tabs': hiddenTabs,
        'grant_preset': grantPreset,
        'grant_auto': grantAuto,
        'people': people,
        'reg': regChoice,
        'regOff': regOff.toList(),
        'regExtra': regExtra,
        'hideTipShown': hideTipShown,
      }));
      // Каталог 0700 прикрывает, но единый инвариант «не 0644» держим и
      // здесь: файл лежит рядом с Vault и его копией, и однажды может
      // уехать вместе с ними.
      if (!Platform.isWindows) {
        Process.runSync('chmod', ['600', _path()]);
      }
    } catch (e) {
      // Молчать здесь нельзя. Раньше любая ошибка записи проглатывалась:
      // человек менял тему, заводил категории, метки и серверы — а на
      // диск не ложилось ничего, и при следующем запуске он находил всё
      // как было. Без единого слова о том, что случилось.
      //
      // Показать сами не можем — окна отсюда не видно; храним причину, а
      // настройки её покажут.
      saveError = e.toString();
      uiScale = textScale;
      uiMotion = motion;
    uiMotion = motion;
      uiLang = lang;
      notifyListeners();
      return;
    }
    saveError = null;
    uiScale = textScale;
    uiMotion = motion;
    uiLang = lang;
    notifyListeners();
  }
}
