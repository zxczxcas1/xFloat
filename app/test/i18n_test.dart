// Словарь не должен обрастать мёртвыми ключами.
//
// К этой сессии их накопилось 45 — вместе с текстами про «фазы»,
// которых в интерфейсе давно нет. Мёртвый ключ хуже, чем ничего: его
// читают как действующий текст и правят вместо живого.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// Ключи, которые собираются в коде из кусков: tr('theme_$id') и такие
/// же. Найти их поиском по строке нельзя — перечисляем префиксы.
const _dynamic = [
    // Типы входа «Секретов»: tr('v2_k_$kind') по списку типов.
    'v2_k_',
    'gate_tries_', 'theme_', 'tbg_', 'bg_', 'view_', 'auth_',
    // Семьи событий второго канала: настройка собирает ключ как
    // tr('fam_$f') по списку семей.
    'fam_',
    // Формы склонения: pluralKey собирает ключ как '<имя>_1/_2/_5'.
    'day_'];

void main() {
  test('в словаре нет неиспользуемых ключей', () {
    final dict = File('lib/i18n.dart').readAsStringSync();
    final keys = RegExp(r"^\s*'([a-z0-9_]+)':\s*\(", multiLine: true)
        .allMatches(dict)
        .map((m) => m.group(1)!)
        .toList();
    expect(keys.length, greaterThan(300));

    final code = StringBuffer();
    for (final f in Directory('lib').listSync(recursive: true)) {
      if (f is File && f.path.endsWith('.dart') && !f.path.endsWith('i18n.dart')) {
        code.write(f.readAsStringSync());
      }
    }
    // Коды отказов зовёт не наш код, а СЛУЖБА: она присылает код, окно
    // ищет его в словаре. Значит «нигде не упомянут» для них — норма.
    // Берём их из таблицы самой службы, а не освобождаем весь префикс
    // «e_»: иначе мёртвый ключ ошибки перестал бы находиться вовсе.
    final fromService = RegExp(r'"(?:[^"\\]|\\.)*",\s*"([a-z0-9_]+)"\)')
        .allMatches(File('../rust/agent/src/errcode.rs').readAsStringSync())
        .map((m) => m.group(1)!)
        .toSet();

    final src = code.toString();
    final dead = keys
        .where((k) => !_dynamic.any(k.startsWith))
        .where((k) => !fromService.contains(k))
        .where((k) => !src.contains("'$k'"))
        .toList();
    expect(dead, isEmpty,
        reason: 'удалите из i18n.dart или начните использовать:\n${dead.join('\n')}');
  });

  test('один текст — один ключ', () {
    // Два ключа с одинаковым текстом расходятся при первой же правке:
    // поправят один, второй останется старым и покажется где-то ещё.
    // Совпадения коротких слов («Ключи», «RDP») законны — это разные
    // вещи, случайно названные одинаково; ловим длинные фразы.
    final dict = File('lib/i18n.dart').readAsStringSync();
    final rows = RegExp(r"^\s*'([a-z0-9_]+)':\s*\('((?:[^'\\]|\\.)*)'",
            multiLine: true)
        .allMatches(dict);
    final byText = <String, List<String>>{};
    for (final m in rows) {
      final text = m.group(2)!;
      if (text.length < 16) continue;
      byText.putIfAbsent(text, () => []).add(m.group(1)!);
    }
    final dupes = byText.entries.where((e) => e.value.length > 1).toList();
    expect(dupes, isEmpty,
        reason: 'один текст под разными ключами:\n'
            '${dupes.map((e) => '${e.value.join(', ')} — «${e.key}»').join('\n')}');
  });

  test('в интерфейсе нет внутреннего жаргона', () {
    // Слова, которые ничего не говорят тому, кто не писал этот код.
    const jargon = ['провижин', 'креды', 'обёртк', 'DEK', 'чанк', 'фаза 4', 'фаза 6',
        // Из панели доверия: человек не обязан знать, чем подпись
        // разработчика отличается от хеша кода.
        'teamid', 'ad-hoc', 'cdhash',
        // «Демон» — слово из машинного зала. В интерфейсе это служба.
        'демон',
        // «Стенд» — наша испытательная площадка, а не место человека. В
        // настройках жила строка «на стенде выключено» про касание: она
        // и жаргоном была, и врала — на боевом ключе касание включено, и
        // готовность рядом так и говорила.
        'стенд',
        // Отладочные слова, которым в интерфейсе не место.
        'todo', 'fixme', 'заглушк',
        'волт', 'хранилищ', 'рецепт',
        'железк',
        // «Малварь» — тем более: это профессиональный сленг, а не
        // русское слово. В текстах — «программа-вредитель».
        'малварь',
        'запирает', 'запирается', 'заперт', 'автозамок',
        'пальц', 'палец',
        'семя', 'семен',
        'шара', 'шару', 'шары'];
    final dict = File('lib/i18n.dart').readAsStringSync();
    final bad = <String>[];
    for (final line in dict.split('\n')) {
      if (line.trimLeft().startsWith('//')) continue; // комментарии — для нас
      // Ищем В ТЕКСТЕ, а не в имени ключа. Имена служебные, их человек не
      // видит: ключ `rd_st_todo` — это нормально, а слово «todo» в самой
      // строке — нет. Без этого сужения проверка ловила собственные
      // имена и молчала бы про настоящий жаргон, если его отключить.
      final i = line.indexOf(': (');
      if (i < 0) continue;
      final text = line.substring(i + 2);
      for (final j in jargon) {
        if (text.toLowerCase().contains(j.toLowerCase())) bad.add(line.trim());
      }
    }
    expect(bad, isEmpty, reason: 'жаргон в текстах:\n${bad.join('\n')}');
  });

  /// Те же слова — в текстах, которые читает человек СНАРУЖИ: витрина
  /// проекта и руководство. Словарь интерфейса им не указ (там «Vault»,
  /// а в руководстве уместно и «хранилище»), но наш внутренний язык не
  /// уместен нигде.
  test('в README и руководстве нет нашего внутреннего языка', () {
    const jargon = ['железк', 'малварь', 'пальц', 'палец'];
    final bad = <String>[];
    for (final path in const ['../README.md', 'docs/../../README.md']) {
      final f = File(path);
      if (!f.existsSync()) continue;
      var i = 0;
      for (final line in f.readAsLinesSync()) {
        i++;
        for (final j in jargon) {
          if (line.toLowerCase().contains(j)) bad.add('$path:$i — $line');
        }
      }
      break;
    }
    final guide = File('../docs/user/USER-GUIDE.md');
    if (guide.existsSync()) {
      var i = 0;
      for (final line in guide.readAsLinesSync()) {
        i++;
        for (final j in jargon) {
          if (line.toLowerCase().contains(j)) bad.add('USER-GUIDE.md:$i — $line');
        }
      }
    }
    expect(bad, isEmpty, reason: 'внутренний язык снаружи:\n${bad.join('\n')}');
  });

  test('в экранах нет текста мимо словаря', () {
    // Зашитая строка не переводится, не правится в одном месте и не
    // видна сторожу жаргона. Так в шапке окна годами стояло
    // «YubiKey 5C NFC» — этой подписью представлялся ЛЮБОЙ ключ и любой
    // Рутокен, на каждом экране.
    //
    // Собственные имена — исключение: их не переводят.
    const own = ['xFloat', 'CHAT ID', 'YubiKey', 'Rutoken'];
    final bad = <String>[];
    for (final f in Directory('lib').listSync(recursive: true)) {
      if (f is! File || !f.path.endsWith('.dart')) continue;
      for (final m in RegExp(r"Text\('([^'\$]{3,})'").allMatches(f.readAsStringSync())) {
        final text = m.group(1)!;
        if (own.contains(text)) continue;
        bad.add('${f.path}: «$text»');
      }
    }
    expect(bad, isEmpty,
        reason: 'текст зашит в экран мимо словаря:\n${bad.join('\n')}');
  });

  test('в коде нет обращений к несуществующим ключам', () {
    // Обратная сторона проверки выше. `tr` для неизвестного ключа
    // возвращает САМ КЛЮЧ — то есть человек увидит на экране
    // «gate_nokey_s» вместо текста. Молча, без ошибки сборки.
    final dict = File('lib/i18n.dart').readAsStringSync();
    final keys = RegExp(r"^\s*'([a-z0-9_]+)':\s*\(", multiLine: true)
        .allMatches(dict)
        .map((m) => m.group(1)!)
        .toSet();
    final missing = <String>[];
    for (final f in Directory('lib').listSync(recursive: true)) {
      if (f is! File || !f.path.endsWith('.dart')) continue;
      for (final m in RegExp(r"tr\('([a-z0-9_]+)'\)")
          .allMatches(f.readAsStringSync())) {
        final k = m.group(1)!;
        if (keys.contains(k)) continue;
        if (_dynamic.any((p) => k.startsWith(p))) continue;
        missing.add('${f.path}: $k');
      }
    }
    expect(missing, isEmpty,
        reason: 'ключа нет в словаре — человек увидит его имя вместо текста:\n'
            '${missing.join('\n')}');
  });
}
