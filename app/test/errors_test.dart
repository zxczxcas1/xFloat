// Граница: сырой жаргон демона не выходит к человеку.
//
// Список текстов ошибок агента собирается scripts/daemon-errors.sh в
// daemon-errors.txt. Тест прогоняет каждый через errHuman и требует,
// чтобы в ответе не осталось слов, которые человеку ничего не говорят.
// Исключение одно: строки разговора программы с программой — они
// помечаются «внутренняя ошибка», и показать их как есть честно.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/errors.dart';
import 'package:xfloat/i18n.dart';
import 'package:xfloat/tabs.dart';

/// Слова, за которыми человек не видит ни причины, ни действия.
const _jargon = [
  'DEK', 'SPKI', 'cdhash', 'чанк', 'base64', 'ASN.1', 'AEAD', 'brotli',
  'nonce', 'DER', 'C_Get', 'stdin', 'trust_seen', 'pin_target', 'confirm=true',
];

void main() {
  final lines = File('test/daemon-errors.txt')
      .readAsLinesSync()
      .where((l) => l.trim().isNotEmpty)
      .toList();

  test('список ошибок агента не пуст', () {
    expect(lines.length, greaterThan(100));
  });

  test('жаргон не доходит до человека', () {
    // Таблица образцов живёт в СЛУЖБЕ (rust/agent/src/errcode.rs) — там
    // же, где сами сообщения. Читаем её оттуда и проходим тот же путь,
    // что и в жизни: текст → код → фраза словаря.
    final table = _serviceTable();
    final leaked = <String>[];
    for (final raw in lines) {
      final code = table.entries
          .firstWhere((e) => raw.contains(e.key),
              orElse: () => const MapEntry('', ''))
          .value;
      final out = code.isEmpty
          ? errHuman(raw)
          : errOf({'code': code, 'error': raw});
      // Внутренняя ошибка показывается как есть — это наш баг, и текст
      // нужен для починки; человеку он честно назван внутренним.
      if (out.startsWith(tr('e_internal'))) continue;
      for (final j in _jargon) {
        if (out.toLowerCase().contains(j.toLowerCase())) {
          leaked.add('$raw → $out');
          break;
        }
      }
    }
    expect(leaked, isEmpty,
        reason: 'добавьте образец в rust/agent/src/errcode.rs '
            'и фразу в lib/i18n.dart:\n${leaked.join('\n')}');
  });

  /// Договор с обратной стороны: КАЖДЫЙ код, который служба умеет
  /// прислать, обязан иметь фразу в словаре.
  ///
  /// В службе стоит парный тест — он следит, что образцы не отвалились
  /// от сообщений. Вместе они закрывают дыру целиком: там нельзя
  /// переименовать сообщение, здесь нельзя забыть перевод.
  test('каждый код службы знает словарь', () {
    final unknown = <String>[];
    // Таблица образцов — не единственный источник кодов: часть служба
    // шлёт литералом, минуя её (отказ белого списка рождается ДО того,
    // как есть что переводить). Такой код проходил мимо обеих проверок
    // — ровно та дыра, ради которой договор и заводился.
    final codes = {..._serviceTable().values, ..._literalCodes()};
    for (final code in codes) {
      if (tr(code) == code) unknown.add(code);
    }
    expect(unknown, isEmpty,
        reason: 'служба пришлёт эти коды, а словарь их не знает:\n'
            '${unknown.join('\n')}');
  });

  test('совет человеку не объявляется внутренней ошибкой', () {
    // Имена полей протокола строчные (`pin`, `token`), а человеку мы
    // пишем «PIN» — так эта штука и называется на клавиатуре. Пока
    // правило не различало регистр, совет «нужен PIN токена — заводской
    // 12345678» приезжал как «Внутренняя ошибка»: действие человека
    // объявлялось нашим багом.
    for (final human in [
      'нужен PIN токена — заводской 12345678, если его не меняли',
      'нужен PIN резервного токена — своего PIN у него нет общего с ключом',
    ]) {
      expect(errHuman(human).startsWith(tr('e_internal')), isFalse,
          reason: 'это совет человеку, а не наш баг: $human');
    }
    // А разговор программы с программой по-прежнему помечается.
    for (final inner in ['нужен cdhash', 'нужны old и new', 'нужен ops']) {
      expect(errHuman(inner).startsWith(tr('e_internal')), isTrue,
          reason: 'это протокол, человеку показывать нечего: $inner');
    }
  });

  test('пусто и мусор не роняют переводчик', () {
    expect(errHuman(null), tr('failed'));
    expect(errHuman(''), tr('failed'));
    expect(errHuman('   '), tr('failed'));
    expect(errHuman(42), '42');
  });

  test('код старше текста', () {
    // Пришёл код — текст службы не смотрим вовсе. Ради этого всё и
    // затевалось: правка слова в службе перевод больше не ломает.
    expect(errOf({'code': 'e_locked', 'error': 'что угодно другое'}),
        tr('e_locked'));
  });

  test('незнакомый код не проглатывается', () {
    // Служба назвала код, которого мы не знаем, — показываем текст, а не
    // сам код: человеку от слова «e_wat» пользы нет.
    expect(errOf({'code': 'e_wat', 'error': 'текст службы'}), 'текст службы');
  });

  test('человеческие тексты остаются как есть', () {
    // Не всё надо переводить: русская фраза демона уже говорит человеку
    // и причину, и что делать.
    expect(errHuman('это тот же ключ — синхронизировать не с чем'),
        'это тот же ключ — синхронизировать не с чем');
  });

  test('ошибка с адресом открывается кнопкой, а не подсказкой', () {
    // Текст, называющий место («Настройки → Telegram»), всё равно
    // отправляет искать. У таких ошибок есть вкладка, и всплывашка
    // рисует кнопку «Открыть».
    //
    // Сравниваем с ИМЕНАМИ из Tabs, а не с числами. Числа здесь уже
    // дважды закрепляли ошибку вместо того, чтобы её ловить: сперва
    // стояла единица («Ключи») там, где синк давно переехал в «Рабочее
    // место»; потом семёрка («Настройки») пережила появление новой
    // вкладки и стала указывать на Справку — и тест этого не заметил,
    // потому что сверял число с числом.
    expect(errTabFor(tr('e_tg')), Tabs.set);
    expect(errTabFor(tr('e_no_ssh')), Tabs.set);
    expect(errTabFor(tr('e_gs')), Tabs.work);
    expect(errTabFor(tr('e_gs_auth')), Tabs.work);
    expect(errTabFor(tr('e_pin_bad')), isNull);
    for (final key in ['e_tg', 'e_gs', 'e_many_keys']) {
      expect(tr(key).contains('→'), isFalse, reason: '$key: кнопка есть, стрелка лишняя');
    }
  });

  test('замок и PIN ведут к действию', () {
    // Путь как в жизни: служба присылает текст И код, окно берёт фразу
    // по коду. Коды тут не выдуманы — взяты из таблицы самой службы.
    final table = _serviceTable();
    String go(String raw) {
      final code = table.entries
          .firstWhere((e) => raw.contains(e.key),
              orElse: () => const MapEntry('', ''))
          .value;
      return errOf({'code': code, 'error': raw});
    }

    expect(go('заблокировано'), tr('e_locked'));
    expect(go('PIN не принят'), tr('e_pin_bad'));
    expect(go('в SPKI нет открытой точки'), tr('e_vault_broken'));
    // Разговор программы с программой кода не имеет и приезжает как
    // есть — честно помеченный внутренней ошибкой.
    expect(go('нужен cdhash').startsWith(tr('e_internal')), isTrue);
  });
}

/// Коды, которые служба присылает литералом, минуя таблицу образцов.
Set<String> _literalCodes() {
  final out = <String>{};
  for (final f in Directory('../rust/agent/src').listSync(recursive: true)) {
    if (f is! File || !f.path.endsWith('.rs')) continue;
    for (final m in RegExp(r'"code":\s*"(e_[a-z0-9_]+)"')
        .allMatches(f.readAsStringSync())) {
      out.add(m.group(1)!);
    }
  }
  return out;
}

/// Таблица образцов из службы: (образец → код).
Map<String, String> _serviceTable() {
  final src = File('../rust/agent/src/errcode.rs').readAsStringSync();
  final rows = RegExp(r'\("((?:[^"\\]|\\.)*)",\s*"([a-z0-9_]+)"\)')
      .allMatches(src);
  final out = <String, String>{};
  for (final m in rows) {
    out[m.group(1)!.replaceAll(r'\"', '"')] = m.group(2)!;
  }
  return out;
}
