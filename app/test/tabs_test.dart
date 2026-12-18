// Номера вкладок не должны разъезжаться с рельсом.
//
// Это уже случалось дважды, и оба раза наружу выходило одинаково: кнопка
// «Открыть» в ошибке уносила человека не туда, куда обещала. Сперва синк
// переехал из «Ключей» в «Рабочее место», а номер в errors.dart остался
// прежним. Потом между Справкой и Настройками добавилась вкладка, и
// записанное «7 Настройки» стало Справкой — на неё и вела кнопка про
// ключ SSH.
//
// Читать проверку глазами бесполезно: и там и там стоят правдоподобные
// числа, а неправда — в том, что они означают. Поэтому сверяем не глазами,
// а счётом: сколько строк в рельсе, столько и имён.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/tabs.dart';

void main() {
  test('каждая вкладка достижима из рельса или открывается экраном', () {
    final shell = File('lib/screens/shell.dart').readAsStringSync();
    for (final name in ['res', 'keys', 'rot', 'srv', 'play', 'work', 'help', 'set',
        'web', 'rdp', 'smb', 'api', 'access', 'comm', 'people']) {
      expect(shell.contains('Tabs.$name'), isTrue, reason: 'вкладка Tabs.$name не упомянута в shell.dart');
    }
  });

  test('Секреты — отдельным блоком на самом верху рельса', () {
    final shell = File('lib/screens/shell.dart').readAsStringSync();
    String table(String name) =>
        RegExp('static const $name = \\[(.*?)\\];', dotAll: true).firstMatch(shell)?.group(1) ?? '';
    expect(table('_vault'), contains('Tabs.res'));
    for (final other in ['_enter', '_store', '_low']) {
      expect(table(other), isNot(contains('Tabs.res')), reason: 'Секреты попали в $other');
    }
    final blocks = RegExp(r'get _blocks => \[\s*(\w+)').firstMatch(shell)?.group(1);
    expect(blocks, '_vault', reason: 'первым блоком рельса обязан идти _vault');
  });

  test('AI — под «Связью» в её блоке; Люди — в _store: Ключи, Люди, Обмен, Смена паролей', () {
    final shell = File('lib/screens/shell.dart').readAsStringSync();
    List<String?> tabsOf(String name) {
      final body = RegExp('static const $name = \\[(.*?)\\];', dotAll: true).firstMatch(shell)?.group(1) ?? '';
      return RegExp(r'Tabs\.(\w+)').allMatches(body).map((m) => m.group(1)).toList();
    }
    expect(tabsOf('_comm'), ['comm', 'access']);
    expect(tabsOf('_store'), ['keys', 'people', 'work', 'rot']);
  });

  test('имена вкладок идут подряд и не повторяются', () {
    const all = [
      Tabs.res, Tabs.keys, Tabs.rot, Tabs.srv, Tabs.play,
      Tabs.work, Tabs.help, Tabs.set, Tabs.web, Tabs.rdp, Tabs.smb, Tabs.api,
      Tabs.access, Tabs.comm, Tabs.people,
    ];
    expect(all.length, Tabs.count, reason: 'список в тесте отстал от Tabs');
    expect(all.toSet().length, all.length, reason: 'два имени с одним номером');
    final sorted = [...all]..sort();
    expect(sorted, List.generate(Tabs.count, (i) => i),
        reason: 'номера обязаны идти подряд от нуля: по ним switch в shell.dart');
  });

  test('нигде в интерфейсе вкладка не открывается цифрой', () {
    // Цифра в openTab — та же мина, что и в разборе ошибок, только
    // разбросанная по экранам. Их было девять в пяти файлах, и две
    // говорили `openTab(7); // Настройки` — а семёрка это Справка. Обе
    // стояли в мастере рабочего места: человек жал «перейти в
    // настройки» и попадал в справку.
    final bad = <String>[];
    for (final f in Directory('lib').listSync(recursive: true)) {
      if (f is! File || !f.path.endsWith('.dart')) continue;
      for (final m in RegExp(r'openTab\(\s*\d').allMatches(f.readAsStringSync())) {
        bad.add('${f.path}: ${m.group(0)}');
      }
    }
    expect(bad, isEmpty,
        reason: 'вкладка открывается цифрой — пишите Tabs.<имя>:\n${bad.join('\n')}');
  });

  test('в разборе ошибок нет вкладок цифрами', () {
    final errors = File('lib/errors.dart').readAsStringSync();
    final goto = RegExp(r"const Map<String, int> _goto = \{(.*?)\};", dotAll: true)
        .firstMatch(errors)
        ?.group(1);
    expect(goto, isNotNull, reason: 'не нашёлся список переходов _goto');
    // Число справа от двоеточия — это и есть зашитый номер вкладки.
    final digits = RegExp(r":\s*\d+\s*,").allMatches(goto!).length;
    expect(digits, 0,
        reason: 'вкладка записана цифрой — так она и разъезжается. Пишите Tabs.<имя>');
  });
}
