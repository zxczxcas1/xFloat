// Каждое действие, которое присылает служба, окно обязано уметь.
//
// Готовность рабочего места устроена так: служба перечисляет шаги и к
// каждому прикладывает кнопку — «почини вот этим действием». Список
// действий живёт в readiness.rs, а разбирает их окно: часть сама
// (мастера), часть отдаёт бинарю.
//
// Разойтись эти два списка могут молча. Так и вышло с «Настроить второй
// канал»: служба слала telegram_wizard, окно такого случая не знало и
// падало в default — человек нажимал кнопку на шаге и получал
// «внутренняя ошибка». Честно, но настроить канал было нечем.
//
// Сверяем счётом, а не глазами: глазами оба списка выглядят полными.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('у каждого действия службы есть обработчик в окне', () {
    final readiness =
        File('../rust/agent/src/readiness.rs').readAsStringSync();
    // Act::new(<подпись>, "fix", "<действие>") — берём третий аргумент.
    final sent = RegExp(r'Act::new\([^;]*?"fix",\s*"([a-z_]+)"')
        .allMatches(readiness)
        .map((m) => m.group(1)!)
        .toSet();
    expect(sent, isNotEmpty, reason: 'не нашлось ни одного действия — сменился формат Act::new');

    final handled = <String>{};
    for (final f in ['lib/screens/setup_pane.dart', 'lib/daemon/agent_bin.dart']) {
      final src = File(f).readAsStringSync();
      handled.addAll(RegExp(r"case '([a-z_]+)':")
          .allMatches(src)
          .map((m) => m.group(1)!));
    }

    final orphan = sent.difference(handled).toList()..sort();
    expect(orphan, isEmpty,
        reason: 'служба шлёт действия, которых окно не знает — кнопка шага '
            'упрётся в «внутренняя ошибка»:\n${orphan.join('\n')}');
  });
}
