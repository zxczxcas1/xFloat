// Отказ строгого режима: служба ГОВОРИТ, а окно это слышит.
//
// Раньше отказ был обрывом связи, и окно узнавало его по косвенному
// признаку — «сокет открылся, а ответа нет». Теперь служба присылает
// строку с кодом, и признак стал прямым. Тест держит оба пути: новую
// строку и старое молчание — служба может оказаться старее окна.
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/models.dart';

void main() {
  test('строка отказа читается как отказ, а не как неудачный запрос', () {
    final s = DaemonStatus.from({
      'ok': false,
      'code': 'e_trust_denied',
      'daemon': 'rejected',
      'file': '/tmp/trust.json',
      'renewed': const [],
    });
    expect(s.gate, Gate.rejected);
    // Пары нет — значит стучится кто-то незнакомый, и объяснять про
    // обновление было бы враньём.
    expect(s.updatedBuild, isFalse);
  });

  test('пара «было — стало» доезжает до экрана', () {
    // Это и есть ответ на главный вопрос запертого: не вторжение, а
    // своя же программа обновилась.
    final s = DaemonStatus.from({
      'ok': false,
      'code': 'e_trust_denied',
      'daemon': 'rejected',
      'renewed': const [
        {'label': '/opt/xfloat/xfloat', 'old': 'aaa', 'new': 'bbb'},
      ],
    });
    expect(s.gate, Gate.rejected);
    expect(s.updatedBuild, isTrue);
  });

  test('молчание старой службы по-прежнему читается отказом', () {
    final s = DaemonStatus.from({'ok': false, 'daemon': 'rejected'});
    expect(s.gate, Gate.rejected);
    expect(s.updatedBuild, isFalse);
  });
}
