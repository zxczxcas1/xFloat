// Сломанный синк: служба ГОВОРИТ, а окно это слышит.
//
// Класс ошибки — «вечная загрузка»: автосинк тихо отказывал каждую
// минуту (токен-запись пережила пересоздание Vault), и окно крутило
// молча, не зная почему. Теперь служба отдаёт ошибку полем `sync` в
// состоянии, а окно обязано показать её пунктом с действием. Тест
// держит канал: поле читается, его отсутствие не ломает старую службу.
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/models.dart';

void main() {
  test('ошибка синка доезжает до экрана', () {
    final s = DaemonStatus.from({
      'ok': true,
      'state': 'unlocked',
      'records': 0,
      'sync': {
        'on': true,
        'auto': true,
        'error': 'записи «git-токен» с токеном нет в Vault — '
            'настройте синхронизацию заново',
      },
    });
    expect(s.gate, Gate.unlocked);
    expect(s.syncOn, isTrue);
    expect(s.syncError, contains('git-токен'));
  });

  test('здоровый синк — без ошибки', () {
    final s = DaemonStatus.from({
      'ok': true,
      'state': 'unlocked',
      'records': 3,
      'sync': {'on': true, 'auto': true, 'error': null},
    });
    expect(s.syncOn, isTrue);
    expect(s.syncError, isNull);
  });

  test('старая служба без поля sync читается как «не настроено»', () {
    final s = DaemonStatus.from({'ok': true, 'state': 'unlocked', 'records': 1});
    expect(s.syncOn, isFalse);
    expect(s.syncError, isNull);
  });

  test('на замке поле тоже читается: ошибка конфига не прячется за замком', () {
    final s = DaemonStatus.from({
      'ok': true,
      'state': 'locked',
      'present': true,
      'sync': {'on': true, 'auto': false, 'error': null},
    });
    expect(s.gate, Gate.locked);
    expect(s.syncOn, isTrue);
  });
}
