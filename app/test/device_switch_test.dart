import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/models.dart';

void main() {
  test('рабочая — токен, в порту ключ: ворота обязаны предложить ключ', () {
    final s = DaemonStatus.from({
      'ok': true,
      'state': 'locked',
      'present': false,
      'device': 'rutoken',
      'ports': {'yubikeys': 1, 'rutokens': 0},
    });
    expect(s.gate, Gate.noKey);
    expect(s.otherDeviceInPort, isTrue);
  });

  test('рабочая — ключ, в порту токен: предлагаем токен', () {
    final s = DaemonStatus.from({
      'ok': true,
      'state': 'locked',
      'present': false,
      'device': 'yubikey',
      'ports': {'yubikeys': 0, 'rutokens': 2},
    });
    expect(s.gate, Gate.noKey);
    expect(s.otherDeviceInPort, isTrue);
  });

  test('портов пусто — предлагать нечего', () {
    final s = DaemonStatus.from({
      'ok': true,
      'state': 'locked',
      'present': false,
      'device': 'rutoken',
      'ports': {'yubikeys': 0, 'rutokens': 0},
    });
    expect(s.otherDeviceInPort, isFalse);
  });
}
