// Версия окна вкомпилирована константой, и разъехаться с pubspec ей
// проще простого: релиз правит один файл, про второй забывают. Тогда
// окно уверенно показывает не ту версию, что установлена, — а показано
// оно ровно затем, чтобы ловить такие расхождения.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/version.dart';

void main() {
  test('версия окна совпадает с pubspec', () {
    final y = File('pubspec.yaml').readAsStringSync();
    final m = RegExp(r'^version:\s*([0-9.]+)', multiLine: true).firstMatch(y);
    expect(m, isNotNull, reason: 'в pubspec.yaml нет строки version:');
    expect(appVersion, m!.group(1),
        reason: 'поправьте app/lib/version.dart или app/pubspec.yaml');
  });
}
