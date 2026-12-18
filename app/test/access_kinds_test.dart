// Тип доступа, который можно ВЫБРАТЬ в форме, карточка обязана уметь
// ОТКРЫТЬ.
//
// Списки живут врозь и разойтись могут молча: `_methodKinds` в
// record_form.dart перечисляет, что человеку предлагают выбрать, а
// `switch (a.kind)` в `_accessLaunchers` (vault_pane.dart) решает, чем
// это открывать. Добавили тип в форму, забыли в switch — доступ заводится
// и остаётся без единой кнопки запуска: заведён и молча бесполезен.
//
// Это та же болезнь, что у acts_test: глазами оба списка выглядят
// полными, поэтому сверяем счётом.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('каждый тип доступа из формы умеет открываться', () {
    final form = File('lib/screens/record_form.dart').readAsStringSync();
    final decl = RegExp(r'_methodKinds\s*=\s*\[([^\]]*)\]').firstMatch(form);
    expect(decl, isNotNull,
        reason: 'не нашёлся _methodKinds — сменился формат объявления');
    final kinds = RegExp(r"'([a-z]+)'")
        .allMatches(decl!.group(1)!)
        .map((m) => m.group(1)!)
        .toSet();
    expect(kinds, isNotEmpty, reason: 'список типов доступа пуст');

    final pane = File('lib/screens/vault_pane.dart').readAsStringSync();
    final fn = RegExp(r'_accessLaunchers\(Access a\)[\s\S]*?return list\.where')
        .firstMatch(pane);
    expect(fn, isNotNull,
        reason: 'не нашлась _accessLaunchers — сменилось имя или тело');
    final handled = RegExp(r"'([a-z]+)' =>")
        .allMatches(fn!.group(0)!)
        .map((m) => m.group(1)!)
        .toSet();

    // «web» разбирает ветка по умолчанию (`_`), своей строки у него нет.
    final orphan = kinds.difference(handled).difference({'web'}).toList()
      ..sort();
    expect(orphan, isEmpty,
        reason: 'тип доступа можно выбрать, но открыть его нечем — '
            'у него не будет ни одной кнопки запуска: ${orphan.join(', ')}');
  });
}
