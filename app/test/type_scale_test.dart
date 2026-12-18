// Ступеней размера — семь, и других быть не должно.
//
// Их было двадцать восемь: 11 и 11.5, 12 и 12.5, 13 и 13.5, 16 и 17.
// Глазом такую разницу не увидеть, но каждая лишняя ступень — ещё один
// способ, которым два соседних блока не совпадут. Ступени легко завести
// обратно одной правкой, поэтому их держит проверка, а не уговор.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/theme.dart';

void main() {
  test('размеры текста берутся только из ступеней', () {
    final bad = <String>[];
    final call = RegExp(r'\b(ui|mono)\(t, ([0-9]+(?:\.[0-9]+)?)');
    for (final f in Directory('lib')
        .listSync(recursive: true)
        .whereType<File>()
        .where((f) => f.path.endsWith('.dart'))) {
      final lines = f.readAsLinesSync();
      for (var i = 0; i < lines.length; i++) {
        for (final m in call.allMatches(lines[i])) {
          final size = double.parse(m.group(2)!);
          if (typeSteps.contains(size)) continue;
          bad.add('${f.path}:${i + 1} — ${m.group(1)}(t, $size)');
        }
      }
    }
    expect(bad, isEmpty,
        reason: 'размер не из ступеней $typeSteps:\n${bad.join('\n')}');
  });

  test('вес шрифта — только 400 или 600', () {
    final bad = <String>[];
    // Третий образец — про тернарник. Проверка ловила только вес,
    // написанный числом сразу после `weight:`, и пропускала
    // `weight: solid ? 600 : 500` — то есть ровно тот случай, что стоял
    // в общей кнопке и разошёлся с правилом.
    final w = RegExp(r'weight: ([0-9]{3})\b|FontWeight\.w([0-9]{3})\b'
        r'|weight:[^,;)]*?\?\s*(?:[0-9]{3})\s*:\s*([0-9]{3})\b');
    for (final f in Directory('lib')
        .listSync(recursive: true)
        .whereType<File>()
        .where((f) => f.path.endsWith('.dart'))) {
      final lines = f.readAsLinesSync();
      for (var i = 0; i < lines.length; i++) {
        for (final m in w.allMatches(lines[i])) {
          final v = m.group(1) ?? m.group(2) ?? m.group(3)!;
          if (v == '400' || v == '600') continue;
          bad.add('${f.path}:${i + 1} — $v');
        }
      }
    }
    expect(bad, isEmpty,
        reason: 'вес не 400 и не 600 (пятисотый от четырёхсотого на экране '
            'не отличить):\n${bad.join('\n')}');
  });
}
