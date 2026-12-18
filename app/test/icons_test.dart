// Каждый значок обязан РАЗБИРАТЬСЯ тем же кодом, каким его рисует окно.
//
// Файл на месте и файл рисуется — разные вещи: неподдержанный элемент
// внутри SVG даёт пустой квадрат, и заметить это можно только глазами на
// живом окне. Значков полсотни, смотреть их руками никто не станет.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_svg/flutter_svg.dart';

void main() {
  test('все значки разбираются и не пустые', () async {
    final dir = Directory('assets/icons');
    final files = dir.listSync().whereType<File>()
        .where((f) => f.path.endsWith('.svg')).toList()
      ..sort((a, b) => a.path.compareTo(b.path));
    expect(files, isNotEmpty, reason: 'значков не нашлось вовсе');

    final broken = <String>[];
    final empty = <String>[];
    for (final f in files) {
      final name = f.uri.pathSegments.last;
      try {
        final pic = await vg.loadPicture(SvgStringLoader(f.readAsStringSync()), null);
        // Нулевой размер — значок разобрался, но рисовать нечего.
        if (pic.size.isEmpty) empty.add(name);
        pic.picture.dispose();
      } catch (e) {
        broken.add('$name: $e');
      }
    }
    expect(broken, isEmpty, reason: 'не разбираются:\n${broken.join('\n')}');
    expect(empty, isEmpty, reason: 'разобрались пустыми: ${empty.join(', ')}');
  });

  test('линии значков не тоньше 1.8', () {
    final thin = <String>[];
    for (final f in Directory('assets/icons').listSync().whereType<File>()) {
      if (!f.path.endsWith('.svg')) continue;
      final src = f.readAsStringSync();
      for (final m in RegExp(r'stroke-width="([0-9.]+)"').allMatches(src)) {
        final w = double.parse(m.group(1)!);
        if (w < 1.8) thin.add('${f.uri.pathSegments.last}: $w');
      }
    }
    expect(thin, isEmpty, reason: 'слишком тонкие линии:\n${thin.join('\n')}');
  });
}
