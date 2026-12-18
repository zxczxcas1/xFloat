// Ни одна запись не должна пропасть из списка.
//
// Группировка перебирала ключи справочника категорий и раскладывала
// записи по ним. Запись с ЧУЖОЙ категорией не попадала никуда: она есть
// в Vault, счётчик её считает, поиск находит — а на экране её нет. Так
// бывает после переноса или синка с машины, где справочники другие:
// записи приезжают раньше словарей.
//
// Молча спрятать запись с секретом — худший исход из возможных, поэтому
// правило проверяется отдельно от экрана.
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/models.dart';

VaultRecord _rec(String name, String cat) =>
    VaultRecord(name, cat, 'norm', '', null, const []);

void main() {
  test('каждая запись попадает в какую-нибудь группу', () {
    final list = [
      _rec('своя', catStore.keys.first),
      _rec('чужая', 'категория-которой-нет'),
      _rec('ещё чужая', 'другая-чужая'),
    ];
    final groups = groupIdsFor(list).toSet();
    for (final r in list) {
      expect(groups.contains(r.category), isTrue,
          reason: '«${r.name}» с категорией «${r.category}» не попала ни в одну группу');
    }
  });

  test('известные категории идут первыми, чужие следом', () {
    final list = [_rec('чужая', 'zzz-чужая'), _rec('своя', catStore.keys.first)];
    final ids = groupIdsFor(list);
    expect(ids.indexOf(catStore.keys.first) < ids.indexOf('zzz-чужая'), isTrue);
  });

  test('чужая категория не повторяется, даже если записей несколько', () {
    final list = [_rec('а', 'одна-и-та-же'), _rec('б', 'одна-и-та-же')];
    final ids = groupIdsFor(list);
    expect(ids.where((e) => e == 'одна-и-та-же').length, 1);
  });
}
