import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/models.dart';

void main() {
  test('деление на рабочие и служебные ничего не теряет', () {
    final list = [
      VaultRecord.from({'name': 'сайт', 'category': 'web'}),
      VaultRecord.from({'name': 'git-sync-token', 'category': 'Сервисы', 'service': true}),
      VaultRecord.from({'name': 'сервер', 'category': 'srv'}),
    ];
    final (work, svc) = splitService(list);
    expect(work.length + svc.length, list.length);
    expect(svc.single.name, 'git-sync-token');
    expect(work.any((r) => r.service), isFalse);
  });

  test('флаг службы читается из ответа службы, отсутствие — не служебная', () {
    expect(VaultRecord.from({'name': 'a', 'category': 'web', 'service': true}).service, isTrue);
    expect(VaultRecord.from({'name': 'b', 'category': 'web'}).service, isFalse);
  });
}
