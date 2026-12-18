// Теги как папки: дерево, путь назад и переименование целой папки.
//
// Правило переименования продублировано в службе (`tag_renamed`) — агент
// переименовывает папки через MCP, окно — своим пакетом правок. Если два
// правила разойдутся, одна и та же команда даст разный Vault в
// зависимости от того, кто её отдал; поэтому граница «только по /»
// проверяется здесь теми же примерами, что и в службе.
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/models.dart';
import 'package:xfloat/screens/audit_sheet.dart';
import 'package:xfloat/widgets/kit.dart';

VaultRecord _r(String name, String? tag) =>
    VaultRecord(name, 'srv', 'norm', '', tag, const ['pass'], '');

void main() {
  test('части пути без пустых и пробелов по краям', () {
    expect(tagSegs(' Работа / Demo//Прод/ '), ['Работа', 'Demo', 'Прод']);
    expect(tagSegs(''), isEmpty);
  });

  test('папка содержит себя и всё под собой, но не соседей с тем же началом', () {
    expect(inFolder('Работа/Серверы', ['Работа']), isTrue);
    expect(inFolder('Работа', ['Работа']), isTrue);
    expect(inFolder('РаботаX/Серверы', ['Работа']), isFalse);
    expect(inFolder('Дом', ['Работа']), isFalse);
    expect(inFolder('Дом', const []), isTrue);
  });

  test('вложенные папки уровня — со счётом записей', () {
    const paths = ['Работа/Demo/Прод', 'Работа/Demo/Тест', 'Работа/Офис', 'Работа', 'Дом'];
    expect(folderKids(paths, const []), {'Работа': 4, 'Дом': 1});
    expect(folderKids(paths, ['Работа']), {'Demo': 2, 'Офис': 1});
    expect(folderKids(paths, ['Работа', 'Demo']), {'Прод': 1, 'Тест': 1});
    expect(folderKids(paths, ['Дом']), isEmpty);
  });

  test('переименование — по границе «/», как у службы', () {
    const f = 'Работа/Серверы';
    const t = 'Работа/Demo/Прод';
    expect(tagRenamed('Работа/Серверы', f, t), t);
    expect(tagRenamed('Работа/Серверы/Старые', f, t), 'Работа/Demo/Прод/Старые');
    expect(tagRenamed('Работа/СерверыX', f, t), isNull);
    expect(tagRenamed('Дом', f, t), isNull);
    expect(tagRenamed('Дом', '', t), isNull);
  });

  test('путь записи — имя из словаря или сам тег; известны и предки', () {
    final saved = tagStore;
    tagStore = {'work': CatMeta(0, 'Работа')};
    try {
      expect(recTagPath(_r('a', 'work')), 'Работа');
      expect(recTagPath(_r('b', 'Дом/Сеть')), 'Дом/Сеть');
      expect(recTagPath(_r('c', null)), '');
      expect(knownFolders([_r('b', 'Дом/Сеть')]), {'Дом', 'Дом/Сеть', 'Работа'});
      // Путь, совпавший с именем словаря, ссылается на его id: старые
      // записи и так на него указывают, новые не должны расходиться.
      expect(tagForPath('Работа'), 'work');
      expect(tagForPath('Работа/Прод'), 'Работа/Прод');
    } finally {
      tagStore = saved;
    }
  });

  test('журнал ИИ: Telegram, MCP и действия агента под его именем', () {
    bool ai(String ev, {String client = '', String who = ''}) =>
        aiRelated({'ev': ev, 'client': client, 'who': who});
    for (final ev in ['mcp_add', 'mcp_delete', 'mcp_move', 'mcp_secret_set',
        'mcp_tag_rename', 'ai_confirm', 'ai_use', 'tg_read', 'tg_send', 'tg_login', 'tg_logout']) {
      expect(ai(ev), isTrue, reason: ev);
    }
    expect(ai('ssh_sign', client: 'ai:Claude Code'), isTrue);
    expect(ai('key_grant', client: 'ai:Claude Code'), isTrue);
    expect(ai('ssh_sign', client: 'ssh'), isFalse);
    expect(ai('key_grant', client: 'app', who: 'app'), isFalse);
  });
}
