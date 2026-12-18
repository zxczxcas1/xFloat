import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/widgets/kit.dart';

void main() {
  test('поиск прощает опечатки, но не находит лишнего', () {
    expect(fuzzyHit('Fogejo · git.example.com', 'forge'), isTrue);
    expect(fuzzyHit('🖥 Proxmox lab · 198.51.100.40', 'proxmx'), isTrue);
    expect(fuzzyHit('VSDesk · service.lab.example', 'vsdesk'), isTrue);
    expect(fuzzyHit('Plesk · 198.51.100.15', '100.15'), isTrue);
    expect(fuzzyHit('Telegram Bot', 'forge'), isFalse);
    expect(fuzzyHit('CRM Shop', 'crm'), isTrue);
    expect(fuzzyHit('CRM Shop', 'xyz'), isFalse);
    expect(fuzzyHit('Fogejo · git.example.com', 'for'), isTrue);
    expect(fuzzyHit('Fogejo · git.example.com', 'forg'), isTrue);
    expect(fuzzyHit('Proxmox', 'for'), isFalse); // первая буква другая
    expect(fuzzyHit('AdGuard', 'for'), isFalse);
  });
}
