// Канал ssh-agent на Windows: окно и служба обязаны считать одно и то же
// имя (plat.rs::pipe_user_suffix, тест kanal_ssh_imya_polzovatelya — те же
// примеры), а в ssh_config писать его прямыми косыми.
import 'package:flutter_test/flutter_test.dart';
import 'package:xfloat/platform.dart';

void main() {
  test('хвост имени канала — как у службы', () {
    expect(pipeUser('anna'), 'anna');
    expect(pipeUser('Анна Б'), 'Анна_Б');
    expect(pipeUser(r'DOM\user'), 'DOM_user');
    expect(pipeUser('a.b-c_d'), 'a.b-c_d');
    expect(pipeUser('  '), 'user');
    expect(pipeUser('x"y\'z'), 'x_y_z');
  });

  test('канал в ssh_config — прямыми косыми', () {
    expect(sshCfgForm(r'\\.\pipe\xfloat-ssh-agent-anna'), '//./pipe/xfloat-ssh-agent-anna');
    expect(sshCfgForm('/tmp/a.sock'), '/tmp/a.sock');
  });
}
