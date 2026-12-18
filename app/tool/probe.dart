// Проверка клиента против живого демона без UI: dart run tool/probe.dart
// ignore_for_file: avoid_print
import 'package:xfloat/daemon/client.dart';

Future<void> main() async {
  final c = DaemonClient();
  print('сокет: ${DaemonClient.socketPath()}');
  final st = await c.ask({'action': 'status'});
  print('status → $st');
  final list = await c.list();
  print('list   → ${list.length} записей: ${[for (final r in list) '${r.name}(${r.tier})'].join(', ')}');
}
