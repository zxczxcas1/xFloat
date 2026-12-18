// Баннер напоминания: сказать про непокрытый риск, но не надоесть.
//
// Правило то же, что у демона (rust/agent/src/remind.rs): показываем
// САМОЕ важное и по одному. Список из пяти предупреждений человек
// закрывает не читая — и следующее, настоящее, пропустит.
//
// Закрыть можно двумя способами, и оба нужны: «позже» — если сейчас не
// до того, «больше не показывать» — если пункт человеку не нужен вовсе
// (нет второго ключа и не планируется). Молча игнорировать выбор нельзя,
// иначе баннер превращается в шум, от которого учатся отмахиваться.
import 'package:material_ui/material_ui.dart';

import '../app_model.dart';
import '../i18n.dart';
import '../theme.dart';
import 'ui.dart';

class Reminder {
  final String id, title, text, weight;
  final String? fix;
  const Reminder({
    required this.id,
    required this.title,
    required this.text,
    required this.weight,
    this.fix,
  });

  static Reminder from(Map<String, dynamic> m) => Reminder(
        id: m['id'] as String? ?? '',
        title: m['title'] as String? ?? '',
        text: m['text'] as String? ?? '',
        weight: m['weight'] as String? ?? 'hygiene',
        fix: m['fix'] as String?,
      );
}

/// Верхний баннер: одно напоминание, две кнопки закрытия и действие.
class ReminderBanner extends StatefulWidget {
  final AppModel model;
  /// Открыть мастер готовности НА НУЖНОМ ПУНКТЕ: id передаём, чтобы он
  /// встал первым, а не прятался под сделанным.
  final void Function(String id) onFix;
  const ReminderBanner({super.key, required this.model, required this.onFix});

  @override
  State<ReminderBanner> createState() => _ReminderBannerState();
}

class _ReminderBannerState extends State<ReminderBanner> {
  Reminder? _now;
  bool _asked = false;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final list = await widget.model.reminders();
    if (!mounted) return;
    setState(() {
      _asked = true;
      _now = list.isEmpty ? null : list.first;
    });
  }

  Future<void> _snooze(int? days) async {
    final id = _now?.id;
    if (id == null) return;
    setState(() => _now = null); // убираем сразу: ответ уже дан
    await widget.model.snoozeReminder(id, days);
    await _load(); // следующее по важности, если оно есть
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final r = _now;
    // Пока не спросили — ничего не занимаем: пустой блок дёргал бы
    // раскладку при появлении.
    if (!_asked || r == null) return const SizedBox.shrink();

    final color = switch (r.weight) {
      'blocking' => t.crit,
      'risk' => t.warn,
      _ => t.ink3,
    };
    return Container(
      margin: const EdgeInsets.only(bottom: 11),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: color.withValues(alpha: .1),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: color.withValues(alpha: .42)),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Icon(Icons.info_outline_rounded, size: 17, color: color),
          const SizedBox(width: 9),
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(r.title, style: ui(t, 12.5, weight: 600, color: color)),
              const SizedBox(height: 3),
              Text(r.text, style: ui(t, 11.5, color: t.ink2)),
            ]),
          ),
        ]),
        const SizedBox(height: 10),
        Wrap(spacing: 7, runSpacing: 7, children: [
          if (r.fix != null)
            // «Настроить» тут было омонимом на шесть значений; кнопка
            // ведёт в список готовности к ЭТОМУ пункту — так и скажем.
            Btn(tr('rm_fix'), solid: true, onTap: () {
              widget.onFix(r.fix ?? r.id);
              _load();
            }),
          Btn(tr('rm_week'), onTap: () => _snooze(7)),
          // «Больше не показывать» — только для того, что человек вправе
          // не делать. Блокирующее (заводской PIN, нет демона) прячется
          // лишь на срок: спрятать дыру одним нажатием нельзя.
          if (r.weight != 'blocking')
            Btn(tr('rm_never'), quiet: true, onTap: () => _snooze(null)),
        ]),
      ]),
    );
  }
}
