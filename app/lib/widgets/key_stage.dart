import 'dart:async';

import 'package:flutter/foundation.dart';

/// Один запрос PIN к сцене.
class PinAsk {
  final String title, sub;
  final bool token;
  /// Звать ли Touch ID само. Нет — когда запрос начало не окно и не
  /// браузер (агент ИИ): палец по привычке не должен подтверждать то,
  /// чего человек не начинал. Кнопка Touch ID остаётся.
  final bool autoBio;
  final Completer<List<int>?> done = Completer();
  PinAsk(this.title, this.sub, this.token, {this.autoBio = true});
}

/// Очередь запросов PIN и пауза после ввода. Один на окно.
class KeyStage extends ChangeNotifier {
  KeyStage._();
  static final KeyStage instance = KeyStage._();

  /// Сцену держит TouchLayer; без него (тесты, ранний старт) askPin
  /// открывает обычный диалог.
  bool attached = false;

  final List<PinAsk> _queue = [];
  PinAsk? get current => _queue.isEmpty ? null : _queue.first;

  /// После ввода PIN — короткая пауза «проверяю»: служба идёт к ключу, и
  /// касание (если оно нужно) начнётся через долю секунды. Без паузы между
  /// падом и сценой касания мелькал экран под ними.
  DateTime? _lingerUntil;
  Timer? _lingerTimer;
  bool get lingering =>
      _lingerUntil != null && DateTime.now().isBefore(_lingerUntil!);

  Future<List<int>?> ask(String title, String sub,
      {bool token = false, bool autoBio = true}) {
    final a = PinAsk(title, sub, token, autoBio: autoBio);
    _queue.add(a);
    notifyListeners();
    return a.done.future;
  }

  /// Ответ на текущий запрос. `null` — отмена.
  void answer(List<int>? digits) {
    if (_queue.isEmpty) return;
    final a = _queue.removeAt(0);
    if (digits != null) {
      _lingerUntil = DateTime.now().add(const Duration(milliseconds: 1800));
      _lingerTimer?.cancel();
      _lingerTimer = Timer(const Duration(milliseconds: 1850), () {
        _lingerUntil = null;
        notifyListeners();
      });
    }
    if (!a.done.isCompleted) a.done.complete(digits);
    notifyListeners();
  }

  /// Касание началось — пауза больше не нужна, дальше ведёт касание.
  void endLinger() {
    if (_lingerUntil == null) return;
    _lingerUntil = null;
    _lingerTimer?.cancel();
  }
}
