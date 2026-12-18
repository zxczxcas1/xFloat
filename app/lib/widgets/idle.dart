// «Человек ничего не делает» — один признак на всё окно.
//
// Декоративные анимации (живой фон, парение и «дыхание» ключа) под
// стеклом с размытием перерисовывают всё окно каждый кадр: открытое без
// дела окно ело ~19% CPU на Маке и ~290% на Linux без ускорения графики.
// Через 20 с без мыши и клавиш они замирают; любое движение — оживают.
// То, что зовёт человека к действию (ждём касания ключа), не замирает.
import 'dart:async';

import 'package:flutter/gestures.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// true — человек рядом (двигал мышью или жал клавиши недавно).
final uiAwake = ValueNotifier<bool>(true);

const _idleAfter = Duration(seconds: 20);
Timer? _idle;
bool _installed = false;

/// Слушать мышь и клавиатуру всего окна. Звать один раз после
/// WidgetsFlutterBinding.ensureInitialized().
void installIdleWatch() {
  if (_installed) return;
  _installed = true;
  GestureBinding.instance.pointerRouter.addGlobalRoute((_) => _poke());
  HardwareKeyboard.instance.addHandler((_) {
    _poke();
    return false;
  });
  _poke();
}

void _poke() {
  _idle?.cancel();
  _idle = Timer(_idleAfter, () => uiAwake.value = false);
  if (!uiAwake.value) uiAwake.value = true;
}
