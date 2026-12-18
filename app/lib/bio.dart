// Touch ID вместо ввода PIN (macOS). Копию PIN держит Secure Enclave
// (см. MainFlutterWindow.swift → BioPin): открыть её можно только этим
// Маком и только отпечатком. Касание ключа при этом остаётся.
//
// Главная опасность — устаревшая копия: сменили PIN с другой машины, а
// Touch ID подставляет старый. Три промаха запирают ключ, поэтому копию,
// которую карта хоть раз отвергла, выбрасываем СРАЗУ (см. app_model:
// pin_fail_at из статуса) и просим PIN руками.
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

class Bio {
  static const _ch = MethodChannel('xfloat/bio');

  /// Есть ли Touch ID и Secure Enclave на этой машине.
  static bool available = false;

  /// Запечатана ли копия PIN.
  static final enrolled = ValueNotifier<bool>(false);

  /// Когда в последний раз подставили PIN из Touch ID (секунды эпохи).
  static int lastUse = 0;

  /// Человек сам выключил Touch ID в Настройках — тогда не включаем его
  /// заново после ввода PIN. Флаг — файл рядом с копией: свойство ЭТОГО
  /// Мака, как и сама копия.
  static File get _off => File('${Platform.environment['HOME']}/Library/Application Support/secrets-yubikey/biopin-off');
  static bool get optedOut => Platform.isMacOS && _off.existsSync();
  static void setOptOut(bool off) {
    try {
      if (off) {
        _off.writeAsStringSync('');
      } else if (_off.existsSync()) {
        _off.deleteSync();
      }
    } catch (_) {}
  }

  /// Включить ли Touch ID сам после верного PIN: Мак с отпечатком, копии
  /// нет и человек от неё не отказывался.
  static bool get wantAuto => Platform.isMacOS && available && !enrolled.value && !optedOut;

  static Future<void> refresh() async {
    if (!Platform.isMacOS) return;
    try {
      final m = await _ch.invokeMapMethod<String, dynamic>('status');
      available = m?['available'] == true;
      enrolled.value = m?['enrolled'] == true;
    } catch (_) {
      available = false;
    }
  }

  /// Запечатать PIN под отпечаток. PIN к этому моменту уже проверен картой.
  static Future<bool> enroll(List<int> digits) async {
    try {
      final ok = await _ch.invokeMethod<bool>('enroll', {'pin': digits.join()}) == true;
      enrolled.value = ok;
      return ok;
    } catch (_) {
      return false;
    }
  }

  /// PIN по отпечатку. null — нет копии, отмена или копия умерла.
  static Future<List<int>?> unlock(String reason) async {
    if (!enrolled.value) return null;
    try {
      final r = await _ch.invokeMethod<String>('unlock', {'reason': reason});
      if (r == 'invalid') {
        enrolled.value = false;
        return null;
      }
      if (r == null || !RegExp(r'^\d{4,16}$').hasMatch(r)) return null;
      lastUse = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      return [for (final c in r.codeUnits) c - 48];
    } catch (_) {
      return null;
    }
  }

  static Future<void> clear() async {
    try {
      await _ch.invokeMethod('clear');
    } catch (_) {}
    enrolled.value = false;
  }
}
