import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:xfloat/theme.dart';

double _lum(Color c) {
  double f(double v) => v <= .03928
      ? v / 12.92
      : math.pow((v + .055) / 1.055, 2.4).toDouble();
  return .2126 * f(c.r) + .7152 * f(c.g) + .0722 * f(c.b);
}

double contrast(Color a, Color b) {
  final la = _lum(a), lb = _lum(b);
  final hi = la > lb ? la : lb, lo = la > lb ? lb : la;
  return (hi + .05) / (lo + .05);
}

void main() {
  const grandfathered = {
    ('brass', 'crit', 'surf3'): 4.1, // 4.19 — danger-текст на ховер-фоне
    ('brass', 'line', 'surf3'): 1.4, // фирменные едва заметные рамки
    ('brass', 'line', 'surf2'): 1.6,
    ('brass', 'line', 'surf'): 1.8,
    ('brass', 'accDim', 'surf3'): 2.5,
  };
  double need(String theme, String role, String bg, double normal) =>
      grandfathered[(theme, role, bg)] ?? normal;

  for (final m in themes) {
    final t = m.tk;
    final surfaces = {
      'ground': t.ground, 'surf': t.surf, 'surf2': t.surf2, 'surf3': t.surf3,
    };
    final textRoles = {
      'ink': t.ink, 'ink2': t.ink2, 'ink3': t.ink3,
      'acc': t.acc, 'ok': t.ok, 'warn': t.warn, 'crit': t.crit,
    };

    test('тема «${m.id}»: текст читается на всех поверхностях', () {
      for (final r in textRoles.entries) {
        for (final s in surfaces.entries) {
          final c = contrast(r.value, s.value);
          expect(c, greaterThanOrEqualTo(need(m.id, r.key, s.key, 4.5)),
              reason: '${m.id}: ${r.key} на ${s.key} = '
                  '${c.toStringAsFixed(2)} — текст ниже WCAG AA');
        }
      }
    });

    test('тема «${m.id}»: solid-кнопка (onAcc на acc)', () {
      final c = contrast(t.onAcc, t.acc);
      expect(c, greaterThanOrEqualTo(4.5),
          reason: '${m.id}: onAcc на acc = ${c.toStringAsFixed(2)}');
    });

    test('тема «${m.id}»: пользовательские акценты читаются', () {
      // Та же логика, что в AppSettings.tk: светлой теме — тёмное
      // исполнение акцента. Индекс 0 — «как у темы», уже проверен выше.
      final set = t.light ? accentsLight : accents;
      for (var i = 1; i < set.length; i++) {
        final (a, _, _) = set[i];
        final solid = contrast(t.onAcc, a);
        expect(solid, greaterThanOrEqualTo(4.5),
            reason: '${m.id}: акцент №$i — onAcc на acc = '
                '${solid.toStringAsFixed(2)}');
        final text = contrast(a, t.surf3);
        expect(text, greaterThanOrEqualTo(4.5),
            reason: '${m.id}: акцент №$i как текст на surf3 = '
                '${text.toStringAsFixed(2)}');
      }
    });

    test('тема «${m.id}»: рамки и приглушённый акцент видимы', () {
      for (final s in ['surf', 'surf2', 'surf3']) {
        final c = contrast(t.line, surfaces[s]!);
        expect(c, greaterThanOrEqualTo(need(m.id, 'line', s, 2.0)),
            reason: '${m.id}: line на $s = ${c.toStringAsFixed(2)} — '
                'рамка на грани невидимости');
      }
      for (final s in ['surf2', 'surf3']) {
        final c = contrast(t.accDim, surfaces[s]!);
        expect(c, greaterThanOrEqualTo(need(m.id, 'accDim', s, 2.6)),
            reason: '${m.id}: accDim на $s = ${c.toStringAsFixed(2)}');
      }
    });
  }
}
