#!/usr/bin/env python3
"""Значки трея xFloat — замок.

Состояние — ФОРМОЙ, а не цветом и не мелкими точками:
  unlocked — замок открыт (дужка поднята);
  locked   — замок закрыт, со скважиной;
  nokey    — весь замок пунктиром;
  down     — контур, перечёркнутый (служба не работает).
`-warn` — маленькая метка в правом верхнем углу: что-то ждёт внимания
(просрочка, неотправленные правки).

Три исполнения:
  -t — шаблон macOS (чёрный по прозрачному, система красит сама);
  -d — светлый знак для тёмной панели; -l — тёмный для светлой.

Вырезы (скважина, зазор у черты, кольцо метки) — настоящая прозрачность
через маску, а не «цвет фона»: фон панели заранее неизвестен.

Нужен rsvg-convert (brew install librsvg). Запуск из корня репозитория:
  python3 scripts/make-tray-icons.py
"""
import os
import subprocess
import tempfile

OUT = os.path.join(os.path.dirname(__file__), '..', 'app', 'assets', 'tray')
SIZE = 44
INK = {'t': '#000000', 'd': '#F2F2F2', 'l': '#1C1C1C'}

BODY = 'x="5" y="11" width="14" height="10" rx="2.2"'
SHACKLE_CLOSED = 'M8 11V8a4 4 0 0 1 8 0v3'
SHACKLE_OPEN = 'M8 11V7.5a4 4 0 0 1 7.6-1.8'
SLASH = 'M3.5 3.5L20.5 20.5'
W = 2.3  # толщина линий: на 22 px должна читаться


def glyph(state, ink):
    """SVG-разметка знака (без метки) и то, что вырезать маской."""
    cut = []
    if state == 'unlocked':
        draw = (f'<rect {BODY} fill="{ink}"/>'
                f'<path d="{SHACKLE_OPEN}" fill="none" stroke="{ink}" stroke-width="{W}" stroke-linecap="round"/>')
    elif state == 'locked':
        draw = (f'<rect {BODY} fill="{ink}"/>'
                f'<path d="{SHACKLE_CLOSED}" fill="none" stroke="{ink}" stroke-width="{W}" stroke-linecap="round"/>')
        cut.append('<circle cx="12" cy="15.4" r="1.6" fill="black"/>'
                   '<rect x="11.2" y="15.6" width="1.6" height="3.0" rx=".8" fill="black"/>')
    elif state == 'nokey':
        # Штрихи ровно по контуру. pathLength librsvg не понимает, поэтому
        # длины посчитаны вручную: периметр корпуса со скруглениями ≈ 44,2
        # → 12 штрихов; дужка ≈ 18,6 → 5 штрихов с концами-штрихами.
        draw = (f'<rect {BODY} fill="none" stroke="{ink}" stroke-width="{W}" '
                f'stroke-dasharray="2.0 1.685" stroke-dashoffset="1.0"/>'
                f'<path d="{SHACKLE_CLOSED}" fill="none" stroke="{ink}" stroke-width="{W}" '
                f'stroke-dasharray="2.1 2.0"/>')
    elif state == 'down':
        draw = (f'<rect {BODY} fill="none" stroke="{ink}" stroke-width="{W}"/>'
                f'<path d="{SHACKLE_CLOSED}" fill="none" stroke="{ink}" stroke-width="{W}" stroke-linecap="round"/>'
                f'<path d="{SLASH}" stroke="{ink}" stroke-width="{W}" stroke-linecap="round"/>')
        cut.append(f'<path d="{SLASH}" stroke="black" stroke-width="{W + 2.6}" stroke-linecap="round"/>')
        # Сама черта поверх выреза — рисуется после маски.
    else:
        raise ValueError(state)
    return draw, cut


def svg(state, warn, ink):
    draw, cut = glyph(state, ink)
    if warn:
        cut.append('<circle cx="19.6" cy="4.6" r="4.4" fill="black"/>')
    mask = ''
    if cut:
        mask = ('<mask id="m" maskUnits="userSpaceOnUse" x="0" y="0" width="24" height="24">'
                '<rect width="24" height="24" fill="white"/>' + ''.join(cut) + '</mask>')
    over = ''
    if state == 'down':
        over += f'<path d="{SLASH}" stroke="{ink}" stroke-width="{W}" stroke-linecap="round"/>'
    if warn:
        over += f'<circle cx="19.6" cy="4.6" r="2.8" fill="{ink}"/>'
    group = f'<g mask="url(#m)">{draw}</g>' if mask else draw
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{SIZE}" height="{SIZE}" viewBox="0 0 24 24">'
            f'<defs>{mask}</defs>{group}{over}</svg>')


def main():
    os.makedirs(OUT, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        for state in ('unlocked', 'locked', 'nokey', 'down'):
            for warn in (False, True):
                for kind, ink in INK.items():
                    name = f'tray-{state}{"-warn" if warn else ""}-{kind}.png'
                    src = os.path.join(tmp, name + '.svg')
                    with open(src, 'w') as f:
                        f.write(svg(state, warn, ink))
                    subprocess.run(['rsvg-convert', '-w', str(SIZE), '-h', str(SIZE), '-o',
                                    os.path.join(OUT, name), src], check=True)
                    print(name)


if __name__ == '__main__':
    main()
