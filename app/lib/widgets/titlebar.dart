// Своя плашка окна.
//
// И GTK, и macOS рисуют заголовок сами, своей полосой поверх тёмного
// интерфейса — в приложении, где всё остальное выдержано в одном языке,
// это выглядит чужеродно. Системную плашку убираем (TitleBarStyle.hidden
// в main) и рисуем свою: тонкая полоса, марка и имя цветом темы.
//
// Кнопки — по языку платформы. На Linux своих две, свернуть и закрыть,
// справа. На macOS «светофоры» остаются системными (hidden прячет полосу,
// а кнопки нет), поэтому свои не рисуем, а марку с именем уводим вправо —
// на их привычное кнопкам место слева ничего класть нельзя.
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import '../i18n.dart';
import 'package:window_manager/window_manager.dart';

import '../theme.dart';

class AppTitleBar extends StatelessWidget {
  /// Высота полосы. Держим тонкой: это не элемент интерфейса, а рамка.
  static const double height = 34;

  final Widget? trailing;

  final Widget? lead;

  /// Место системных «светофоров» macOS слева: три кнопки и поле за ними.
  static const double macLights = 72;

  const AppTitleBar({super.key, this.trailing, this.lead});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    // Марка приложения рядом с именем — та же, что в трее.
    //
    // Плашка без значка читалась как чужая полоса с подписью: имя
    // приглушённым серым и больше ничего. Теперь у окна есть лицо,
    // и оно то же самое, что человек видит в трее и в меню, — одна
    // примета на все места, где приложение показывается.
    //
    // Марка одноцветная (шаблон с прозрачностью), поэтому красится
    // цветом темы вместе с именем: сменил тему — сменилась и
    // плашка, а не осталась висеть чужим пятном.
    final brand = [
      Image.asset('assets/tray/x-template.png',
          width: 13, height: 13, color: t.acc),
      const SizedBox(width: 7),
      Text('xFloat',
          style: TextStyle(
            fontFamily: 'Golos Text',
            fontSize: 11.5,
            fontWeight: FontWeight.w600,
            letterSpacing: .3,
            color: t.acc,
          )),
    ];
    // Марка — не кнопка: нажатие сквозь неё достаётся слою перетаскивания.
    final mark = IgnorePointer(
        child: Row(mainAxisSize: MainAxisSize.min,
            children: Platform.isMacOS ? brand.reversed.toList() : brand));
    // Ключ — в свободной части полосы, прижат влево; пустое место за ним
    // по-прежнему тянет окно.
    final keyPart = lead == null
        ? const Spacer()
        : Expanded(child: Align(alignment: Alignment.centerLeft, child: lead));
    return Container(
      height: height,
      // С ключом в заголовке полоса стала частью интерфейса — отделяем её
      // от экрана той же тонкой линией, что стояла под прежней полосой.
      decoration: lead == null
          ? null
          : BoxDecoration(border: Border(bottom: BorderSide(color: t.lineSoft))),
      child: Stack(children: [
        // Перетаскивание — всей полосой, кроме кнопок: так ведут себя
        // заголовки везде, и мышечная память человека не ломается.
        // Двойной клик распахивает и возвращает — это тоже её язык.
        //
        // Слой лежит ПОД кнопками, а не вокруг них. Пока он был родителем,
        // его «двойной клик» спорил с каждым нажатием кнопки, и та отвечала
        // с задержкой в треть секунды — для «Заблокировать» это заметно.
        const Positioned.fill(child: DragToMoveArea(child: SizedBox.expand())),
        Row(children: [
          if (Platform.isMacOS) ...[
            // Слева — системные «светофоры», марка с именем справа.
            if (lead != null) const SizedBox(width: macLights),
            keyPart,
            if (lead != null) const SizedBox(width: 6),
            if (trailing != null) ...[trailing!, const SizedBox(width: 10)],
            mark,
            const SizedBox(width: 11),
          ] else ...[
            const SizedBox(width: 11),
            mark,
            if (lead != null)
              Container(
                  width: 1, height: 14,
                  margin: const EdgeInsets.symmetric(horizontal: 10),
                  color: t.line),
            keyPart,
            if (lead != null) const SizedBox(width: 6),
            if (trailing != null) ...[trailing!, const SizedBox(width: 8)],
            _WinBtn(
              icon: Icons.remove,
              tip: tr('tb_min'),
              onTap: () => windowManager.minimize(),
            ),
            _WinBtn(
              icon: Icons.close,
              tip: tr('close'),
              danger: true,
              onTap: () => windowManager.close(),
            ),
            const SizedBox(width: 4),
          ],
        ]),
      ]),
    );
  }
}

class _WinBtn extends StatefulWidget {
  final IconData icon;
  final String tip;
  final bool danger;
  final VoidCallback onTap;
  const _WinBtn({
    required this.icon,
    required this.tip,
    required this.onTap,
    this.danger = false,
  });

  @override
  State<_WinBtn> createState() => _WinBtnState();
}

class _WinBtnState extends State<_WinBtn> {
  bool _hover = false;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    // Закрытие подсвечивается красным, свёртывание — нейтрально: цвет
    // здесь несёт смысл, а не украшает.
    final bg = _hover
        ? (widget.danger ? t.crit.withValues(alpha: .85) : t.ink.withValues(alpha: .1))
        : Colors.transparent;
    final fg = _hover && widget.danger ? t.onAcc : t.ink3;
    return Tooltip(
      message: widget.tip,
      waitDuration: const Duration(milliseconds: 700),
      child: MouseRegion(
        cursor: SystemMouseCursors.click,
        onEnter: (_) => setState(() => _hover = true),
        onExit: (_) => setState(() => _hover = false),
        child: GestureDetector(
          onTap: widget.onTap,
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 120),
            width: 34,
            height: 24,
            margin: const EdgeInsets.symmetric(horizontal: 2),
            decoration: BoxDecoration(
              color: bg,
              borderRadius: BorderRadius.circular(7),
            ),
            child: Icon(widget.icon, size: 14, color: fg),
          ),
        ),
      ),
    );
  }
}
