// Оболочка приложения: рельс и панели с направленным переходом — по
// сетке прототипа. Ширина ОКНА решает раскладку. Ключ в порту и
// «Заблокировать» живут в заголовке окна (KeyStrip, см. ниже).

import 'package:material_ui/material_ui.dart';
import 'package:window_manager/window_manager.dart' show DragToMoveArea;

import '../app_model.dart';
import '../i18n.dart';
import '../tabs.dart';
import '../theme.dart';
import '../widgets/pin_pad.dart';
import '../widgets/rail.dart';
import '../widgets/ui.dart';
import '../widgets/kit.dart' show accessesOfType;
import 'access_list_pane.dart';
import 'access_pane.dart';
import 'comm_pane.dart';
import 'help_pane.dart';
import 'keys_pane.dart';
import 'people_pane.dart';
import 'playbooks_pane.dart';
import 'rotation_pane.dart';
import 'servers_pane.dart';
import 'set_pane.dart';
import 'setup_pane.dart';
import 'vault_pane.dart';
import 'work_pane.dart';

class Shell extends StatefulWidget {
  final AppModel model;
  final AppSettings settings;
  const Shell({super.key, required this.model, required this.settings});

  @override
  State<Shell> createState() => _ShellState();
}

class _ShellState extends State<Shell> {
  int _tab = 0;
  int _prev = 0;
  int _setupSeen = 0;

  static const _vault = [
    (Tabs.res, 'lock', 'tab_res'),
  ];
  static const _enter = [
    (Tabs.web, 'globe', 'tab_web', 'web'),
    (Tabs.srv, 'term', 'tab_srv', 'ssh'),
    (Tabs.rdp, 'txt:RDP', 'tab_rdp', 'rdp'),
    (Tabs.smb, 'txt:SMB', 'tab_smb', 'smb'),
    (Tabs.api, 'txt:API', 'tab_api', 'api'),
  ];
  static const _store = [
    (Tabs.keys, 'key', 'tab_keys'),
    (Tabs.people, 'people', 'tab_people'),
    (Tabs.work, 'swap', 'tab_work'),
    (Tabs.rot, 'rotate', 'tab_rot'),
  ];
  static const _comm = [
    (Tabs.comm, 'plane', 'tab_comm'),
    (Tabs.access, 'ai', 'tab_ai'),
  ];
  static const _low = [
    (Tabs.help, 'help', 'tab_help'),
    (Tabs.set, 'sliders', 'tab_set'),
  ];

  /// Типы входа, которые есть в Vault: пустой тип рельс не показывает.
  /// «Сервера» — всегда: там и устройства без записей, и каталог сценариев.
  List<(int, String, String, String)> get _enterNow => [
        for (final e in _enter)
          if (e.$1 == Tabs.srv || accessesOfType(widget.model.records, e.$4).isNotEmpty) e,
      ];

  /// Вкладка → ключ для «Что показывать» (Настройки → Этот компьютер).
  static const _tabKey = {
    Tabs.comm: 'comm', Tabs.access: 'access', Tabs.web: 'web', Tabs.srv: 'srv',
    Tabs.rdp: 'rdp', Tabs.smb: 'smb', Tabs.api: 'api', Tabs.people: 'people',
    Tabs.work: 'work', Tabs.rot: 'rot',
  };

  bool _shown(int tab) => !widget.settings.hiddenTabs.contains(_tabKey[tab]);

  /// Верхние блоки рельса по порядку; рамка — у каждого. Пустой блок не
  /// рисуем: рамка без иконок читалась бы поломкой. Скрытое в «Что
  /// показывать» в рельс не идёт.
  List<List<(int, String, String)>> get _blocks => [
        _vault,
        [for (final e in _comm) if (_shown(e.$1)) e],
        [for (final e in _enterNow) if (_shown(e.$1)) (e.$1, e.$2, e.$3)],
        [for (final e in _store) if (_shown(e.$1)) e],
      ].where((b) => b.isNotEmpty).toList();

  /// Пункт рельса → вкладка, по порядку: верх, потом низ.
  List<int> get _railTabs => [
        for (final b in _blocks) for (final e in b) e.$1,
        for (final e in _low) e.$1,
      ];

  /// Подсказка пункта: у входов — ещё и сколько их.
  String _tip((int, String, String) e) {
    final enter = _enter.where((x) => x.$1 == e.$1).firstOrNull;
    if (enter == null) return tr(e.$3);
    final n = e.$1 == Tabs.srv
        ? widget.settings.servers.where((x) => x['hidden'] != true).length
        : accessesOfType(widget.model.records, enter.$4).length;
    return '${tr(e.$3)} · $n';
  }

  /// Границы блоков для рельса: номер последнего пункта каждого блока,
  /// кроме нижнего.
  Set<int> get _seps {
    final out = <int>{};
    var n = 0;
    for (final b in _blocks) {
      n += b.length;
      out.add(n - 1);
    }
    return out..remove(n - 1);
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    // Просьба из трея: открыть вкладку. Читаем и обнуляем.
    final want = widget.model.requestedTab;
    if (want != null && want != _tab) {
      _prev = _tab;
      _tab = want;
    }
    widget.model.requestedTab = null;
    // Помощник настройки (агент) попросил показать чек-лист готовности.
    if (widget.model.setupAsked > _setupSeen) {
      _setupSeen = widget.model.setupAsked;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) openSetupWizard(context, widget.model);
      });
    }
    return LayoutBuilder(builder: (context, box) {
      final compact = box.maxWidth < 560;
      final down = _tab >= _prev;

      // Номера — по именам из tabs.dart, а не цифрами. Цифры уже дважды
      // разъезжались с кнопками в ошибках: см. пояснение в том файле.
      final pane = switch (_tab) {
        Tabs.res => VaultPane(model: widget.model, settings: widget.settings, compact: compact),
        Tabs.keys => KeysPane(model: widget.model, settings: widget.settings, compact: compact),
        Tabs.rot => RotationPane(model: widget.model, compact: compact),
        Tabs.srv => ServersPane(model: widget.model, settings: widget.settings, compact: compact),
        Tabs.play => PlaybooksPane(model: widget.model, settings: widget.settings, compact: compact),
        Tabs.web => AccessListPane(model: widget.model, type: 'web', compact: compact),
        Tabs.rdp => AccessListPane(model: widget.model, type: 'rdp', compact: compact),
        Tabs.smb => AccessListPane(model: widget.model, type: 'smb', compact: compact),
        Tabs.api => AccessListPane(model: widget.model, type: 'api', compact: compact),
        Tabs.access => AccessPane(model: widget.model, settings: widget.settings, compact: compact),
        Tabs.comm => CommPane(model: widget.model, compact: compact),
        Tabs.people => PeoplePane(model: widget.model, compact: compact),
        Tabs.work => WorkPane(model: widget.model, settings: widget.settings, compact: compact),
        Tabs.help => HelpPane(compact: compact),
        _ => SetPane(model: widget.model, settings: widget.settings, compact: compact),
      };

      return Row(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Rail(
              top: [
                for (final b in _blocks)
                  for (final e in b) RailItem(e.$2, _tip(e)),
              ],
              bottom: [for (final e in _low) RailItem(e.$2, tr(e.$3))],
              current: _railTabs.indexOf(_tab == Tabs.play ? Tabs.srv : _tab).clamp(0, 99),
              sepAfter: _seps,
              // Язык — в заголовке окна, рядом с маркой (main.dart).
              onPick: (i) => setState(() {
                _prev = _tab;
                _tab = _railTabs[i];
              }),
            ),
            Expanded(
              child: ClipRect(
                // Стекло без BackdropFilter: размытие фона во весь экран
                // считалось на КАЖДОМ кадре окна — прокрутка, переходы,
                // наведение на мониторе 240 Гц упирались в него. Теперь фон
                // сам рисует точки мягкими (Sky), а здесь только тонировка.
                child: RepaintBoundary(
                  child: Container(
                    color: t.surf.withValues(alpha: .15),
                    child: AnimatedSwitcher(
                      duration: const Duration(milliseconds: 440),
                      switchInCurve: ease,
                      switchOutCurve: const Cubic(.6, 0, .9, .6),
                      layoutBuilder: (current, previous) => Stack(
                        children: [...previous, ?current],
                      ),
                      transitionBuilder: (child, a) {
                        final slide = Tween(
                          begin: Offset(0, down ? .035 : -.035),
                          end: Offset.zero,
                        ).animate(a);
                        return FadeTransition(
                            opacity: a,
                            child: SlideTransition(position: slide, child: child));
                      },
                      // Ширина содержимого ограничена. На весь экран
                      // строки растягивались на всю ширину монитора:
                      // название у левого края, значение где-то в
                      // середине, справа пустота — читать приходилось
                      // через полстраницы. Колонка текста шириной с
                      // книжную страницу читается, а растянутая — нет.
                      child: KeyedSubtree(
                        key: ValueKey(_tab),
                        child: Align(
                          alignment: Alignment.topLeft,
                          child: ConstrainedBox(
                            constraints: const BoxConstraints(maxWidth: 1040),
                            child: pane,
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ]);
    });
  }
}

class KeyStrip extends StatelessWidget {
  final AppModel model;
  const KeyStrip({super.key, required this.model});

  /// Вернуть связь с картой: тот же PIN, тот же Vault — просто новое
  /// соединение. Vault не запираем и заново не открываем: он в памяти и
  /// цел, а человеку нужно ровно одно действие.
  Future<void> _reverify(BuildContext context) async {
    final d = await askPin(context, tr('card_taken_chip'), tr('card_taken_hint'),
        token: model.status.isToken);
    if (d == null || !context.mounted) return;
    // Последняя попытка PIN — только с согласия (служба без него не пустит).
    final last = model.pinLastTry;
    if (last && !await confirmLastTry(context)) {
      d.fillRange(0, d.length, 0);
      return;
    }
    if (!context.mounted) return;
    final ok = await model.unlockWithDigits(d, lastTry: last);
    if (!context.mounted) return;
    toast(context, ok ? tr('card_back') : (model.lastError ?? tr('e_pin_bad')));
  }

  static double _w(String s, TextStyle st) => (TextPainter(
          text: TextSpan(text: s, style: st), textDirection: TextDirection.ltr, maxLines: 1)
        ..layout())
      .width;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final st = model.status;
    // Сцену ожидания СВЕРНУЛИ руками — тогда знак в заголовке единственное,
    // что говорит «ключ всё ещё ждёт». Пока сцена открыта, она поверх всего.
    final touch = model.awaitingTouch && model.touchHidden;
    // Ключ называется по тому, ЧТО в порту, а не по одной выбранной
    // модели: точной модели служба не сообщает, поэтому называем породу.
    final brand = tr(st.isToken ? 'brand_rt' : 'brand_yk');
    final serial = st.serial ?? '';
    final bStyle = ui(t, 11.5, weight: 600);
    final sStyle = mono(t, 10.5, color: t.ink3);
    final lStyle = ui(t, 11.5, color: t.ink2);
    return LayoutBuilder(builder: (context, box) {
      const markW = 7.0 + 7;
      final headW = markW + _w(brand, bStyle);
      final serialW = serial.isEmpty ? 0.0 : 6 + _w(serial, sStyle);
      final lockW = _BarBtn.pad * 2 + 12 + 5 + _w(tr('lock'), lStyle);
      final pinW = st.cardReady
          ? 0.0
          : 6 + _BarBtn.pad * 2 + 12 + 5 + _w(tr('card_taken_chip'), lStyle);
      const gap = 6.0;
      final need = headW + pinW + gap;
      final lockText = need + lockW <= box.maxWidth;
      final showSerial = serial.isNotEmpty && need + serialW + lockW <= box.maxWidth;
      return Row(mainAxisSize: MainAxisSize.min, children: [
        Flexible(
          // Имя ключа — не кнопка: за него окно тянется, как за пустое
          // место заголовка.
          child: DragToMoveArea(
          child: Tooltip(
            message: [brand, if (serial.isNotEmpty) serial, if (st.fw != null) st.fw!].join(' · '),
            waitDuration: const Duration(milliseconds: 400),
            child: Row(mainAxisSize: MainAxisSize.min, children: [
              SizedBox(
                width: 7 + 7,
                child: Align(
                  alignment: Alignment.centerLeft,
                  child: touch
                      ? _PulseMark(active: true, child: Ic('touch', 12, t.acc))
                      // Точка — связь с ключом: зелёная, пока наша; жёлтая,
                      // когда её забрал другой процесс (рядом «Нужен PIN»).
                      : Container(
                          width: 7, height: 7,
                          decoration: BoxDecoration(
                              shape: BoxShape.circle, color: st.cardReady ? t.ok : t.warn)),
                ),
              ),
              Flexible(
                child: Text(brand, style: bStyle, maxLines: 1, overflow: TextOverflow.ellipsis),
              ),
              if (showSerial) ...[
                const SizedBox(width: 6),
                Text(serial, style: sStyle, maxLines: 1),
              ],
            ]),
          ),
          ),
        ),
        // Соединение с картой могло уйти к чужому процессу уже ПОСЛЕ
        // ввода PIN, и тогда всё, что идёт к карте, откажет. Молчать об
        // этом нельзя: одно нажатие, PIN, и связь снова наша.
        if (!st.cardReady) ...[
          const SizedBox(width: gap),
          _BarBtn('key', label: tr('card_taken_chip'), tip: tr('card_taken_hint'),
              warn: true, onTap: () => _reverify(context)),
        ],
        const SizedBox(width: gap),
        _BarBtn('lock', label: lockText ? tr('lock') : null, tip: lockText ? null : tr('lock'),
            onTap: model.lock),
      ]);
    });
  }
}

/// Кнопка заголовка окна: ростом с его родные (24 px), тихая — подсветка
/// только под мышью. `warn` — о ней надо знать: жёлтая рамка всегда.
class _BarBtn extends StatefulWidget {
  static const double pad = 7;
  final String icon;
  final String? label;
  final String? tip;
  final bool warn;
  final VoidCallback onTap;
  const _BarBtn(this.icon, {this.label, this.tip, this.warn = false, required this.onTap});

  @override
  State<_BarBtn> createState() => _BarBtnState();
}

class _BarBtnState extends State<_BarBtn> {
  bool _hover = false;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final fg = widget.warn ? t.warn : (_hover ? t.ink : t.ink2);
    final core = MouseRegion(
      cursor: SystemMouseCursors.click,
      onEnter: (_) => setState(() => _hover = true),
      onExit: (_) => setState(() => _hover = false),
      child: GestureDetector(
        onTap: widget.onTap,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 120),
          height: 24,
          padding: const EdgeInsets.symmetric(horizontal: _BarBtn.pad - 1),
          decoration: BoxDecoration(
            color: widget.warn
                ? t.warn.withValues(alpha: _hover ? .22 : .13)
                : (_hover ? t.ink.withValues(alpha: .1) : Colors.transparent),
            borderRadius: BorderRadius.circular(7),
            border: Border.all(
                color: widget.warn ? t.warn.withValues(alpha: .5) : Colors.transparent),
          ),
          child: Row(mainAxisSize: MainAxisSize.min, children: [
            Ic(widget.icon, 12, fg),
            if (widget.label != null) ...[
              const SizedBox(width: 5),
              Text(widget.label!, maxLines: 1, style: ui(t, 11.5, color: fg)),
            ],
          ]),
        ),
      ),
    );
    return widget.tip == null
        ? core
        : Tooltip(
            message: widget.tip!,
            waitDuration: const Duration(milliseconds: 400),
            child: core);
  }
}

/// Пульс вокруг марки железки: играет, только пока `active`. При
/// выключенном «Движении» пульса нет — active показывается ярким кольцом
/// без анимации (та же договорённость, что у остальных переходов).
class _PulseMark extends StatefulWidget {
  final bool active;
  final Widget child;
  const _PulseMark({required this.active, required this.child});

  @override
  State<_PulseMark> createState() => _PulseMarkState();
}

class _PulseMarkState extends State<_PulseMark>
    with SingleTickerProviderStateMixin {
  late final AnimationController _c = AnimationController(
      vsync: this, duration: const Duration(milliseconds: 900));

  @override
  void didUpdateWidget(covariant _PulseMark old) {
    super.didUpdateWidget(old);
    _drive();
  }

  @override
  void initState() {
    super.initState();
    _drive();
  }

  void _drive() {
    if (widget.active && uiMotion) {
      _c.repeat(reverse: true);
    } else {
      _c.stop();
      _c.value = 0;
    }
  }

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    if (!widget.active) return widget.child;
    return AnimatedBuilder(
      animation: _c,
      builder: (context, child) {
        final v = uiMotion ? _c.value : 1.0;
        return Container(
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(11),
            boxShadow: [
              BoxShadow(
                color: t.acc.withValues(alpha: .25 + .35 * v),
                blurRadius: 8 + 10 * v,
                spreadRadius: 1 + 2.5 * v,
              ),
            ],
          ),
          child: Transform.scale(scale: 1 + .06 * v, child: child),
        );
      },
      child: widget.child,
    );
  }
}

