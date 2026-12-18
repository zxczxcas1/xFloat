// Оболочка приложения: статус-строка, рельс, панели с направленным
// переходом — по сетке прототипа. Ширина ОКНА решает раскладку.

import 'package:material_ui/material_ui.dart';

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

      return Column(children: [
        _Status(model: widget.model, compact: compact),
        Expanded(
          child: Row(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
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
          ]),
        ),
      ]);
    });
  }
}

class _Status extends StatelessWidget {
  final AppModel model;
  final bool compact;
  const _Status({required this.model, required this.compact});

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

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final st = model.status;
    return Container(
      padding: EdgeInsets.symmetric(
          horizontal: compact ? 13 : 18, vertical: compact ? 10 : 12),
      decoration: BoxDecoration(
        color: t.surf2.withValues(alpha: .36),
        border: Border(bottom: BorderSide(color: t.line)),
      ),
      child: Column(children: [
        Row(children: [
          // Марка железки видна на КАЖДОМ экране. Пульс на ней остался
          // ровно для одного случая: сцену ожидания СВЕРНУЛИ руками, и
          // тогда марка — единственное, что говорит «ключ всё ещё ждёт».
          // Пока сцена открыта, пульсировать незачем: она поверх всего,
          // и марка под ней не видна вовсе.
          _PulseMark(
            active: model.awaitingTouch && model.touchHidden,
            child: Container(
              width: 32, height: 32,
              decoration: BoxDecoration(
                color: t.accWash,
                borderRadius: BorderRadius.circular(9),
                border: Border.all(color: t.accDim),
              ),
              child: Center(
                  child: Ic(
                      model.awaitingTouch && model.touchHidden ? 'touch' : 'key',
                      17, t.acc)),
            ),
          ),
          SizedBox(width: compact ? 9 : 12),
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              // Железка называется по тому, ЧТО в порту, а не по одной
              // выбранной модели.
              //
              // Здесь было зашито «YubiKey 5C NFC» — и так подписывался
              // любой ключ и любой Рутокен, на самом видном месте окна,
              // на каждом экране. Точной модели служба не сообщает
              // (серийник и прошивку — да, модель нет), поэтому называем
              // породу: врать про «5C NFC» хуже, чем не знать вовсе.
              Text(tr(st.isToken ? 'brand_rt' : 'brand_yk'),
                  style: ui(t, compact ? 11.5 : 12.5, weight: 600),
                  overflow: TextOverflow.ellipsis),
              Text('${st.serial ?? '—'} · ${st.fw ?? '—'}',
                  style: mono(t, 10.5, color: t.ink3),
                  overflow: TextOverflow.ellipsis),
            ]),
          ),
          // Зелёной плашки «Разблокировано» здесь больше нет: окно
          // открыто — значит разблокировано, и повторять это незачем.
          // Осталось то, о чём молчать нельзя: соединение с картой могло
          // уйти к чужому процессу уже ПОСЛЕ ввода PIN, и тогда всё, что
          // идёт к карте, откажет. Это не плашка, а кнопка: одно
          // нажатие, PIN, и связь снова наша.
          if (!st.cardReady) ...[
            Tooltip(
              message: tr('card_taken_hint'),
              child: Btn(tr('card_taken_chip'), icon: 'key',
                  onTap: () => _reverify(context)),
            ),
            const SizedBox(width: 7),
          ],
          // Чипа «Коснитесь ключа…» здесь больше нет. Он жил в шапке, а
          // шторка правки рисуется выше и затемняет её: человек жал
          // «Сохранить» и не видел единственного сигнала вовсе. Теперь об
          // ожидании говорит сцена поверх всего окна — см. TouchLayer.
          // Кнопка ОТКРЫВАЕТ раздел синхронизации; звать её
          // «Синхронизировать» значило обещать прогон, которого нет
          // (ревизия): одно слово стояло на двух разных действиях.
          if (!compact) ...[
            Btn(tr('gs_open_btn'), icon: 'globe',
                onTap: () => model.openTab(Tabs.work)),
            const SizedBox(width: 7),
          ],
          Btn(tr('lock'), onTap: model.lock),
        ]),
      ]),
    );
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

