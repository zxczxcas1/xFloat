// Мастер настройки рабочего места и он же — постоянный список того, что
// осталось сделать.
//
// Один экран на два случая, потому что содержимое одно и то же: на чистой
// машине он открывается сам и ведёт с нуля, а из Настроек показывает
// незакрытые пункты и чинит их по одному. Разведи мы это на два экрана —
// они бы разошлись, и человек увидел бы «всё готово» там, где готово не
// всё.
//
// Список приходит из модели готовности агента (rust/agent/src/readiness.rs)
// вместе с кнопками. Экран про операционную систему НИЧЕГО не знает: что
// нажимать и что открывать, решает агент, а различия macOS и Linux живут
// у него за cfg.
import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../errors.dart';
import '../i18n.dart';
import '../platform.dart' as plat;
import '../tabs.dart';

import '../app_model.dart';
import '../daemon/agent_bin.dart';
import '../theme.dart';
import '../widgets/key_art.dart';
import '../widgets/ui.dart';
import 'backup_wizard.dart';
import 'bot_wizard.dart';
import 'enroll_wizard.dart';
import 'recovery_wizard.dart';
import 'wizard.dart';

/// Один пункт готовности — ровно то, что прислал агент.
class Step {
  final String id, title, why, level, state, detail;
  final List<String> manual;
  final List<({String label, String kind, String arg})> acts;

  Step.from(Map<String, dynamic> m)
      : id = m['id'] as String? ?? '',
        title = m['title'] as String? ?? '',
        why = m['why'] as String? ?? '',
        level = m['level'] as String? ?? 'option',
        state = m['state'] as String? ?? 'unknown',
        detail = m['detail'] as String? ?? '',
        manual = [for (final x in (m['manual'] as List? ?? const [])) '$x'],
        acts = [
          for (final a in (m['acts'] as List? ?? const []))
            (
              label: (a as Map)['label'] as String? ?? '',
              kind: a['kind'] as String? ?? '',
              arg: a['arg'] as String? ?? '',
            ),
        ];

  bool get done => state == 'ok';
  bool get must => level == 'must';
  bool get should => level == 'should';
  /// «По желанию»: не включено — не беда и не тревога.
  bool get option => !must && !should;
}

/// Состояние мастера: список пунктов и то, что сейчас выполняется.
class SetupModel extends ChangeNotifier {
  /// Окно закрыли, пока запрос шёл.
  ///
  /// `readiness` ходит в службу с терпением до двадцати секунд, а человек
  /// за это время успевает закрыть настройки. Уведомление, пришедшее на
  /// уничтоженный ChangeNotifier, — исключение «used after being
  /// disposed»: в отладке падение, в сборке молчаливая порча состояния.
  /// Поэтому уведомляем только пока живы.
  bool _dead = false;

  @override
  void dispose() {
    _dead = true;
    super.dispose();
  }

  void _notify() {
    if (!_dead) notifyListeners();
  }

  List<Step> steps = const [];
  bool ready = false;
  bool loading = true;
  /// Пункт не читается вовсе — обычно нет бинаря агента.
  String? failure;
  /// id пункта, чья кнопка сейчас работает (у него крутится состояние).
  String? working;

  Future<void> refresh() async {
    loading = steps.isEmpty;
    _notify();
    final r = await AgentBin.readiness();
    if (r == null) {
      failure = tr('rd_fail');
      loading = false;
      _notify();
      return;
    }
    failure = null;
    ready = r['ready'] == true;
    steps = [for (final s in (r['steps'] as List? ?? const [])) Step.from(s as Map<String, dynamic>)];
    loading = false;
    _notify();
  }

  /// Пункты «по желанию», которые человек отметил «Не использую».
  ///
  /// Свойство ЭТОГО компьютера, как тема: на рабочей машине SSH нужен,
  /// на домашней нет. Служба про необязательное и так не напоминает,
  /// поэтому хранить это у неё незачем — хватает файла окна.
  Set<String> off = _loadOff();

  static File _offFile() => File('${plat.configDir()}/readiness-off.json');

  static Set<String> _loadOff() {
    try {
      final j = jsonDecode(_offFile().readAsStringSync());
      return {for (final x in j as List) '$x'};
    } catch (_) {
      return {};
    }
  }

  void setOff(String id, bool v) {
    v ? off.add(id) : off.remove(id);
    try {
      _offFile().writeAsStringSync(jsonEncode(off.toList()..sort()));
    } catch (_) {}
    _notify();
  }

  bool isOff(Step s) => s.option && !s.done && off.contains(s.id);

  /// Сколько несделанного стоит сделать: обязательное и рекомендуемое.
  /// «По желанию» в счёт не идёт: человек, которому не нужен SSH, не
  /// должен видеть «осталось 6» до конца жизни.
  int get left => steps.where((s) => !s.option && !s.done && s.state != 'unknown').length;
  /// Обязательное, что точно НЕ сделано. «Не знаем» (Vault закрыт, PIN
  /// проверять вслепую нельзя) сюда не идёт: объявлять «к работе не
  /// готово» по незнанию — ложная тревога.
  int get blocking => steps.where((s) => s.must && (s.state == 'todo' || s.state == 'warn')).length;
  /// Необязательное, которое можно включить (без отмеченного «Не использую»).
  int get optLeft => steps.where((s) => s.option && !s.done && !off.contains(s.id)).length;

  /// Нажать кнопку пункта. Возвращает текст для тоста — или null, если
  /// действие ведёт интерфейс (мастера PIN, фразы, резервного ключа).
  Future<String?> act(Step s, ({String label, String kind, String arg}) a) async {
    working = s.id;
    _notify();
    try {
      final r = await AgentBin.act(a.kind, a.arg);
      if (r == null) return null; // ведёт интерфейс — см. вызывающего
      await refresh();
      return r.ok ? trs('rd_done_act', a.label.toLowerCase()) : r.problem;
    } finally {
      working = null;
      _notify();
    }
  }
}

// ── вид ────────────────────────────────────────────────────────────────

(IconData, Color, String) _face(Step s, Tk t) {
  if (s.done) return (Icons.check_rounded, t.ok, tr('rd_st_ok'));
  if (s.option) return (Icons.add_rounded, t.ink3, tr('rd_st_off'));
  return switch (s.state) {
    'todo' when s.must => (Icons.close_rounded, t.crit, tr('rd_st_todo')),
    'todo' => (Icons.priority_high_rounded, t.warn, tr('rd_st_todo')),
    'warn' => (Icons.priority_high_rounded, t.warn, tr('rd_st_half')),
    _ => (Icons.question_mark_rounded, t.ink3, tr('rd_st_unknown')),
  };
}

/// Карточка одного пункта.
class StepCard extends StatefulWidget {
  final Step step;
  final SetupModel setup;
  final AppModel model;
  const StepCard(this.step, this.setup, this.model, {super.key});

  @override
  State<StepCard> createState() => _StepCardState();
}

class _StepCardState extends State<StepCard> {
  bool _open = false;

  Step get step => widget.step;
  SetupModel get setup => widget.setup;
  AppModel get model => widget.model;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final (icon, color, word) = _face(step, t);
    final busy = setup.working == step.id;
    final off = setup.isOff(step);
    final todo = !step.done && !off;
    // Главное действие — прямо в строке: у обязательного и рекомендуемого
    // это первая кнопка пункта. Остальное — в раскрытии.
    final main = todo && !step.option && step.acts.isNotEmpty ? step.acts.first : null;
    final canOpen = todo &&
        (step.why.isNotEmpty || step.manual.isNotEmpty || step.acts.length > (main == null ? 0 : 1));
    final detail = step.detail.isEmpty ? word : step.detail;

    return LayoutBuilder(builder: (context, box) {
    final narrow = box.maxWidth < 460;
    final mainBtn = main == null
        ? null
        : Btn(main.label, solid: step.must, onTap: busy ? null : () => _tap(context, main));
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      MouseRegion(
        cursor: canOpen ? SystemMouseCursors.click : MouseCursor.defer,
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: canOpen ? () => setState(() => _open = !_open) : null,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
            child: Row(children: [
              SizedBox(
                width: 18, height: 18,
                child: busy
                    ? CircularProgressIndicator(strokeWidth: 2, color: color)
                    : Icon(icon, size: 16, color: color),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text.rich(
                  TextSpan(children: [
                    TextSpan(text: step.title,
                        style: ui(t, 12.5, weight: 600, color: off ? t.ink3 : null)),
                    // Короткое «что сейчас». У пунктов «по желанию» —
                    // серым: это сведение, а не тревога.
                    TextSpan(text: '  $detail',
                        style: ui(t, 11.5,
                            color: step.done || step.option ? t.ink3 : color)),
                  ]),
                ),
                if (narrow && mainBtn != null) ...[const SizedBox(height: 7), mainBtn],
                ]),
              ),
              if (!narrow && mainBtn != null) ...[
                const SizedBox(width: 8),
                mainBtn,
              ],
              if (step.option && !step.done) ...[
                const SizedBox(width: 8),
                off
                    ? Btn(tr('rd_unused_back'), onTap: () => setup.setOff(step.id, false))
                    : Btn(tr('rd_unused'), onTap: () => setup.setOff(step.id, true)),
              ],
              if (canOpen) ...[
                const SizedBox(width: 4),
                AnimatedRotation(
                  turns: _open ? .25 : 0,
                  duration: const Duration(milliseconds: 200),
                  curve: ease,
                  child: Icon(Icons.chevron_right_rounded, size: 17, color: t.ink3),
                ),
              ],
            ]),
          ),
        ),
      ),
      AnimatedSize(
        duration: const Duration(milliseconds: 220),
        curve: ease,
        alignment: Alignment.topCenter,
        child: !(_open && canOpen)
            ? const SizedBox(width: double.infinity)
            : Padding(
                padding: const EdgeInsets.fromLTRB(40, 0, 12, 11),
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  if (step.why.isNotEmpty)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 6),
                      child: Text(step.why, style: ui(t, 11.5, color: t.ink3)),
                    ),
                  for (final m in step.manual)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 4),
                      child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                        Text('· ', style: ui(t, 11.5, color: t.ink3)),
                        Expanded(child: Text(m, style: ui(t, 11.5, color: t.ink2))),
                      ]),
                    ),
                  if (step.acts.length > (main == null ? 0 : 1)) ...[
                    const SizedBox(height: 4),
                    Wrap(spacing: 7, runSpacing: 7, children: [
                      for (final a in step.acts.skip(main == null ? 0 : 1))
                        Btn(a.label, onTap: busy ? null : () => _tap(context, a)),
                    ]),
                  ],
                ]),
              ),
      ),
    ]);
    });
  }

  Future<void> _tap(
      BuildContext context, ({String label, String kind, String arg}) a) async {
    final msg = await setup.act(step, a);
    if (!context.mounted) return;
    if (msg != null) {
      toast(context, msg);
      return;
    }
    // Действие ведёт интерфейс. Открываем нужный мастер ЗДЕСЬ ЖЕ: отправить
    // человека «сделайте это на вкладке Ключи» — значит переложить на него
    // поиск, ради избавления от которого мастер и затевался.
    await _openOwn(context, a.arg.split('|').first);
  }

  Future<void> _openOwn(BuildContext context, String what) async {
    switch (what) {
      // Vault нет — значит ключ либо чужой, либо новый. Ведём полным
      // мастером выдачи: он предупредит про стирание и настроит всё.
      case 'provision':
        await openEnrollWizard(context, model);
      // Личность для входа в компьютер: делает демон на живой сессии,
      // поэтому не через бинарь, а действием — и с честным исходом.
      case 'os_cert':
        final r = await model.osCert();
        if (!context.mounted) return;
        // Успех тоже не должен отправлять искать: текст называет, что
        // осталось, а кнопка во всплывашке открывает нужную вкладку.
        toast(context, r['ok'] == true ? tr('oc_made') : errOf(r));
      case 'first_run':
        await openWizard(context, model);
      // Усиление обёртки — не мастер, а одно действие с PIN. Ведём
      // туда, где человек видит железку целиком: своей карточкой она
      // объясняет, что усиливается и почему это безопасно.
      case 'upgrade_wrap':
        Navigator.of(context).pop();
        model.openTab(Tabs.keys);
        return;
      case 'recovery_wizard':
        await openRecoveryWizard(context, model);
      case 'backup_wizard':
        await openBackupWizard(context, model);
      // Второй канал — у него СВОЁ окно, мастер бота. Этого случая тут не
      // было вовсе: служба присылала действие telegram_wizard, окно его
      // не знало и падало в default — то есть на шаге «Настроить второй
      // канал» человек нажимал кнопку и получал «внутренняя ошибка».
      // Честно, но бесполезно: настроить канал было нечем.
      case 'telegram_wizard':
        await openBotWizard(context, model);
      // У этих двух своего окна нет — они живут разделом вкладки. Тогда
      // честнее закрыть мастер и ОТКРЫТЬ нужную вкладку, а не рассказывать,
      // где её искать.
      case 'gitsync_wizard':
        Navigator.of(context).pop();
        // 5 — «Рабочее место». Стояла единица, «Ключи»: синк жил там ДО
        // переезда, и кнопка отправляла человека к железкам разбираться
        // с git. Тот же промах, что был в переходах из ошибок.
        model.openTab(Tabs.work);
        return;
      case 'choose_primary':
        Navigator.of(context).pop();
        model.openTab(Tabs.set);
        return;
      // Истекающий токен: во вкладке API у каждого токена виден срок, и
      // оттуда же «Изменить» — вставить новый и поставить новую дату.
      case 'open_api':
        // maybePop: «Готовность» бывает и страницей Настроек, а не только
        // мастером поверх, — тогда закрывать нечего, просто переходим.
        await Navigator.of(context).maybePop();
        model.openTab(Tabs.api);
        return;
      // Присутствие настраивается двумя строками Настроек — «Код
      // присутствия» и «Второй канал». Своего окна у пункта нет, поэтому
      // честнее открыть вкладку, чем рассказывать, где её искать.
      case 'presence_setup':
        Navigator.of(context).pop();
        model.openTab(Tabs.set);
        return;
      default:
        // Сюда попадать нечем: все действия шагов разобраны выше или
        // выполняются бинарём. Если попали — это наш недосмотр, а не
        // «пункт делается вручную»: тупик из такого текста был честнее.
        if (context.mounted) toast(context, '${tr('e_internal')}: $what');
        return;
    }
    // Мастер закрылся — картина могла измениться.
    await setup.refresh();
  }
}

/// Список пунктов с шапкой. Годится и на весь экран, и внутрь Настроек.
///
/// Раскладка по важности: «Нужно сделать» → «Рекомендуется» → «По
/// желанию», а сделанное и отмеченное «Не использую» — свёрнутыми
/// строками внизу. Прежде всё шло одной лентой, и человек листал
/// зелёные галочки и серые «по желанию», чтобы найти единственный
/// настоящий красный пункт.
class ReadinessList extends StatefulWidget {
  final SetupModel setup;
  final AppModel model;
  /// Ради какого шага пришли — он встаёт первым.
  final String? focus;
  const ReadinessList(this.setup, this.model, {super.key, this.focus});

  @override
  State<ReadinessList> createState() => _ReadinessListState();
}

class _ReadinessListState extends State<ReadinessList> {
  bool _showDone = false, _showOff = false;

  SetupModel get setup => widget.setup;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    if (setup.loading) {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 40),
        child: Column(children: [
          const KeyArt(calling: true, size: 76),
          const SizedBox(height: 16),
          Text(tr('rd_looking'), style: ui(t, 12.5, color: t.ink2)),
        ]),
      );
    }
    if (setup.failure != null) {
      return Container(
        padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(
          color: t.crit.withValues(alpha: .1),
          borderRadius: BorderRadius.circular(11),
          border: Border.all(color: t.crit.withValues(alpha: .4)),
        ),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(setup.failure!, style: ui(t, 12.5, color: t.crit)),
          const SizedBox(height: 9),
          Btn(tr('rd_recheck'), onTap: setup.refresh),
        ]),
      );
    }

    final focus = widget.focus;
    final all = setup.steps;
    // Пункт, ради которого пришли, — первым и вне групп, даже готовый:
    // человек нажал «Настроить» ради него и должен увидеть именно его.
    final top = [for (final s in all) if (focus != null && s.id == focus) s];
    final rest = [for (final s in all) if (!top.contains(s)) s];
    final must = [for (final s in rest) if (s.must && !s.done) s];
    final should = [for (final s in rest) if (s.should && !s.done) s];
    final option = [for (final s in rest) if (s.option && !s.done && !setup.isOff(s)) s];
    final off = [for (final s in rest) if (setup.isOff(s)) s];
    final done = [for (final s in rest) if (s.done) s];

    Widget card(Step s) => StepCard(s, setup, widget.model, key: ValueKey(s.id));
    // Группа — ОДИН блок со строками через тонкую черту, а не стопка
    // отдельных карточек.
    Widget box(List<Step> list) => Container(
          margin: const EdgeInsets.only(bottom: 10),
          decoration: BoxDecoration(
            color: t.surf2.withValues(alpha: .55),
            borderRadius: BorderRadius.circular(11),
            border: Border.all(color: t.lineSoft),
          ),
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            for (var i = 0; i < list.length; i++) ...[
              if (i > 0) Container(height: 1, color: t.lineSoft),
              card(list[i]),
            ],
          ]),
        );
    Widget head(String text, Color color) => Padding(
          padding: const EdgeInsets.fromLTRB(2, 4, 0, 6),
          child: Text(text.toUpperCase(),
              style: ui(t, 10.5, weight: 600, color: color)
                  .copyWith(letterSpacing: .6)),
        );

    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      _Summary(setup),
      const SizedBox(height: 12),
      if (top.isNotEmpty) box(top),
      if (must.isNotEmpty) ...[head(tr('rd_grp_must'), t.crit), box(must)],
      if (should.isNotEmpty) ...[head(tr('rd_grp_should'), t.warn), box(should)],
      if (option.isNotEmpty) ...[head(tr('rd_grp_option'), t.ink3), box(option)],
      if (done.isNotEmpty)
        _Fold(
          label: trs('rd_grp_done', done.length),
          color: t.ok,
          icon: Icons.check_rounded,
          open: _showDone,
          onTap: () => setState(() => _showDone = !_showDone),
          children: [box(done)],
        ),
      if (off.isNotEmpty)
        _Fold(
          label: trs('rd_grp_off', off.length),
          color: t.ink3,
          icon: Icons.remove_rounded,
          open: _showOff,
          onTap: () => setState(() => _showOff = !_showOff),
          children: [box(off)],
        ),
      const SizedBox(height: 4),
      Row(mainAxisAlignment: MainAxisAlignment.center, children: [
        Btn(tr('rd_recheck2'), icon: 'rotate', onTap: setup.refresh),
      ]),
    ]);
  }
}

/// Свёрнутая группа: строка «Готово: 7 ›», по нажатию раскрывается.
class _Fold extends StatelessWidget {
  final String label;
  final Color color;
  final IconData icon;
  final bool open;
  final VoidCallback onTap;
  final List<Widget> children;
  const _Fold({
    required this.label,
    required this.color,
    required this.icon,
    required this.open,
    required this.onTap,
    required this.children,
  });

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      MouseRegion(
        cursor: SystemMouseCursors.click,
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: onTap,
          child: Container(
            margin: const EdgeInsets.only(bottom: 9),
            padding: const EdgeInsets.symmetric(horizontal: 13, vertical: 10),
            decoration: BoxDecoration(
              color: t.surf2.withValues(alpha: .5),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: t.lineSoft),
            ),
            child: Row(children: [
              Container(
                width: 22, height: 22,
                decoration: BoxDecoration(
                  color: color.withValues(alpha: .16),
                  borderRadius: BorderRadius.circular(7),
                ),
                child: Icon(icon, size: 14, color: color),
              ),
              const SizedBox(width: 10),
              Expanded(child: Text(label, style: ui(t, 12.5, weight: 600, color: t.ink2))),
              AnimatedRotation(
                turns: open ? .25 : 0,
                duration: const Duration(milliseconds: 200),
                curve: ease,
                child: Icon(Icons.chevron_right_rounded, size: 18, color: t.ink3),
              ),
            ]),
          ),
        ),
      ),
      AnimatedSize(
        duration: const Duration(milliseconds: 240),
        curve: ease,
        alignment: Alignment.topCenter,
        child: open
            ? Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: children)
            : const SizedBox(width: double.infinity),
      ),
    ]);
  }
}

Future<void> openSetupWizard(BuildContext context, AppModel model,
    {String? focus}) {
  final setup = SetupModel();
  setup.refresh();
  return showGeneralDialog(
    context: context,
    barrierDismissible: false,
    barrierLabel: 'setup',
    barrierColor: Theme.of(context).extension<Tk>()!.deep.withValues(alpha: .9),
    transitionDuration: const Duration(milliseconds: 340),
    transitionBuilder: (context, a, _, page) => FadeTransition(
      opacity: a,
      child: ScaleTransition(
        scale: Tween(begin: .97, end: 1.0)
            .animate(CurvedAnimation(parent: a, curve: spring)),
        child: page,
      ),
    ),
    pageBuilder: (context, _, _) =>
        _WizardPage(setup: setup, model: model, focus: focus),
  );
}

class _WizardPage extends StatelessWidget {
  final SetupModel setup;
  final AppModel model;
  final String? focus;
  const _WizardPage({required this.setup, required this.model, this.focus});

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    // Окно приложения бывает узким (компактная раскладка — уже 560),
    // а мастер открывается и там. Жёсткие 620×700 вылезали за края:
    // считаем от доступного места, оставляя поля.
    final screen = MediaQuery.sizeOf(context);
    final w = screen.width - 28;
    // Во всю высоту: список длинный, и ограничение в 700 точек резало
    // его посреди экрана, оставляя пустоту снизу.
    final h = screen.height - 28;
    final compact = screen.width < 560;
    return Center(
      child: Material(
        color: Colors.transparent,
        child: Container(
          width: w < 620 ? w : 620,
          constraints: BoxConstraints(maxHeight: h),
          decoration: BoxDecoration(
            color: t.surf,
            borderRadius: BorderRadius.circular(16),
            border: Border.all(color: t.line),
            boxShadow: const [
              BoxShadow(color: Color(0x99000000), blurRadius: 70, offset: Offset(0, 28)),
            ],
          ),
          padding: EdgeInsets.all(compact ? 13 : 18),
          child: ListenableBuilder(
            listenable: setup,
            builder: (context, _) => Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(children: [
                  Expanded(
                    child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                      Text(tr('rd_title'), style: ui(t, 18, weight: 600)),
                      const SizedBox(height: 2),
                      Text(
                        tr('rd_sub'),
                        style: ui(t, 12.5, color: t.ink3),
                      ),
                    ]),
                  ),
                  _CloseBtn(onTap: () => Navigator.of(context).pop()),
                ]),
                const SizedBox(height: 14),
                Flexible(
                  child: SingleChildScrollView(
                    child: ReadinessList(setup, model, focus: focus),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// Крестик закрытия: заметный и с понятной зоной нажатия.
class _CloseBtn extends StatefulWidget {
  final VoidCallback onTap;
  const _CloseBtn({required this.onTap});

  @override
  State<_CloseBtn> createState() => _CloseBtnState();
}

class _CloseBtnState extends State<_CloseBtn> {
  bool _hover = false;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    return MouseRegion(
      onEnter: (_) => setState(() => _hover = true),
      onExit: (_) => setState(() => _hover = false),
      cursor: SystemMouseCursors.click,
      child: GestureDetector(
        onTap: widget.onTap,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 160),
          width: 30,
          height: 30,
          decoration: BoxDecoration(
            color: _hover ? t.surf3 : Colors.transparent,
            borderRadius: BorderRadius.circular(9),
            border: Border.all(color: _hover ? t.line : Colors.transparent),
          ),
          child: Icon(Icons.close_rounded, size: 17,
              color: _hover ? t.ink : t.ink3),
        ),
      ),
    );
  }
}

/// Итог сверху: он обязан совпадать со значками ниже, иначе диагностика
/// начинает врать — за этим в проекте следят отдельно.
class _Summary extends StatelessWidget {
  final SetupModel setup;
  const _Summary(this.setup);

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).extension<Tk>()!;
    final blocking = setup.blocking;
    final left = setup.left;
    final (color, title, sub) = blocking > 0
        ? (
            t.crit,
            tr('rd_not_ready'),
            trs('rd_blocking_long', blocking)
          )
        : left > 0
            ? (
                t.warn,
                tr('rd_can_work'),
                trs('rd_left_long', left)
              )
            : (
                t.ok,
                tr('rd_all'),
                setup.optLeft > 0
                    ? trs('rd_all_opt', setup.optLeft)
                    : tr('rd_all_sub')
              );

    return AnimatedContainer(
      duration: const Duration(milliseconds: 300),
      curve: ease,
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: color.withValues(alpha: .1),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: color.withValues(alpha: .4)),
      ),
      child: Row(children: [
        Expanded(
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(title, style: ui(t, 15, weight: 600, color: color)),
            const SizedBox(height: 3),
            Text(sub, style: ui(t, 12.5, color: t.ink2)),
          ]),
        ),
      ]),
    );
  }
}
