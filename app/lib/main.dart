// xFloat — аппаратный агент секретов, приложение.
// Клиент демона по unix-сокету; секреты и PIN в Dart не живут.
import 'bio.dart';
import 'package:material_ui/material_ui.dart';
import 'package:window_manager/window_manager.dart';

import 'app_model.dart';
import 'models.dart';
import 'platform.dart' as plat;
import 'screens/ai_claude.dart';
import 'screens/gate.dart';
import 'screens/servers_pane.dart';
import 'screens/shell.dart';
import 'theme.dart';
import 'widgets/idle.dart';
import 'tray.dart';
import 'widgets/sky.dart';
import 'widgets/rail.dart' show LangSwitch;
import 'widgets/titlebar.dart';
import 'widgets/touch_layer.dart';
import 'window_modes.dart';

/// Ключ навигатора: нужен, чтобы снести открытые модалки при блокировке.
/// Правка секрета и мастера живут в навигаторе, а решение «заперто»
/// приходит из модели, у которой context'а нет.
final navKey = GlobalKey<NavigatorState>();

Future<void> main(List<String> args) async {
  WidgetsFlutterBinding.ensureInitialized();
  installIdleWatch();
  await windowManager.ensureInitialized();

  final settings = AppSettings()..load();
  liveSettings = settings;
  // Системную плашку убираем и рисуем свою (widgets/titlebar.dart): и GTK,
  // и macOS кладут поверх тёмного интерфейса свою полосу, инородную всему
  // остальному. На macOS «светофоры» при этом остаются системными — стиль
  // hidden прячет полосу, а кнопки нет; подменять их своими было бы хуже.
  // Нижняя граница — общая с «своим размером»: там человек тянет окно
  // сам, и ниже этого интерфейс сминается в нечитаемое.
  final opts = WindowOptions(
    minimumSize: kMinWindow,
    maximumSize: kMaxWindow,
    center: false,
    title: 'xFloat',
    titleBarStyle: TitleBarStyle.hidden,
  );
  windowManager.waitUntilReadyToShow(opts, () async {
    await applyView(settings.view);
    await Bio.refresh();
    await windowManager.show();
    if (!args.contains('--background')) await windowManager.focus();
  });

  final model = AppModel()..start();
  // После разблокировки — тихая проверка серверов: без касаний (ключ не
  // проверяется), не чаще раза в несколько часов. Ловит «пароль снова
  // открыт» и обновляет достижимость; разблокировку не задерживает.
  model.onUnlocked = () => maybeQuietProbeServers(model, settings);
  // Замок защёлкнулся — сносим всё, что открыто поверх списка. Модалки
  // живут в навигаторе, а не в модели, поэтому ключ заводим здесь.
  model.onLocked =
      () => navKey.currentState?.popUntil((route) => route.isFirst);
  await TrayService(model, settings).init();
  // Блок xFloat в ~/.ssh/config — к текущему виду (удержание соединений
  // на время доступа ИИ «одним касанием»).
  plat.syncSshBlock();
  runApp(App(model: model, settings: settings));
}

class App extends StatelessWidget {
  final AppModel model;
  final AppSettings settings;
  const App({super.key, required this.model, required this.settings});

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: Listenable.merge([model, settings]),
      builder: (context, _) {
        final t = settings.tk;
        return MaterialApp(
          title: 'xFloat',
          navigatorKey: navKey,
          debugShowCheckedModeBanner: false,
          theme: ThemeData(
            brightness: t.light ? Brightness.light : Brightness.dark,
            scaffoldBackgroundColor: Colors.transparent,
            fontFamily: 'Golos Text',
            splashFactory: NoSplash.splashFactory,
            colorScheme: t.light
                ? ColorScheme.light(primary: t.acc, surface: t.surf)
                : ColorScheme.dark(primary: t.acc, surface: t.surf),
            extensions: [t],
          ),
          home: Scaffold(
            body: Stack(fit: StackFit.expand, children: [
              // фон-градиент прототипа: deep → ground → deep
              DecoratedBox(
                decoration: BoxDecoration(
                  gradient: LinearGradient(
                    begin: Alignment.topLeft,
                    end: Alignment.bottomRight,
                    colors: [t.deep, t.ground, t.deep],
                    stops: const [0, .55, 1],
                  ),
                ),
              ),
              Sky(mode: settings.bg, motion: settings.motion,
                  soft: model.status.gate == Gate.unlocked),
              // Содержимое опускаем под свою плашку, иначе шапки экранов
              // прятались бы за ней.
              Padding(
                padding: const EdgeInsets.only(top: AppTitleBar.height),
                child: AnimatedSwitcher(
                duration: const Duration(milliseconds: 500),
                switchInCurve: ease,
                switchOutCurve: ease,
                transitionBuilder: (child, a) => FadeTransition(
                  opacity: a,
                  child: ScaleTransition(
                    scale: Tween(begin: 1.03, end: 1.0).animate(a),
                    child: child,
                  ),
                ),
                child: model.status.gate == Gate.unlocked
                    ? Shell(key: const ValueKey('app'),
                        model: model, settings: settings)
                    : GateScreen(key: const ValueKey('gate'), model: model),
              ),
              ),
              // Своя плашка — последней в стопке, поверх содержимого, но
              // под диалогами: они идут отдельным маршрутом.
              Positioned(top: 0, left: 0, right: 0, child: AppTitleBar(
                // Vault открыт — в заголовке ключ и «Заблокировать».
                lead: model.status.gate == Gate.unlocked ? KeyStrip(model: model) : null,
                trailing: LangSwitch(
                  lang: settings.lang,
                  onPick: (l) {
                    settings.lang = l;
                    settings.save();
                  },
                ),
              )),
              // Сторож сцены «железка ждёт человека». Сам ничего не рисует:
              // сцену он кладёт в корневое наложение, и потому она ложится
              // ПОВЕРХ шторок и диалогов — там, где чип в шапке был не виден.
              TouchLayer(model: model),
              PromptLayer(model: model),
              // Окно «куда сохранить пасскей» при регистрации на сайте.
              PlacementLayer(model: model),
              // Агент представился и просит доступ — лист выдачи с его
              // именем; одно подтверждение PIN и касанием на весь срок.
              AiRequestLayer(model: model),
              // Агент просит подтвердить критичное (удалить, перенести,
              // отправить) — «Разрешить» / «Отклонить», по одной.
              AiConfirmLayer(model: model),
            ]),
          ),
        );
      },
    );
  }
}
