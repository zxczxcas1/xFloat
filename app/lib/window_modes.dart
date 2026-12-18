import 'dart:io';
import 'dart:ui';

import 'package:screen_retriever/screen_retriever.dart';
import 'package:window_manager/window_manager.dart';

const double kNarrow = 540;
const double kMaxWidth = 56 + 1040;
/// Широкий — ровно под содержимое.
const double kWide = kMaxWidth;
/// Предел окна: ширина — по содержимому, высота — любая.
const Size kMaxWindow = Size(kMaxWidth, 100000);
/// Ниже этого интерфейс сминается в нечитаемое, поэтому дальше не пускаем.
const Size kMinWindow = Size(380, 460);

Future<void> applyView(String view) async {
  // «Свой размер» — единственный вид, который НИЧЕГО не навязывает:
  // человек тянет окно как хочет, мы только держим нижнюю границу,
  // чтобы интерфейс не сминался в нечитаемое.
  if (view == 'free') return;

  // Развёрнутое окно НЕ принимает новый размер: и setSize, и setBounds
  // на нём молча ничего не делают, и выбор вида выглядел сломанным —
  // человек жал «Компактно» из полного экрана, и не менялось ничего.
  if (await windowManager.isFullScreen()) {
    await windowManager.setFullScreen(false);
  }
  if (await windowManager.isMaximized()) {
    await windowManager.unmaximize();
  }

  // Высоту берём от экрана, если он о себе рассказывает.
  double? screenH;
  Offset origin = Offset.zero;
  Size area = const Size(1440, 900);
  try {
    final d = await screenRetriever.getPrimaryDisplay();
    area = d.visibleSize ?? d.size;
    origin = d.visiblePosition ?? Offset.zero;
    screenH = area.height;
  } catch (_) {
    screenH = null; // экран о себе не рассказал — берём разумные числа
  }
  final tall = screenH == null ? 900.0 : screenH - 80;

  // Wayland запрещает клиенту задавать позицию окна: setBounds с
  // координатами молча игнорируется/ломает геометрию. Там задаём только
  // размер по центру; «колонку у края» тайлит сам композитор.
  final wayland = Platform.isLinux &&
      (Platform.environment['WAYLAND_DISPLAY'] ?? '').isNotEmpty;
  final size = switch (view) {
    'dock' => Size(kNarrow, tall),
    'half' => Size(kNarrow, tall * .62),
    // «Широкий» ровно под содержимое: шире делать нечего — колонка
    // карточек всё равно ограничена по ширине, дальше идёт пустота.
    _ => const Size(kWide, 760),
  };
  if (wayland) {
    await windowManager.setSize(size);
    await windowManager.center();
    return;
  }

  final right = origin.dx + area.width;
  final bounds = switch (view) {
    // колонка и компактно — у правого края, там их и держат
    'dock' || 'half' => Rect.fromLTWH(
        right - size.width - 20, origin.dy + 18, size.width, size.height),
    _ => Rect.fromCenter(
        center: Offset(origin.dx + area.width / 2, origin.dy + area.height / 2),
        width: size.width,
        height: size.height),
  };
  await windowManager.setBounds(bounds, animate: true);
}
