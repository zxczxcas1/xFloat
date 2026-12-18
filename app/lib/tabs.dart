class Tabs {
  /// Порядок ВЕРХНЕЙ части рельса.
  // Три смысловые группы, между ними — разделители рельса (см. Shell):
  // 0-2 ваше · 3-4 инфраструктура · 5 обмен.
  static const res = 0; // Секреты
  static const keys = 1; // Ключи
  static const rot = 2; // Смена паролей
  static const srv = 3; // Устройства
  static const play = 4; // Плейбуки
  static const work = 5; // Обмен

  /// Нижняя часть рельса — она прижата к низу, но в общей нумерации
  /// идёт следом.
  static const help = 6; // Справка
  static const set = 7; // Настройки

  static const web = 8; // Веб
  static const rdp = 9; // Удалённые столы (RDP, VNC, WinBox)
  static const smb = 10; // Папки
  static const api = 11; // API и базы

  static const access = 12; // AI

  static const comm = 13; // Связь

  /// «Люди»: кому и чем делились — ФИО, должность, каналы, история
  /// передач. Рядом с «AI» в блоке рельса.
  static const people = 14; // Люди

  /// Сколько всего вкладок.
  static const count = 15;
}
