# Safari: приложение-обёртка

Safari не читает манифесты native messaging — расширение обязано жить
внутри macOS-приложения, а мостом служит обработчик appex на Swift.
Логика расширения (`extension/`) общая для всех трёх браузеров и
изменений не требует: фон сам откатывается с `connectNative` на
`sendNativeMessage` + будильник.

**Состояние: НЕ ПРОВЕРЕНО ЗАПУСКОМ.** На машине разработки нет Xcode
(только CommandLineTools), собрать и прогнать обёртку негде. Всё ниже —
подготовленный путь, а не пройденный.

## Что уже готово

- `SafariWebExtensionHandler.swift` — мост в сокет демона, полный код;
- у демона есть `--extra-socket ПУТЬ` — второй сокет в групповом
  контейнере (песочница appex видит только его), **проверен запуском**;
- фон расширения умеет жить без постоянного порта (опрос будильником,
  автовыход с опозданием до полуминуты — честный потолок канала).

## Сборка, когда появится Xcode

1. Установить Xcode, переключить инструменты:
   `sudo xcode-select -s /Applications/Xcode.app`
2. Сгенерировать проект из расширения:
   ```
   xcrun safari-web-extension-converter extension/ \
     --project-location safari/ --app-name SecretsYubikey \
     --bundle-identifier com.code-nox.secrets-yubikey --macos-only --no-open
   ```
3. Заменить сгенерированный `SafariWebExtensionHandler.swift` нашим.
4. В targets приложения и расширения включить App Groups с одинаковой
   группой `<TEAMID>.com.code-nox.secrets-yubikey`; тот же ID вписать
   в константу `appGroup` обработчика.
5. Демону добавить второй сокет:
   ```
   agent daemon --extra-socket \
     "$HOME/Library/Group Containers/<TEAMID>.com.code-nox.secrets-yubikey/agent.sock"
   ```
   (в `install-daemon` появится флагом, когда путь станет известен).
6. Собрать, запустить приложение один раз, включить расширение
   в Safari → Настройки → Расширения. Для незподписанной сборки —
   Develop → Allow Unsigned Extensions (на каждый запуск Safari).

## Почему групповой контейнер, а не TCP на localhost

Порт на localhost слушал бы для **всех** локальных процессов и любых
страниц любого браузера (WebSocket), и пришлось бы городить проверку
происхождения. Сокет в групповом контейнере закрыт правами файловой
системы и виден ровно двум сторонам: демону и песочнице расширения.
