; Установщик xFloat для Windows (Inno Setup 6).
;
; Сборку делает CI; руками так же:
;
;   iscc /DAppVersion=0.4.54 /DRoot=C:\src\xFloat app\packaging\windows\xfloat.iss
;
; Почему Inno Setup, а не MSIX/MSI. MSIX требует подписанного пакета
; (сертификата у нас нет) и живёт в песочнице, где служба не увидит
; PC/SC так, как ей нужно. MSI тянет WiX и права администратора. Inno
; ставится одной командой на раннер, собирает один exe и умеет
; ставить В ПРОФИЛЬ человека — без прав администратора.
;
; Установка пользовательская (%LOCALAPPDATA%\Programs\xFloat):
;  * пароль администратора не нужен ни при установке, ни при обновлении —
;    отсюда и молчаливые обновления (служба запускает этот же установщик
;    с /VERYSILENT, проверив подпись релиза, см. update.rs);
;  * цена: файлы программы может подменить сам пользователь (и любая
;    программа под ним). На Linux/macOS программа лежит в каталоге root;
;    здесь такой защиты нет.

#ifndef AppVersion
  #error Передайте версию: /DAppVersion=0.4.54
#endif
#ifndef Root
  #define Root "..\..\.."
#endif

#define Bundle   Root + "\app\build\windows\x64\runner\Release"
#define AgentDir Root + "\rust\target\release"
#define TdDir    Root + "\build\tdlib-win"

[Setup]
; Идентификатор приложения — НЕ менять: по нему обновление находит
; прежнюю установку.
AppId={{6B0F3C61-2C4E-4D7B-9E1A-58F2C1A7E0B4}
AppName=xFloat
AppVersion={#AppVersion}
AppVerName=xFloat {#AppVersion}
AppPublisher=code-nox
AppPublisherURL=https://github.com/zxczxcas1/xFloat
AppUpdatesURL=https://github.com/zxczxcas1/xFloat/releases
DefaultDirName={localappdata}\Programs\xFloat
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#Root}\build
; Имя файла ищет служба при обновлении (update.rs::pick) — не менять.
OutputBaseFilename=xFloat-Setup-{#AppVersion}-x64
SetupIconFile={#Root}\app\windows\runner\resources\app_icon.ico
UninstallDisplayIcon={app}\xfloat.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; Окно и службу закрываем сами (PrepareToInstall ниже) — Restart Manager
; служба без окна не слушается.
CloseApplications=no
RestartApplications=no

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
; Окно (Flutter) — весь бандл: exe, flutter_windows.dll, плагины, data\.
Source: "{#Bundle}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; Служба и её сторож (без консольного окна, перезапуск после падения).
Source: "{#AgentDir}\agent.exe"; DestDir: "{app}"; DestName: "xfloat-agent.exe"; Flags: ignoreversion
Source: "{#AgentDir}\xfloat-agentw.exe"; DestDir: "{app}"; Flags: ignoreversion
; TDLib для личного Telegram — если конвейер её собрал. Нет — сборка без
; Telegram-аккаунта (служба скажет об этом сама).
Source: "{#TdDir}\*.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#Root}\build\xfloat-pins.txt"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
; Общий токен обновлений (только чтение релизов) — если задан в конвейере.
Source: "{#Root}\build\update-token"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[InstallDelete]
Type: files; Name: "{app}\xfloat-pins.txt"

[Icons]
Name: "{autoprograms}\xFloat"; Filename: "{app}\xfloat.exe"
Name: "{autodesktop}\xFloat"; Filename: "{app}\xfloat.exe"; Tasks: desktopicon

[Registry]
; Автозапуск службы при входе — тот же ключ, что пишет
; `xfloat-agent install-daemon` (launchd.rs, ветка Windows).
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "xFloatAgent"; ValueData: """{app}\xfloat-agentw.exe"""; Flags: uninsdeletevalue

; Мост браузера: ключи NativeMessagingHosts пишет служба (`xfloat-agent
; install-browser`, browser.rs) — при удалении снимаем их, не создавая.
Root: HKCU; Subkey: "Software\Google\Chrome\NativeMessagingHosts\com.codenox.secrets_yubikey"; Flags: uninsdeletekey dontcreatekey
Root: HKCU; Subkey: "Software\Mozilla\NativeMessagingHosts\com.codenox.secrets_yubikey"; Flags: uninsdeletekey dontcreatekey
Root: HKCU; Subkey: "Software\Microsoft\Edge\NativeMessagingHosts\com.codenox.secrets_yubikey"; Flags: uninsdeletekey dontcreatekey
Root: HKCU; Subkey: "Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.codenox.secrets_yubikey"; Flags: uninsdeletekey dontcreatekey

[Run]
; Служба — сразу, и при ручной установке, и при молчаливом обновлении.
Filename: "{app}\xfloat-agentw.exe"; Flags: nowait runhidden
; Окно: после ручной установки — галочкой; после обновления — только
; если оно было открыто (иначе молчаливое обновление открывало бы окно
; само по себе посреди работы).
Filename: "{app}\xfloat.exe"; Description: "{cm:LaunchProgram,xFloat}"; Flags: nowait postinstall skipifsilent
Filename: "{app}\xfloat.exe"; Flags: nowait; Check: GuiWasRunning

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM xfloat-agentw.exe"; Flags: runhidden; RunOnceId: "KillWatchdog"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM xfloat-agent.exe"; Flags: runhidden; RunOnceId: "KillAgent"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM xfloat.exe"; Flags: runhidden; RunOnceId: "KillGui"

[Code]
var
  GuiRunning: Boolean;

function GuiWasRunning(): Boolean;
begin
  Result := WizardSilent() and GuiRunning;
end;

function OpenProcess(Access: Cardinal; Inherit: Boolean; Pid: Cardinal): THandle;
  external 'OpenProcess@kernel32.dll stdcall';
function TerminateProcess(H: THandle; Code: Cardinal): Boolean;
  external 'TerminateProcess@kernel32.dll stdcall';
function CloseHandle(H: THandle): Boolean;
  external 'CloseHandle@kernel32.dll stdcall';

{ Завершить процессы по имени, открывая их ТОЛЬКО правом завершения.
  taskkill просит ещё и сведения о процессе, а служба 0.4.57+61 закрыла
  свой процесс списком доступа — taskkill получал «Access is denied», и
  установка падала на замене xfloat-agent.exe. PID —
  через WMI: он перечисляет процессы, не открывая их. }
procedure TerminateByName(const Image: String);
var
  Loc, Svc, Set_, Item: Variant;
  I: Integer;
  H: THandle;
begin
  try
    Loc := CreateOleObject('WbemScripting.SWbemLocator');
    Svc := Loc.ConnectServer('.', 'root\CIMV2');
    Set_ := Svc.ExecQuery('SELECT ProcessId FROM Win32_Process WHERE Name = ''' + Image + '''');
    for I := 0 to Set_.Count - 1 do
    begin
      Item := Set_.ItemIndex(I);
      H := OpenProcess(1, False, Item.ProcessId);
      if H <> 0 then
      begin
        TerminateProcess(H, 0);
        CloseHandle(H);
      end;
    end;
  except
  end;
end;

procedure Kill(const Image: String);
var
  Rc: Integer;
begin
  TerminateByName(Image);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM ' + Image, '', SW_HIDE,
       ewWaitUntilTerminated, Rc);
end;

function IsRunning(const Image: String): Boolean;
var
  Rc: Integer;
begin
  { tasklist отвечает 0 и тогда, когда ничего не нашёл, — поэтому ищем
    имя в выводе через find: тот отвечает 1, если строки нет. }
  Result := Exec(ExpandConstant('{cmd}'),
    '/C tasklist /FI "IMAGENAME eq ' + Image + '" /NH | find /I "' + Image + '"',
    '', SW_HIDE, ewWaitUntilTerminated, Rc) and (Rc = 0);
end;

{ Удаление: [UninstallRun] выше зовёт taskkill, а он не может остановить
  службу, закрытую списком доступа. Перед удалением файлов — тем же путём,
  что и установка: только правом завершения. }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    TerminateByName('xfloat-agentw.exe');
    TerminateByName('xfloat-agent.exe');
    TerminateByName('xfloat.exe');
    Sleep(500);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  GuiRunning := IsRunning('xfloat.exe');
  { Сначала сторож — иначе он тут же поднимет службу снова. Vault при
    этом запирается: служба держит его только в памяти. }
  Kill('xfloat-agentw.exe');
  Kill('xfloat-agent.exe');
  Kill('xfloat.exe');
  Sleep(500);
  Result := '';
end;
