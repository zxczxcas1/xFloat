#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <windows.h>

#include "flutter_window.h"
#include "utils.h"

#include <wchar.h>

#include <iterator>
#include <string>

namespace {

constexpr wchar_t kMutexName[] = L"Local\\xFloat-window";

std::wstring ExePath(HANDLE process) {
  wchar_t buf[MAX_PATH * 2];
  DWORD n = static_cast<DWORD>(std::size(buf));
  if (!::QueryFullProcessImageNameW(process, 0, buf, &n)) return L"";
  return std::wstring(buf, n);
}

struct Found {
  std::wstring self;
  HWND hwnd = nullptr;
};

BOOL CALLBACK FindOurs(HWND hwnd, LPARAM lp) {
  auto* f = reinterpret_cast<Found*>(lp);
  wchar_t cls[64];
  if (!::GetClassNameW(hwnd, cls, 64) ||
      std::wstring(cls) != L"FLUTTER_RUNNER_WIN32_WINDOW") {
    return TRUE;
  }
  DWORD pid = 0;
  ::GetWindowThreadProcessId(hwnd, &pid);
  if (pid == ::GetCurrentProcessId()) return TRUE;
  HANDLE p = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (!p) return TRUE;
  // Окно Flutter бывает у любой программы — берём только своё, по пути
  // к исполняемому файлу.
  const bool ours = _wcsicmp(ExePath(p).c_str(), f->self.c_str()) == 0;
  ::CloseHandle(p);
  if (!ours) return TRUE;
  f->hwnd = hwnd;
  return FALSE;
}

// Показать окно уже запущенной копии. false — не нашли.
bool ShowRunning() {
  Found f;
  f.self = ExePath(::GetCurrentProcess());
  ::EnumWindows(FindOurs, reinterpret_cast<LPARAM>(&f));
  if (!f.hwnd) return false;
  ::ShowWindow(f.hwnd, ::IsIconic(f.hwnd) ? SW_RESTORE : SW_SHOW);
  ::SetForegroundWindow(f.hwnd);
  return true;
}

// Занять «одно окно». Перезапуск после обновления (--restart) ждёт, пока
// старая копия выйдет: она запускает нас и сразу завершается.
HANDLE TakeSingle(bool restart) {
  for (int i = 0; i < (restart ? 100 : 1); ++i) {
    HANDLE m = ::CreateMutexW(nullptr, TRUE, kMutexName);
    if (m && ::GetLastError() != ERROR_ALREADY_EXISTS) return m;
    if (m) ::CloseHandle(m);
    if (restart) ::Sleep(100);
  }
  return nullptr;
}

}  // namespace

int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE prev,
                      _In_ wchar_t *command_line, _In_ int show_command) {
  // Attach to console when present (e.g., 'flutter run') or create a
  // new console when running with a debugger.
  if (!::AttachConsole(ATTACH_PARENT_PROCESS) && ::IsDebuggerPresent()) {
    CreateAndAttachConsole();
  }

  // Initialize COM, so that it is available for use in the library and/or
  // plugins.
  const bool restart = wcsstr(command_line, L"--restart") != nullptr;
  HANDLE single = TakeSingle(restart);
  if (!single) {
    // Копия уже идёт: показать её. Не нашли окна (оно ещё создаётся) —
    // всё равно выходим: вторая копия хуже секунды ожидания.
    ShowRunning();
    return EXIT_SUCCESS;
  }

  ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

  flutter::DartProject project(L"data");

  std::vector<std::string> command_line_arguments =
      GetCommandLineArguments();

  project.set_dart_entrypoint_arguments(std::move(command_line_arguments));

  FlutterWindow window(project);
  Win32Window::Point origin(10, 10);
  Win32Window::Size size(1280, 720);
  if (!window.Create(L"xFloat", origin, size)) {
    return EXIT_FAILURE;
  }
  window.SetQuitOnClose(true);

  ::MSG msg;
  while (::GetMessage(&msg, nullptr, 0, 0)) {
    ::TranslateMessage(&msg);
    ::DispatchMessage(&msg);
  }

  ::CoUninitialize();
  ::ReleaseMutex(single);
  ::CloseHandle(single);
  return EXIT_SUCCESS;
}
