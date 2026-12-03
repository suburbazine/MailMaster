#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <windows.h>

#include <algorithm>
#include <cctype>
#include <string>
#include <vector>

#include "flutter_window.h"
#include "utils.h"

namespace {

bool MatchesLifecycleFlag(const std::string& lower_arg, const char* flag) {
  const std::string f(flag);
  return lower_arg == f ||
         (lower_arg.size() > f.size() &&
          lower_arg.compare(0, f.size(), f) == 0 &&
          lower_arg[f.size()] == '=');
}

// Velopack / Squirrel invokes the main executable synchronously during install,
// update, and uninstall with lifecycle hook flags. The app MUST exit promptly
// before initializing Flutter or locking files/DLLs in `current\`, otherwise
// Velopack times out and reports write-lock upgrade failures.
// Note: `--veloapp-firstrun` is intentionally excluded so first launch opens normally.
bool IsVelopackLifecycleHook(const std::vector<std::string>& args) {
  static constexpr const char* kExitHooks[] = {
      "--veloapp-install",
      "--veloapp-updated",
      "--veloapp-obsolete",
      "--veloapp-uninstall",
      "--squirrel-install",
      "--squirrel-updated",
      "--squirrel-obsolete",
      "--squirrel-uninstall",
  };
  for (const auto& raw : args) {
    std::string lower = raw;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    for (const char* hook : kExitHooks) {
      if (MatchesLifecycleFlag(lower, hook)) {
        return true;
      }
    }
  }
  return false;
}

}  // namespace

int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE prev,
                      _In_ wchar_t *command_line, _In_ int show_command) {
  std::vector<std::string> command_line_arguments =
      GetCommandLineArguments();

  if (IsVelopackLifecycleHook(command_line_arguments)) {
    return EXIT_SUCCESS;
  }

  // Attach to console when present (e.g., 'flutter run') or create a
  // new console when running with a debugger.
  if (!::AttachConsole(ATTACH_PARENT_PROCESS) && ::IsDebuggerPresent()) {
    CreateAndAttachConsole();
  }

  // Initialize COM, so that it is available for use in the library and/or
  // plugins.
  ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

  flutter::DartProject project(L"data");

  project.set_dart_entrypoint_arguments(std::move(command_line_arguments));

  FlutterWindow window(project);
  Win32Window::Point origin(10, 10);
  Win32Window::Size size(1360, 840);
  if (!window.Create(L"MailMaster \u2014 Secure Email Client", origin, size)) {
    return EXIT_FAILURE;
  }
  window.SetQuitOnClose(true);

  ::MSG msg;
  while (::GetMessage(&msg, nullptr, 0, 0)) {
    ::TranslateMessage(&msg);
    ::DispatchMessage(&msg);
  }

  ::CoUninitialize();
  return EXIT_SUCCESS;
}
