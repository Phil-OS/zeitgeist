#pragma once

#include <filesystem>
#include <string>
#include <string_view>

namespace zeitgeist {
inline constexpr wchar_t service_name[] = L"ZeitgeistSPA";

using ServiceBody = int (*)(const std::wstring& local_ip);
using ServiceStop = void (*)();

// Build the command line stored in the Windows service registration.
std::wstring service_command_line(const std::filesystem::path& executable,
                                  std::wstring_view local_ip = {});
// Register the receiver service, configure recovery, and wait for startup.
void install_service(const std::filesystem::path& executable,
                     std::wstring_view local_ip = {});
// Stop the installed service and remove its registration after successful cleanup.
void uninstall_service();
// Hand the receiver body and stop callback to the Service Control Manager.
int dispatch_service(const std::wstring& local_ip, ServiceBody body, ServiceStop stop);
// Tell the Service Control Manager that the receiver is ready.
void report_service_running();
// Refresh the service checkpoint while starting or stopping.
void report_service_progress();
}
