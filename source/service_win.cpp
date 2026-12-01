#include "win_support.hpp"
#include "cleanup_win.hpp"
#include "service_win.hpp"

#include <winsvc.h>

#include <chrono>
#include <iostream>
#include <mutex>
#include <thread>
#include <vector>

namespace zeitgeist {
namespace {
class ServiceHandle {
public:
    // Take ownership of a Service Control Manager or service handle.
    explicit ServiceHandle(SC_HANDLE value = nullptr) : value_(value) {}
    // Release the service handle when the wrapper goes out of scope.
    ~ServiceHandle() { if (value_) CloseServiceHandle(value_); }
    // Keep the handle under a single owner's control.
    ServiceHandle(const ServiceHandle&) = delete;
    // Block assignment that would copy handle ownership.
    ServiceHandle& operator=(const ServiceHandle&) = delete;
    // Borrow the service handle for a management API call.
    SC_HANDLE get() const noexcept { return value_; }
    // Check whether the wrapper holds an open service handle.
    explicit operator bool() const noexcept { return value_ != nullptr; }
private:
    SC_HANDLE value_;
};

// Escape quotes and backslashes so Windows parses the value as one argument.
std::wstring quote_argument(std::wstring_view value) {
    std::wstring quoted = L"\"";
    std::size_t slashes = 0;
    for (const auto character : value) {
        if (character == L'\\') {
            ++slashes;
            continue;
        }
        if (character == L'\"') {
            quoted.append(slashes * 2 + 1, L'\\');
        } else {
            quoted.append(slashes, L'\\');
        }
        slashes = 0;
        quoted += character;
    }
    quoted.append(slashes * 2, L'\\');
    quoted += L'\"';
    return quoted;
}

// Read the current service state, exit code, and progress from the manager.
SERVICE_STATUS_PROCESS query_status(SC_HANDLE service) {
    SERVICE_STATUS_PROCESS status{};
    DWORD bytes = 0;
    if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
                              reinterpret_cast<BYTE*>(&status), sizeof(status), &bytes)) {
        throw windows_error("Read Zeitgeist service status");
    }
    return status;
}

// Poll for a target state and honor the wait hint when the service reports progress.
SERVICE_STATUS_PROCESS wait_for_state(SC_HANDLE service, DWORD wanted, std::chrono::seconds timeout) {
    auto previous_state = DWORD{};
    auto previous_checkpoint = DWORD{};
    auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        const auto status = query_status(service);
        if (status.dwCurrentState == wanted) return status;
        if (status.dwCurrentState == SERVICE_STOPPED) {
            throw std::runtime_error("Zeitgeist service stopped with Windows status " +
                                     std::to_string(status.dwWin32ExitCode));
        }
        const auto now = std::chrono::steady_clock::now();
        if (status.dwWaitHint &&
            (status.dwCurrentState != previous_state || status.dwCheckPoint > previous_checkpoint)) {
            deadline = now + std::chrono::milliseconds(status.dwWaitHint);
            previous_state = status.dwCurrentState;
            previous_checkpoint = status.dwCheckPoint;
        }
        if (now >= deadline) {
            throw std::runtime_error("Timed out waiting for the Zeitgeist service");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
}

// Request a stop when the service accepts controls, then wait for its final status.
SERVICE_STATUS_PROCESS stop_service(SC_HANDLE service) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    for (;;) {
        const auto status = query_status(service);
        if (status.dwCurrentState == SERVICE_STOPPED) return status;
        if (status.dwCurrentState == SERVICE_STOP_PENDING) {
            return wait_for_state(service, SERVICE_STOPPED, std::chrono::seconds(60));
        }
        if (status.dwCurrentState == SERVICE_RUNNING || status.dwCurrentState == SERVICE_PAUSED) {
            SERVICE_STATUS requested{};
            if (ControlService(service, SERVICE_CONTROL_STOP, &requested)) {
                return wait_for_state(service, SERVICE_STOPPED, std::chrono::seconds(60));
            }
            const auto error = GetLastError();
            if (error != ERROR_SERVICE_NOT_ACTIVE && error != ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
                throw windows_error("Stop Zeitgeist Windows service", error);
            }
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            throw std::runtime_error("Timed out stopping the Zeitgeist service");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
}

// Earlier registrations may still own persistent rules recorded in their state directory.
bool uses_legacy_journal(SC_HANDLE service) {
    DWORD size = 0;
    if (QueryServiceConfigW(service, nullptr, 0, &size) || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        throw windows_error("Measure Zeitgeist service configuration");
    }
    std::vector<unsigned char> data(size);
    auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(data.data());
    if (!QueryServiceConfigW(service, config, size, &size)) {
        throw windows_error("Read Zeitgeist service configuration");
    }
    return std::wstring_view(config->lpBinaryPathName).find(L" run-service --state-dir ") != std::wstring_view::npos;
}

// Mark the service registration for deletion, accepting an already pending deletion.
void delete_service(SC_HANDLE service) {
    if (!DeleteService(service)) {
        const auto error = GetLastError();
        if (error != ERROR_SERVICE_MARKED_FOR_DELETE) throw windows_error("Remove Zeitgeist Windows service", error);
    }
}

struct Runtime {
    std::wstring local_ip;
    ServiceBody body = nullptr;
    ServiceStop stop = nullptr;
    SERVICE_STATUS_HANDLE handle = nullptr;
    SERVICE_STATUS status{SERVICE_WIN32_OWN_PROCESS, SERVICE_START_PENDING, 0, NO_ERROR, 0, 1, 30'000};
    std::mutex mutex{};
};

Runtime* runtime = nullptr;

// Update the tracked service state and publish the corresponding controls and wait hint.
DWORD publish_status(Runtime& service, DWORD state, DWORD error = NO_ERROR) {
    auto& status = service.status;
    status.dwCurrentState = state;
    status.dwControlsAccepted = state == SERVICE_RUNNING
        ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN : 0;
    status.dwWin32ExitCode = error;
    status.dwCheckPoint = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING ? 1 : 0;
    status.dwWaitHint = state == SERVICE_START_PENDING ? 30'000 : state == SERVICE_STOP_PENDING ? 60'000 : 0;
    return SetServiceStatus(service.handle, &status) ? NO_ERROR : GetLastError();
}

// Serialize status publication and throw on a reporting failure.
void set_status(Runtime& service, DWORD state) {
    const std::lock_guard lock(service.mutex);
    const auto error = publish_status(service, state);
    if (error != NO_ERROR) throw windows_error("Report Zeitgeist service status", error);
}

// Translate stop and shutdown controls into a pending state and a receiver stop request.
DWORD WINAPI control_handler(DWORD control, DWORD, void*, void* context) {
    if (control == SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    if (control != SERVICE_CONTROL_STOP && control != SERVICE_CONTROL_SHUTDOWN &&
        control != SERVICE_CONTROL_PRESHUTDOWN) return ERROR_CALL_NOT_IMPLEMENTED;
    auto& service = *static_cast<Runtime*>(context);
    const std::lock_guard lock(service.mutex);
    if (service.status.dwCurrentState == SERVICE_RUNNING) {
        const auto error = publish_status(service, SERVICE_STOP_PENDING);
        service.stop();
        return error;
    }
    return NO_ERROR;
}

// Register controls and run the receiver.
void WINAPI service_main(DWORD, wchar_t**) {
    auto& service = *runtime;
    service.handle = RegisterServiceCtrlHandlerExW(service_name, control_handler, &service);
    if (!service.handle) {
        service.status.dwWin32ExitCode = GetLastError();
        return;
    }
    DWORD outcome = ERROR_GEN_FAILURE;
    try {
        set_status(service, SERVICE_START_PENDING);
        if (service.body(service.local_ip) == 0) outcome = NO_ERROR;
    } catch (const std::exception& error) {
        OutputDebugStringA("zeitgeist-spa: ");
        OutputDebugStringA(error.what());
        OutputDebugStringA("\n");
    }
    const std::lock_guard lock(service.mutex);
    publish_status(service, SERVICE_STOPPED, outcome);
}
}

// Quote the executable and any local address override used by the service.
std::wstring service_command_line(const std::filesystem::path& executable,
                                  std::wstring_view local_ip) {
    auto command = quote_argument(executable.native()) + L" run-service";
    if (!local_ip.empty()) command += L" --local-ip " + quote_argument(local_ip);
    return command;
}

// Install and start the automatic LocalSystem service and attempt rollback on failure.
void install_service(const std::filesystem::path& executable, std::wstring_view local_ip) {
    verify_service_files(executable);
    ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE));
    if (!manager) throw windows_error("Open Windows Service Control Manager");
    const auto command = service_command_line(executable, local_ip);
    const wchar_t dependencies[] = L"BFE\0MpsSvc\0";
    ServiceHandle service(CreateServiceW(
        manager.get(), service_name, L"Zeitgeist SPA Receiver",
        SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        command.c_str(), nullptr, nullptr, dependencies, nullptr, nullptr));
    if (!service) throw windows_error("Install Zeitgeist Windows service");

    try {
        SERVICE_DESCRIPTIONW description{const_cast<wchar_t*>(
            L"Authenticates SPA packets and applies temporary, source-scoped Windows Firewall grants.")};
        if (!ChangeServiceConfig2W(service.get(), SERVICE_CONFIG_DESCRIPTION, &description)) {
            throw windows_error("Set Zeitgeist service description");
        }
        SC_ACTION actions[] = {{SC_ACTION_RESTART, 5'000}, {SC_ACTION_RESTART, 15'000}, {SC_ACTION_RESTART, 60'000}};
        SERVICE_FAILURE_ACTIONSW recovery{86'400, nullptr, nullptr, static_cast<DWORD>(std::size(actions)), actions};
        if (!ChangeServiceConfig2W(service.get(), SERVICE_CONFIG_FAILURE_ACTIONS, &recovery)) {
            throw windows_error("Set Zeitgeist service recovery actions");
        }
        SERVICE_FAILURE_ACTIONS_FLAG failure_flag{TRUE};
        if (!ChangeServiceConfig2W(service.get(), SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &failure_flag)) {
            throw windows_error("Enable Zeitgeist recovery for reported failures");
        }
        SERVICE_PRESHUTDOWN_INFO preshutdown{60'000};
        if (!ChangeServiceConfig2W(service.get(), SERVICE_CONFIG_PRESHUTDOWN_INFO, &preshutdown)) {
            throw windows_error("Set Zeitgeist preshutdown timeout");
        }
        if (!StartServiceW(service.get(), 0, nullptr)) throw windows_error("Start Zeitgeist Windows service");
        wait_for_state(service.get(), SERVICE_RUNNING, std::chrono::seconds(30));
    } catch (...) {
        try {
            stop_service(service.get());
            delete_service(service.get());
        } catch (const std::exception& error) {
            std::cerr << "Zeitgeist service install rollback failed: " << error.what() << '\n';
        }
        throw;
    }
}

// Remove the registration after the process and its dynamic firewall session stop.
void uninstall_service() {
    ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager) throw windows_error("Open Windows Service Control Manager");
    ServiceHandle service(OpenServiceW(manager.get(), service_name,
                                       SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | DELETE));
    if (!service) {
        if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) return;
        throw windows_error("Open Zeitgeist Windows service");
    }
    const auto status = stop_service(service.get());
    if (status.dwWin32ExitCode != NO_ERROR && uses_legacy_journal(service.get())) {
        throw windows_error("Legacy firewall cleanup could not be confirmed; service registration retained",
                            status.dwWin32ExitCode);
    }
    delete_service(service.get());
}

// Run the service dispatcher with the receiver configuration and return its exit outcome.
int dispatch_service(const std::wstring& local_ip, ServiceBody body, ServiceStop stop) {
    Runtime configured{local_ip, body, stop};
    runtime = &configured;
    SERVICE_TABLE_ENTRYW table[] = {
        {const_cast<wchar_t*>(service_name), service_main},
        {nullptr, nullptr},
    };
    const auto started = StartServiceCtrlDispatcherW(table);
    runtime = nullptr;
    if (!started) throw windows_error("Connect Zeitgeist to the Service Control Manager");
    return configured.status.dwWin32ExitCode == NO_ERROR ? 0 : 1;
}

// Publish the running state after receiver initialization completes.
void report_service_running() { set_status(*runtime, SERVICE_RUNNING); }

// Advance the checkpoint to show the manager that a pending transition is progressing.
void report_service_progress() {
    auto& service = *runtime;
    const std::lock_guard lock(service.mutex);
    auto& status = service.status;
    if (status.dwCurrentState == SERVICE_START_PENDING || status.dwCurrentState == SERVICE_STOP_PENDING) {
        ++status.dwCheckPoint;
        SetServiceStatus(service.handle, &status);
    }
}
}
