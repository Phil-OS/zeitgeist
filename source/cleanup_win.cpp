#include "cleanup_win.hpp"
#include "firewall_win.hpp"

#include <aclapi.h>
#include <sddl.h>

#include <fstream>
#include <iostream>
#include <vector>

namespace zeitgeist {
namespace {
class RestrictedAccess {
public:
    // Build a protected security descriptor granting access to SYSTEM and Administrators.
    explicit RestrictedAccess(bool inheritable = true) {
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                inheritable ? L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" : L"D:P(A;;GA;;;SY)(A;;GA;;;BA)",
                SDDL_REVISION_1, &descriptor_, nullptr)) {
            throw windows_error("Build administrators and SYSTEM ACL");
        }
        attributes.lpSecurityDescriptor = descriptor_;
    }
    // Free the descriptor backing the security attributes.
    ~RestrictedAccess() { LocalFree(descriptor_); }
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
private:
    PSECURITY_DESCRIPTOR descriptor_ = nullptr;
};

// Escape one argument for the cleanup worker's Windows command line.
std::wstring quoted(const std::wstring& text) {
    // Double backslashes before quotes and the closing quote for the Windows argv parser.
    std::wstring result = L"\"";
    std::size_t slashes = 0;
    for (const auto c : text) {
        if (c == L'\\') {
            ++slashes;
        } else {
            result.append(c == L'"' ? 2 * slashes + 1 : slashes, L'\\');
            result += c;
            slashes = 0;
        }
    }
    result.append(2 * slashes, L'\\');
    result += L'"';
    return result;
}

// Encode an inherited handle value as a decimal command-line argument.
std::wstring handle_argument(HANDLE handle) {
    return std::to_wstring(reinterpret_cast<std::uintptr_t>(handle));
}

class Inheritance {
public:
    // Allocate and initialize a process attribute list for the explicit handle list.
    Inheritance() {
        SIZE_T bytes = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
        if (bytes == 0) throw windows_error("Size worker inheritance list");
        storage_.resize(bytes);
        list = reinterpret_cast<PPROC_THREAD_ATTRIBUTE_LIST>(storage_.data());
        if (!InitializeProcThreadAttributeList(list, 1, 0, &bytes)) throw windows_error("Initialize worker inheritance list");
    }
    // Release the process attribute list before its backing storage is destroyed.
    ~Inheritance() { DeleteProcThreadAttributeList(list); }
    PPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
private:
    std::vector<unsigned char> storage_;
};

// Require an open disk file without directory or reparse-point attributes.
void regular_file(HANDLE file) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
        throw std::runtime_error("State files must be regular files in the restricted directory");
    }
}

class TrustedSids {
public:
    // Collect the receiver's identity and the Windows principals trusted by path validation.
    TrustedSids() {
        HANDLE opened = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &opened)) throw windows_error("Open receiver identity");
        Handle token(opened);
        DWORD bytes = 0;
        GetTokenInformation(token.get(), TokenUser, nullptr, 0, &bytes);
        user_.resize(bytes);
        if (!GetTokenInformation(token.get(), TokenUser, user_.data(), bytes, &bytes)) {
            throw windows_error("Read receiver identity");
        }
        DWORD sid_size = static_cast<DWORD>(system_.size());
        if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system_.data(), &sid_size)) throw windows_error("Build SYSTEM SID");
        sid_size = static_cast<DWORD>(admins_.size());
        if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins_.data(), &sid_size)) {
            throw windows_error("Build Administrators SID");
        }
        // Servicing owns some system directories that can be ancestors of the state directory.
        if (!ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", &installer_)) {
            throw windows_error("Build TrustedInstaller SID");
        }
    }
    // Free the allocated TrustedInstaller SID.
    ~TrustedSids() { LocalFree(installer_); }
    // Check whether a SID identifies a principal allowed for this path.
    bool contains(PSID sid, bool allow_installer) {
        return IsValidSid(sid) &&
            (EqualSid(sid, system_.data()) || EqualSid(sid, admins_.data()) ||
             EqualSid(sid, reinterpret_cast<TOKEN_USER*>(user_.data())->User.Sid) ||
             (allow_installer && EqualSid(sid, installer_)));
    }
private:
    std::array<unsigned char, SECURITY_MAX_SID_SIZE> system_{};
    std::array<unsigned char, SECURITY_MAX_SID_SIZE> admins_{};
    std::vector<unsigned char> user_;
    PSID installer_ = nullptr;
};

constexpr DWORD replaces_child = DELETE | FILE_DELETE_CHILD | FILE_WRITE_ATTRIBUTES |
                                 WRITE_DAC | WRITE_OWNER | GENERIC_ALL;

// Verify the path type and owner, then reject sensitive access granted to untrusted principals.
void check_acl(const std::filesystem::path& path, TrustedSids& trusted, bool ancestor, bool directory,
               DWORD restricted_access = MAXDWORD) {
    const auto attributes = GetFileAttributesW(path.c_str());
    const bool is_directory = (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        is_directory != directory) throw std::runtime_error("Unexpected state directory or file type: " + path.u8string());

    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR raw = nullptr;
    const auto status = GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                             &owner, nullptr, &dacl, nullptr, &raw);
    if (status != ERROR_SUCCESS) throw windows_error("Read state ACL", status);
    const std::unique_ptr<void, decltype(&LocalFree)> descriptor(raw, LocalFree);
    const bool allow_installer = ancestor || restricted_access != MAXDWORD;
    if (owner == nullptr || dacl == nullptr || !trusted.contains(owner, allow_installer) || !IsValidAcl(dacl)) {
        throw std::runtime_error("Untrusted owner or unrestricted ACL: " + path.u8string());
    }
    for (DWORD index = 0; index < dacl->AceCount; ++index) {
        void* ace = nullptr;
        if (!GetAce(dacl, index, &ace)) throw windows_error("Read state ACL entry");
        const auto* header = static_cast<const ACE_HEADER*>(ace);
        if ((header->AceFlags & INHERIT_ONLY_ACE) != 0 || header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
            throw std::runtime_error("Unsupported access entry on state path: " + path.u8string());
        }
        auto* allowed = static_cast<ACCESS_ALLOWED_ACE*>(ace);
        const bool restricted = ancestor ? (allowed->Mask & replaces_child) != 0
                                         : restricted_access == MAXDWORD || (allowed->Mask & restricted_access) != 0;
        if (restricted && !trusted.contains(&allowed->SidStart, allow_installer)) {
            throw std::runtime_error("Untrusted access on protected path: " + path.u8string());
        }
    }
}

// Validate each parent directory up to the root for unsafe replacement permissions.
void verify_ancestors(const std::filesystem::path& directory, TrustedSids& trusted) {
    for (auto parent = directory.parent_path(); !parent.empty();) {
        check_acl(parent, trusted, true, true);
        const auto next = parent.parent_path();
        if (next == parent) break;
        parent = next;
    }
}
}

// Open a regular lock file with exclusive sharing to keep a second receiver out.
InstanceLock::InstanceLock(const std::filesystem::path& directory)
    : file_(CreateFileW((directory / L"receiver.lock").c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                        nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)) {
    if (!file_) throw windows_error("Acquire exclusive receiver lock");
    regular_file(file_.get());
}

// Open or create the protected global mutex keyed by server ID.
MutationMutex::MutationMutex(const ServerId& server) {
    // Inherited file ACL entries are not needed on a kernel object.
    const auto name = L"Global\\ZeitgeistSPA-" + widen_ascii(hex_id(server));
    RestrictedAccess acl(false);
    mutex_.reset(CreateMutexW(&acl.attributes, FALSE, name.c_str()));
    if (!mutex_) throw windows_error("Create firewall mutation lock");
}

// Wait up to five seconds for the mutex and accept ownership of an abandoned mutex.
MutationMutex::Guard::Guard(const MutationMutex& mutex) : mutex_(mutex.mutex_.get()) {
    const auto result = WaitForSingleObject(mutex_, 5000);
    if (result == WAIT_TIMEOUT) throw std::runtime_error("Firewall mutation lock timed out");
    if (result != WAIT_OBJECT_0 && result != WAIT_ABANDONED) throw windows_error("Acquire firewall mutation lock");
}

// Release ownership so another process can mutate the firewall.
MutationMutex::Guard::~Guard() { ReleaseMutex(mutex_); }

// Launch a cleanup process with only the parent and readiness handles inherited.
Worker::Worker(const std::filesystem::path& directory, const InstanceId& instance) {
    SECURITY_ATTRIBUTES inheritable{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    Handle ready(CreateEventW(&inheritable, TRUE, FALSE, nullptr));
    if (!ready) throw windows_error("Create worker ready event");
    HANDLE parent_value = nullptr;
    const auto self = GetCurrentProcess();
    if (!DuplicateHandle(self, self, self, &parent_value, SYNCHRONIZE, TRUE, 0)) {
        throw windows_error("Create worker's parent handle");
    }
    Handle parent(parent_value);
    wchar_t executable[32768]{};
    const auto length = GetModuleFileNameW(nullptr, executable, static_cast<DWORD>(std::size(executable)));
    if (length == 0 || length == std::size(executable)) throw windows_error("Find current executable");
    auto command = quoted(executable) + L" --cleanup " + quoted(directory.native()) + L' ' +
                   widen_ascii(hex_id(instance)) + L' ' + handle_argument(parent.get()) + L' ' +
                   handle_argument(ready.get());
    Inheritance inheritance;
    HANDLE inherited[] = {parent.get(), ready.get()};
    if (!UpdateProcThreadAttribute(inheritance.list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   inherited, sizeof(inherited), nullptr, nullptr)) {
        throw windows_error("Restrict inherited worker handles");
    }
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = inheritance.list;
    PROCESS_INFORMATION data{};
    if (!CreateProcessW(executable, command.data(), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr,
                        &startup.StartupInfo, &data)) throw windows_error("Start firewall cleanup worker");
    Handle thread(data.hThread);
    process_.reset(data.hProcess);
    pid_ = data.dwProcessId;
    HANDLE status[] = {ready.get(), process_.get()};
    if (WaitForMultipleObjects(static_cast<DWORD>(std::size(status)), status, FALSE, 10000) != WAIT_OBJECT_0 || !alive()) {
        throw std::runtime_error("Firewall cleanup worker did not become ready; check cleanup.log in the state directory");
    }
}

// Poll the process handle without blocking.
bool Worker::alive() const { return WaitForSingleObject(process_.get(), 0) == WAIT_TIMEOUT; }

// Create restricted storage and persist the generated secret and server identity.
void init_state_directory(const std::filesystem::path& directory) {
    TrustedSids trusted;
    verify_ancestors(directory, trusted);
    RestrictedAccess acl;
    if (!CreateDirectoryW(directory.c_str(), &acl.attributes)) throw windows_error("Create new restricted state directory");
    check_acl(directory, trusted, false, true);
    Secret secret{};
    random_bytes(secret.data(), secret.size());
    const auto server = random_id();
    const auto key_path = directory / L"secret.key";
    {
        Handle file(CreateFileW(key_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!file) throw windows_error("Create shared secret file");
        DWORD written = 0;
        if (!WriteFile(file.get(), secret.data(), static_cast<DWORD>(secret.size()), &written, nullptr) ||
            written != secret.size() || !FlushFileBuffers(file.get())) throw windows_error("Persist shared secret");
    }
    State::provision(directory / L"state.db", secret, server);
    SecureZeroMemory(secret.data(), secret.size());
    std::cout << "Server ID: " << hex_id(server) << '\n';
    std::cout << "Secret file: " << key_path.u8string() << '\n';
}

// Check the directory and each existing receiver file for trusted ownership and access.
void verify_state_access(const std::filesystem::path& directory) {
    TrustedSids trusted;
    verify_ancestors(directory, trusted);
    check_acl(directory, trusted, false, true);
    for (const auto* name : {L"secret.key", L"state.db", L"state.db-journal", L"state.db-wal", L"state.db-shm",
                            L"receiver.lock", L"cleanup.log", L"service.log"}) {
        const auto path = directory / name;
        if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
            const auto error = GetLastError();
            if (error == ERROR_FILE_NOT_FOUND) continue;
            throw windows_error("Read state file attributes", error);
        }
        check_acl(path, trusted, false, false);
    }
}

// Restrict ownership and write access to trusted principals for the service executable and WinDivert files.
void verify_service_files(const std::filesystem::path& executable) {
    TrustedSids trusted;
    const auto directory = executable.parent_path();
    // LocalSystem will load the executable and these dependencies by path on each restart.
    constexpr DWORD writes = replaces_child | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | GENERIC_WRITE;
    verify_ancestors(directory, trusted);
    check_acl(directory, trusted, false, true, writes);
    check_acl(executable, trusted, false, false, writes);
    check_acl(directory / L"WinDivert.dll", trusted, false, false, writes);
    check_acl(directory / L"WinDivert64.sys", trusted, false, false, writes);
}

// Convert Windows uptime in milliseconds to the grant manager's tick type.
Tick monotonic_tick() { return Tick(std::chrono::milliseconds(GetTickCount64())); }

// Open and read exactly one shared secret from a regular file.
Secret load_secret(const std::filesystem::path& directory) {
    Handle file(CreateFileW((directory / L"secret.key").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!file) throw windows_error("Open shared secret file");
    regular_file(file.get());
    Secret secret{};
    LARGE_INTEGER length{};
    if (!GetFileSizeEx(file.get(), &length) || length.QuadPart != static_cast<LONGLONG>(secret.size())) {
        throw std::runtime_error("Expected a 32-byte shared secret file");
    }
    DWORD read = 0;
    if (!ReadFile(file.get(), secret.data(), static_cast<DWORD>(secret.size()), &read, nullptr) || read != secret.size()) {
        throw windows_error("Read shared secret file");
    }
    return secret;
}

// Poll for expiry while the receiver runs, then retry instance cleanup until it succeeds.
int run_cleanup(const std::filesystem::path& directory, InstanceId instance, HANDLE parent_value, HANDLE ready_value) {
    Handle parent(parent_value);
    Handle ready(ready_value);
    bool trusted_state = false;
    try {
        verify_state_access(directory);
        trusted_state = true;
        State state(directory / L"state.db", load_secret(directory));
        WindowsFirewall firewall(state.server_id());
        MutationMutex mutex(state.server_id());
        GrantManager manager(state, firewall, instance);
        if (!SetEvent(ready.get())) throw windows_error("Signal worker readiness");
        for (;;) {
            const auto status = WaitForSingleObject(parent.get(), 200);
            if (status != WAIT_OBJECT_0 && status != WAIT_TIMEOUT) throw windows_error("Watch receiver process");
            bool healthy = true;
            try {
                bool done = false;
                {
                    const MutationMutex::Guard lock(mutex);
                    if (status == WAIT_OBJECT_0) done = manager.cleanup(instance);
                    else healthy = manager.expire(monotonic_tick());
                }
                for (const auto& error : manager.take_errors()) {
                    std::ofstream(directory / L"cleanup.log", std::ios::app) << error << '\n';
                }
                if (done) return 0;
            } catch (const std::exception& error) {
                healthy = false;
                std::ofstream(directory / L"cleanup.log", std::ios::app) << error.what() << '\n';
            }
            if (status == WAIT_OBJECT_0 || !healthy) Sleep(1000);
        }
    } catch (const std::exception& error) {
        if (trusted_state) std::ofstream(directory / L"cleanup.log", std::ios::app) << error.what() << '\n';
        return 1;
    }
}
}
