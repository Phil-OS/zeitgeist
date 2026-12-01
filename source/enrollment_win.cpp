#include "auth.hpp"
#include "enrollment_win.hpp"
#include "win_support.hpp"

#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <string_view>

namespace zeitgeist {
namespace {
constexpr auto enrollment_leaf = L"ZeitgeistSPA";
constexpr auto seed_name = L"ServerSeed";
constexpr std::wstring_view client_prefix = L"Client-";
constexpr auto pipe_name = L"\\\\.\\pipe\\ZeitgeistSPA-Pairing-v2";
constexpr DWORD message_capacity = static_cast<DWORD>(pairing_code_length + 1);
constexpr ULONGLONG pairing_timeout_ms = 5'000;
constexpr auto security_information = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

using SecurityDescriptor = std::unique_ptr<void, decltype(&LocalFree)>;

struct PairingMessage {
    std::array<char, message_capacity> bytes{};
    ~PairingMessage() { SecureZeroMemory(bytes.data(), bytes.size()); }
};

class RegistryKey {
public:
    RegistryKey() = default;
    ~RegistryKey() { if (key_) RegCloseKey(key_); }
    RegistryKey(const RegistryKey&) = delete;
    RegistryKey& operator=(const RegistryKey&) = delete;

    HKEY get() const { return key_; }
    HKEY* receive() { return &key_; }

private:
    HKEY key_ = nullptr;
};

SecurityDescriptor protected_descriptor(const wchar_t* rights) {
    const std::wstring sddl = std::wstring(L"O:BAD:P(A;;") + rights + L";;;SY)(A;;" + rights + L";;;BA)";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
                                                              &descriptor, nullptr)) {
        throw windows_error("Build Zeitgeist enrollment security descriptor");
    }
    return SecurityDescriptor(descriptor, LocalFree);
}

bool trusted_sid(PSID sid) {
    return sid && (IsWellKnownSid(sid, WinBuiltinAdministratorsSid) || IsWellKnownSid(sid, WinLocalSystemSid));
}

void verify_protected(HANDLE resource, SE_OBJECT_TYPE object_type) {
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR raw = nullptr;
    const auto status = GetSecurityInfo(resource, object_type, security_information, &owner, nullptr,
                                        &dacl, nullptr, &raw);
    const SecurityDescriptor descriptor(raw, LocalFree);
    if (status != ERROR_SUCCESS) throw windows_error("Read Zeitgeist enrollment security descriptor", status);

    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!GetSecurityDescriptorControl(descriptor.get(), &control, &revision) ||
        !(control & SE_DACL_PROTECTED) || !dacl || !trusted_sid(owner)) {
        throw std::runtime_error("Zeitgeist enrollment object requires a protected administrator or SYSTEM ACL and owner");
    }
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        void* entry = nullptr;
        if (!GetAce(dacl, i, &entry)) throw windows_error("Read Zeitgeist enrollment access rule");
        const auto* header = static_cast<const ACE_HEADER*>(entry);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || header->AceFlags != 0 ||
            !trusted_sid(&static_cast<ACCESS_ALLOWED_ACE*>(entry)->SidStart)) {
            throw std::runtime_error("Zeitgeist enrollment ACL permits access outside administrators and SYSTEM");
        }
    }
}

void open_enrollment_key(RegistryKey& key) {
    RegistryKey software;
    auto status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE", 0,
                                KEY_CREATE_SUB_KEY | KEY_WOW64_64KEY, software.receive());
    if (status != ERROR_SUCCESS) throw windows_error("Open HKLM SOFTWARE for Zeitgeist enrollment", status);

    constexpr REGSAM access = KEY_QUERY_VALUE | KEY_SET_VALUE | READ_CONTROL | KEY_WOW64_64KEY;
    status = RegOpenKeyExW(software.get(), enrollment_leaf, REG_OPTION_OPEN_LINK, access, key.receive());
    if (status == ERROR_FILE_NOT_FOUND) {
        const auto descriptor = protected_descriptor(L"KA");
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor.get(), FALSE};
        {
            RegistryKey created;
            status = RegCreateKeyExW(software.get(), enrollment_leaf, 0, nullptr, REG_OPTION_NON_VOLATILE,
                                     access, &attributes, created.receive(), nullptr);
            if (status != ERROR_SUCCESS) throw windows_error("Create the Zeitgeist enrollment registry key", status);
        }
        status = RegOpenKeyExW(software.get(), enrollment_leaf, REG_OPTION_OPEN_LINK, access, key.receive());
    }
    if (status != ERROR_SUCCESS) throw windows_error("Open the Zeitgeist enrollment registry key", status);
    verify_protected(key.get(), SE_REGISTRY_KEY);

    DWORD type = 0;
    status = RegQueryValueExW(key.get(), L"SymbolicLinkValue", nullptr, &type, nullptr, nullptr);
    if (status == ERROR_SUCCESS && type == REG_LINK) {
        throw std::runtime_error("Zeitgeist enrollment registry path is a symbolic link");
    }
    if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND) {
        throw windows_error("Check the Zeitgeist enrollment registry key", status);
    }
}

std::optional<EnrollmentKey> read_key(HKEY key, const wchar_t* name) {
    EnrollmentKey value{};
    DWORD size = static_cast<DWORD>(value.size());
    DWORD type = 0;
    const auto status = RegQueryValueExW(key, name, nullptr, &type, value.data(), &size);
    if (status == ERROR_FILE_NOT_FOUND) return std::nullopt;
    if (status != ERROR_SUCCESS) throw windows_error("Read Zeitgeist enrollment key material", status);
    if (type != REG_BINARY || size != value.size()) {
        throw std::runtime_error("Invalid Zeitgeist enrollment key material in the registry");
    }
    return value;
}

void write_key(HKEY key, const wchar_t* name, const EnrollmentKey& value) {
    const auto status = RegSetValueExW(key, name, 0, REG_BINARY, value.data(), static_cast<DWORD>(value.size()));
    if (status != ERROR_SUCCESS) throw windows_error("Store Zeitgeist enrollment key material", status);
}

std::wstring client_name(const EnrollmentKey& client) {
    constexpr auto digits = L"0123456789abcdef";
    std::wstring name(client_prefix);
    name.reserve(name.size() + client.size() * 2);
    for (const auto byte : client) {
        name += digits[byte >> 4];
        name += digits[byte & 0xf];
    }
    return name;
}

void disconnect_pipe(HANDLE pipe) {
    if (!DisconnectNamedPipe(pipe) && GetLastError() != ERROR_PIPE_NOT_CONNECTED) {
        throw windows_error("Disconnect the Zeitgeist local pairing client");
    }
}
}

struct EnrollmentRegistry::Impl {
    RegistryKey key;
};

EnrollmentRegistry::EnrollmentRegistry() : impl_(std::make_unique<Impl>()) {
    open_enrollment_key(impl_->key);
}

EnrollmentRegistry::~EnrollmentRegistry() = default;

std::optional<EnrollmentKey> EnrollmentRegistry::server_seed() const {
    return read_key(impl_->key.get(), seed_name);
}

void EnrollmentRegistry::save_server_seed(const EnrollmentKey& seed) {
    if (const auto saved = server_seed()) {
        if (*saved != seed) throw std::runtime_error("Zeitgeist server seed already exists");
        return;
    }
    write_key(impl_->key.get(), seed_name, seed);
}

bool EnrollmentRegistry::enrolled(const EnrollmentKey& client) const {
    return read_key(impl_->key.get(), client_name(client).c_str()) == client;
}

void EnrollmentRegistry::enroll(const EnrollmentKey& client) {
    write_key(impl_->key.get(), client_name(client).c_str(), client);
}

bool EnrollmentRegistry::revoke(const EnrollmentKey& client) {
    const auto status = RegDeleteValueW(impl_->key.get(), client_name(client).c_str());
    if (status == ERROR_FILE_NOT_FOUND) return false;
    if (status != ERROR_SUCCESS) throw windows_error("Revoke Zeitgeist client enrollment", status);
    return true;
}

std::size_t EnrollmentRegistry::count() const {
    std::size_t count = 0;
    std::array<wchar_t, client_prefix.size() + 2 * EnrollmentKey{}.size() + 1> name{};
    for (DWORD index = 0;; ++index) {
        DWORD name_size = static_cast<DWORD>(name.size());
        EnrollmentKey value{};
        DWORD value_size = static_cast<DWORD>(value.size());
        DWORD type = 0;
        const auto status = RegEnumValueW(impl_->key.get(), index, name.data(), &name_size, nullptr,
                                          &type, value.data(), &value_size);
        if (status == ERROR_NO_MORE_ITEMS) return count;
        if (status == ERROR_MORE_DATA) continue;
        if (status != ERROR_SUCCESS) throw windows_error("Count Zeitgeist client enrollments", status);
        if (type == REG_BINARY && value_size == value.size() &&
            std::wstring_view(name.data(), name_size) == client_name(value)) {
            ++count;
        }
    }
}

struct LocalPairing::Impl {
    Handle pipe;
    ULONGLONG client_deadline = 0;
    bool answered = false;

    void disconnect() {
        disconnect_pipe(pipe.get());
        client_deadline = 0;
        answered = false;
    }
};

LocalPairing::LocalPairing() : impl_(std::make_unique<Impl>()) {
    const auto descriptor = protected_descriptor(L"FA");
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor.get(), FALSE};
    impl_->pipe.reset(CreateNamedPipeW(pipe_name, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                      PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                      1, message_capacity, message_capacity,
                                      static_cast<DWORD>(pairing_timeout_ms), &attributes));
    if (!impl_->pipe) throw windows_error("Create the Zeitgeist local pairing pipe");
}

LocalPairing::~LocalPairing() = default;

void LocalPairing::poll(const std::function<std::string()>& issue_code,
                        const std::function<void(std::string_view)>& set_code) {
    const auto pipe = impl_->pipe.get();
    if (ConnectNamedPipe(pipe, nullptr)) return;
    const auto status = GetLastError();
    if (status == ERROR_PIPE_LISTENING) return;
    const auto now = GetTickCount64();
    if (status == ERROR_NO_DATA || (impl_->client_deadline && now >= impl_->client_deadline)) {
        impl_->disconnect();
        return;
    }
    if (status != ERROR_PIPE_CONNECTED) throw windows_error("Poll the Zeitgeist local pairing pipe", status);
    if (!impl_->client_deadline) impl_->client_deadline = now + pairing_timeout_ms;
    if (impl_->answered) return;

    PairingMessage request;
    DWORD received = 0;
    const bool read = ReadFile(pipe, request.bytes.data(), message_capacity, &received, nullptr) != FALSE;
    if (!read) {
        const auto error = GetLastError();
        if (error == ERROR_NO_DATA) return;
        if (error == ERROR_BROKEN_PIPE || error == ERROR_PIPE_NOT_CONNECTED) {
            impl_->disconnect();
            return;
        }
        if (error != ERROR_MORE_DATA) throw windows_error("Read the Zeitgeist local pairing request", error);
    }

    PairingMessage response;
    response.bytes[0] = 'E';
    DWORD size = 1;
    if (read && received == 1 && request.bytes[0] == 'G') {
        auto code = issue_code();
        if (valid_pairing_code(code)) {
            std::copy(code.begin(), code.end(), response.bytes.begin());
            size = static_cast<DWORD>(code.size());
        }
        SecureZeroMemory(code.data(), code.size());
    } else if (read && received == message_capacity && request.bytes[0] == 'S') {
        const std::string_view code(request.bytes.data() + 1, pairing_code_length);
        if (valid_pairing_code(code)) {
            set_code(code);
            response.bytes[0] = 'K';
        }
    }

    // Leave the reply queued until the client closes its handle.
    impl_->answered = true;
    DWORD written = 0;
    if (!WriteFile(pipe, response.bytes.data(), size, &written, nullptr)) {
        const auto error = GetLastError();
        if (error == ERROR_NO_DATA || error == ERROR_BROKEN_PIPE || error == ERROR_PIPE_NOT_CONNECTED) {
            impl_->disconnect();
            return;
        }
        throw windows_error("Serve the Zeitgeist pairing reply", error);
    }
    if (written != size) impl_->disconnect();
}

namespace {
std::string exchange_pairing_request(std::string_view request) {
    const auto deadline = GetTickCount64() + pairing_timeout_ms;
    Handle pipe;
    while (!pipe) {
        pipe.reset(CreateFileW(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                               SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
        if (pipe) break;
        const auto error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND) throw std::runtime_error("The Zeitgeist receiver is not running");
        if (error != ERROR_PIPE_BUSY) throw windows_error("Open the Zeitgeist administrator pairing pipe", error);
        if (GetTickCount64() >= deadline) throw std::runtime_error("The Zeitgeist local pairing pipe is busy");
        Sleep(10);
    }
    verify_protected(pipe.get(), SE_KERNEL_OBJECT);
    DWORD mode = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
    if (!SetNamedPipeHandleState(pipe.get(), &mode, nullptr, nullptr)) {
        throw windows_error("Configure the Zeitgeist local pairing client");
    }

    DWORD written = 0;
    if (!WriteFile(pipe.get(), request.data(), static_cast<DWORD>(request.size()), &written, nullptr)) {
        throw windows_error("Send the Zeitgeist pairing request");
    }
    if (written != request.size()) throw std::runtime_error("Could not send the Zeitgeist pairing request");

    PairingMessage response;
    while (GetTickCount64() < deadline) {
        DWORD size = 0;
        if (ReadFile(pipe.get(), response.bytes.data(), message_capacity, &size, nullptr)) {
            return std::string(response.bytes.data(), size);
        }
        const auto error = GetLastError();
        if (error != ERROR_NO_DATA) throw windows_error("Read the Zeitgeist pairing reply", error);
        Sleep(10);
    }
    throw std::runtime_error("Timed out requesting Zeitgeist pairing");
}
}

std::string request_pairing_code() {
    auto code = exchange_pairing_request("G");
    if (!valid_pairing_code(code)) throw std::runtime_error("Invalid Zeitgeist pairing code response");
    return code;
}

void submit_pairing_code(std::string_view code) {
    if (!valid_pairing_code(code)) throw std::invalid_argument("Enter the eight-digit pairing code");
    PairingMessage request;
    request.bytes[0] = 'S';
    std::copy(code.begin(), code.end(), request.bytes.begin() + 1);
    if (exchange_pairing_request({request.bytes.data(), request.bytes.size()}) != "K") {
        throw std::runtime_error("The Zeitgeist receiver rejected the supplied pairing code");
    }
}
}
