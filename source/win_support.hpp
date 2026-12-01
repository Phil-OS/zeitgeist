#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <stdexcept>
#include <string>
#include <string_view>

namespace zeitgeist {
// Describe a failed Windows operation using an explicit status or the thread's last error.
inline std::runtime_error windows_error(const char* operation, DWORD code = GetLastError()) {
    return std::runtime_error(std::string(operation) + " failed (Windows error " + std::to_string(code) + ')');
}

class Handle {
public:
    // Take ownership of a handle that can be released with CloseHandle.
    explicit Handle(HANDLE value = nullptr) : value_(value) {}
    // Close the owned handle at scope exit.
    ~Handle() { reset(); }
    // Keep each handle under a single owner's control.
    Handle(const Handle&) = delete;
    // Block assignment that would copy handle ownership.
    Handle& operator=(const Handle&) = delete;
    // Borrow the raw handle for a Windows API call.
    HANDLE get() const noexcept { return value_; }
    // Recognize both conventions Windows APIs use for invalid handles.
    explicit operator bool() const noexcept { return value_ != nullptr && value_ != INVALID_HANDLE_VALUE; }
    // Close the currently owned handle and take ownership of its replacement.
    void reset(HANDLE value = nullptr) noexcept {
        if (*this) CloseHandle(value_);
        value_ = value;
    }
private:
    HANDLE value_;
};

// Widen ASCII text for Windows APIs that take UTF-16 strings.
inline std::wstring widen_ascii(std::string_view value) {
    return {value.begin(), value.end()};
}
}
