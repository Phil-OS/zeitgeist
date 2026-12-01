#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace zeitgeist {
using EnrollmentKey = std::array<std::uint8_t, 32>;

class EnrollmentRegistry {
public:
    EnrollmentRegistry();
    ~EnrollmentRegistry();

    std::optional<EnrollmentKey> server_seed() const;
    void save_server_seed(const EnrollmentKey& seed);
    bool enrolled(const EnrollmentKey& client) const;
    void enroll(const EnrollmentKey& client);
    bool revoke(const EnrollmentKey& client);
    std::size_t count() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class LocalPairing {
public:
    LocalPairing();
    ~LocalPairing();

    // Serve at most one local pairing request per call without waiting on a client.
    void poll(const std::function<std::string()>& issue_code,
              const std::function<void(std::string_view)>& set_code);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

std::string request_pairing_code();
void submit_pairing_code(std::string_view code);
}
