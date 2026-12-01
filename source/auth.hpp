#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace zeitgeist {

using AuthClock = std::chrono::steady_clock;
using Seed = std::array<std::uint8_t, 32>;
using PublicKey = std::array<std::uint8_t, 32>;

inline constexpr std::uint16_t knock_port = 41001;
inline constexpr std::size_t max_knock_message_bytes = 255;
inline constexpr std::size_t max_auth_datagram = 424;
inline constexpr std::uint16_t maximum_grant_seconds = 3600;
inline constexpr std::size_t pairing_code_length = 8;
inline constexpr std::size_t max_listener_hostname = 63;

struct DatagramPeer {
    std::array<std::uint8_t, 4> local;
    std::array<std::uint8_t, 4> remote;
    std::uint16_t remote_port;

    bool operator==(const DatagramPeer& other) const noexcept;
    bool operator<(const DatagramPeer& other) const noexcept;
};

struct FirewallRequest {
    std::uint16_t port;
    std::uint16_t seconds;
    std::string message{};
};

Seed generate_seed();
PublicKey public_key(const Seed& seed);
bool valid_pairing_code(std::string_view code);
bool valid_listener_hostname(std::string_view hostname);

struct PairedListener {
    PublicKey key;
    std::string hostname;
};

class ServerAuth {
public:
    using Known = std::function<bool(const PublicKey&)>;
    using Enroll = std::function<void(const PublicKey&)>;
    using Grant = std::function<bool(const DatagramPeer&, const FirewallRequest&)>;

    ServerAuth(const Seed& identity, Known known, Enroll enroll, Grant grant, std::string hostname = {});
    ~ServerAuth();

    std::string open_pairing(AuthClock::time_point now);
    void set_pairing_code(std::string_view code);
    std::string receive(const DatagramPeer& peer, std::string_view packet, AuthClock::time_point now);
    void expire(AuthClock::time_point now);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class ClientPairing {
public:
    ClientPairing(std::string_view code, const Seed& identity);
    ~ClientPairing();

    const std::string& hello() const;
    std::string answer(std::string_view packet);
    std::optional<PairedListener> finish(std::string_view packet) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class ClientKnock {
public:
    ClientKnock(const Seed& identity, const PublicKey& server, const FirewallRequest& request);
    ~ClientKnock();

    const std::string& hello() const;
    std::string answer(std::string_view packet);
    std::optional<bool> finish(std::string_view packet) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
