#pragma once

#include <chrono>
#include <cstdint>
#include <memory>

namespace zeitgeist {
struct Peer;

class DynamicFirewall {
public:
    DynamicFirewall();
    ~DynamicFirewall();

    DynamicFirewall(const DynamicFirewall&) = delete;
    DynamicFirewall& operator=(const DynamicFirewall&) = delete;

    // Permit TCP and UDP for the local and remote IPv4 addresses. Port zero matches any local port.
    void grant(const Peer& peer, std::uint16_t port, std::chrono::seconds duration);
    void expire();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
