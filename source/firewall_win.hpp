#pragma once

#include "grant.hpp"

#include <memory>

namespace zeitgeist {
class WindowsFirewall final : public Firewall {
public:
    // Open the Windows Firewall policy for this installation.
    explicit WindowsFirewall(ServerId installation);
    // Release this backend's COM interfaces and apartment.
    ~WindowsFirewall() override;
    // Add an inbound allow rule for the grant and transport.
    void add(const Grant& grant, Transport transport) override;
    // Remove the owned rule and report whether a TCP rule was enabled on all active profiles.
    bool remove(const Grant& grant, Transport transport) override;
    // List the established IPv4 TCP flows available for retention.
    std::vector<TcpFlow> established_tcp() override;
    // Keep an existing TCP flow eligible for firewall reauthorization.
    void add_retained_tcp(const RetainedTcp& connection) override;
    // Remove the per-flow allow rule and its initial-authorization guard.
    void remove_retained_tcp(const RetainedTcp& connection) override;
    // Require active firewall profiles with a policy that accepts local allow rules.
    void verify_live_policy() override;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
