#pragma once

#include "state.hpp"

#include <chrono>
#include <functional>

namespace zeitgeist {
enum class Transport { tcp, udp };

class Firewall {
public:
    // Allow a concrete firewall implementation to clean up through this interface.
    virtual ~Firewall() = default;
    // Check that the current firewall policy can enforce managed grants.
    virtual void verify_live_policy() = 0;
    // Install a grant rule for one transport protocol.
    virtual void add(const Grant& grant, Transport transport) = 0;
    // Remove the grant rule and report whether it was enabled for the current profile.
    virtual bool remove(const Grant& grant, Transport transport) = 0;
    // List the currently established TCP flows.
    virtual std::vector<TcpFlow> established_tcp() = 0;
    // Add an exception for one established TCP flow.
    virtual void add_retained_tcp(const RetainedTcp& connection) = 0;
    // Remove the exception for a previously retained flow.
    virtual void remove_retained_tcp(const RetainedTcp& connection) = 0;
};

enum class GrantResult { granted, replay, clock_rollback, invalid, firewall_failed };
using Tick = std::chrono::steady_clock::time_point;
struct GrantTime { std::int64_t utc; Tick tick; };
struct LiveGrant { GrantResult result; GrantTime time; };

// Format an IPv4 address in dotted-decimal notation.
std::string ipv4_text(const Ipv4& address);
// Check whether the IPv4 address is eligible for a grant.
bool unicast(const Ipv4& address);
// Build the firewall rule name for a grant and transport protocol.
std::string rule_name(const ServerId& installation, const GrantId& id, Transport transport);

class GrantManager {
public:
    // Bind the manager to the journal, firewall, and owning instance.
    GrantManager(State& state, Firewall& firewall, InstanceId instance)
        : state_(state), firewall_(firewall), instance_(instance) {}
    // Reserve the request and install TCP and UDP rules for the observed peer.
    GrantResult apply(const Request& request, const Peer& peer, std::int64_t now, Tick tick);
    // Verify firewall policy before sampling the clocks and applying the grant.
    LiveGrant apply_live(const Request& request, const Peer& peer, const std::function<GrantTime()>& clock);
    // Expire due grants and reconcile exceptions for established TCP flows.
    bool expire(Tick tick);
    // Remove journaled firewall rules for one instance or all instances.
    bool cleanup(std::optional<InstanceId> instance, void (*progress)() = nullptr);
    // Return the accumulated firewall and cleanup errors and clear the buffer.
    std::vector<std::string> take_errors();

private:
    // Remove both transport rules and optionally report whether the TCP window closed.
    bool remove_pair(const Grant& grant, bool* tcp_window_closed = nullptr);
    // Remove a retained flow rule and clear its journal record on success.
    bool remove_retained_tcp(const RetainedTcp& connection);
    State& state_;
    Firewall& firewall_;
    InstanceId instance_;
    std::vector<std::string> errors_;
};
}
