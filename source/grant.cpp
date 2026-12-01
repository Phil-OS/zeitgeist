#include "grant.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace zeitgeist {
namespace {
// Convert a steady-clock reading to the journal's millisecond representation.
std::int64_t milliseconds(Tick tick) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(tick.time_since_epoch()).count();
}
}

// Render the four address octets for firewall scopes and diagnostics.
std::string ipv4_text(const Ipv4& address) {
    return std::to_string(address[0]) + '.' + std::to_string(address[1]) + '.' +
           std::to_string(address[2]) + '.' + std::to_string(address[3]);
}

// Exclude 0/8, loopback, multicast, and the higher reserved address ranges.
bool unicast(const Ipv4& address) {
    return address[0] != 0 && address[0] != 127 && address[0] < 224;
}

// Derive the same installation-scoped rule name during creation and cleanup.
std::string rule_name(const ServerId& installation, const GrantId& id, Transport transport) {
    return "Zeitgeist-SPA-" + hex_id(installation) + '-' + hex_id(id) +
           (transport == Transport::tcp ? "-TCP" : "-UDP");
}

// Journal the grant before adding its rules so partial installation can be cleaned up.
GrantResult GrantManager::apply(const Request& request, const Peer& peer, std::int64_t now, Tick tick) {
    if (!unicast(peer.local) || !unicast(peer.remote) || peer.local == peer.remote ||
        now > std::numeric_limits<std::int64_t>::max() - request.duration) return GrantResult::invalid;
    const auto tick_ms = milliseconds(tick);
    for (const auto& pending : state_.pending()) {
        if (pending.instance == instance_ && pending.deadline_ms <= tick_ms) return GrantResult::firewall_failed;
    }
    const Grant grant{random_id(), instance_, peer, request.port, now + request.duration,
                      tick_ms + static_cast<std::int64_t>(request.duration) * 1000};
    switch (state_.reserve(request, grant, now)) {
    case ReserveResult::replay: return GrantResult::replay;
    case ReserveResult::clock_rollback: return GrantResult::clock_rollback;
    case ReserveResult::invalid: return GrantResult::invalid;
    case ReserveResult::reserved: break;
    }

    try {
        firewall_.add(grant, Transport::tcp);
        firewall_.add(grant, Transport::udp);
    } catch (const std::exception& error) {
        state_.mark_for_cleanup(grant.id);
        errors_.push_back(std::string("Firewall grant failed: ") + error.what());
        remove_pair(grant);
        return GrantResult::firewall_failed;
    }
    return GrantResult::granted;
}

// Sample grant time after the live policy check and return the reading with the outcome.
LiveGrant GrantManager::apply_live(const Request& request, const Peer& peer, const std::function<GrantTime()>& clock) {
    firewall_.verify_live_policy();
    const auto time = clock();
    return {apply(request, peer, time.utc, time.tick), time};
}

// Attempt both rule removals and preserve the journal entry if either needs a retry.
bool GrantManager::remove_pair(const Grant& grant, bool* tcp_window_closed) {
    bool removed = true;
    for (const auto transport : {Transport::tcp, Transport::udp}) {
        try {
            const bool was_active = firewall_.remove(grant, transport);
            if (tcp_window_closed && transport == Transport::tcp) *tcp_window_closed = was_active;
        } catch (const std::exception& error) {
            errors_.push_back("Cleanup will retry for " + rule_name(state_.server_id(), grant.id, transport) +
                              ": " + error.what());
            removed = false;
        }
    }
    if (removed) {
        state_.finish_cleanup(grant.id);
    }
    return removed;
}

// Remove expired grant rules and update the exceptions for matching live TCP flows.
bool GrantManager::expire(Tick tick) {
    bool completed = true;
    const auto now = milliseconds(tick);
    std::vector<Grant> expired;
    for (const auto& grant : state_.pending()) {
        if (grant.instance != instance_ || grant.deadline_ms > now) continue;
        bool tcp_window_closed = false;
        if (!remove_pair(grant, &tcp_window_closed)) {
            completed = false;
        }
        if (tcp_window_closed && grant.deadline_ms != 0 && grant.started_at != 0) {
            expired.push_back(grant);
        }
    }
    auto retained = state_.retained_tcp();
    if (expired.empty() && retained.empty()) return completed;
    const auto flows = firewall_.established_tcp();
    for (const auto& connection : retained) {
        if (connection.instance != instance_) continue;
        if (!connection.installed || std::find(flows.begin(), flows.end(), connection.flow) == flows.end()) {
            if (!remove_retained_tcp(connection)) completed = false;
        }
    }
    for (const auto& flow : flows) {
        const auto created_seconds = flow.created_at / 10'000'000;
        const bool inside_grant = std::any_of(expired.begin(), expired.end(), [&](const Grant& grant) {
            // Match the flow's addresses, local port, and creation time to this grant.
            return grant.peer.local == flow.peer.local && grant.peer.remote == flow.peer.remote &&
                   (grant.port == 0 || grant.port == flow.local_port) &&
                   created_seconds >= grant.started_at && created_seconds <= grant.expires_at;
        });
        if (!inside_grant || std::any_of(retained.begin(), retained.end(), [&](const RetainedTcp& existing) {
                // Identify flows that already have a retention journal entry.
                return existing.flow == flow;
            })) continue;
        const RetainedTcp connection{random_id(), instance_, flow};
        state_.journal_tcp(connection);
        try {
            firewall_.add_retained_tcp(connection);
            state_.mark_tcp_installed(connection.id);
        } catch (const std::exception& error) {
            errors_.push_back(std::string("Could not retain established TCP flow: ") + error.what());
            remove_retained_tcp(connection);
            completed = false;
        }
    }
    return completed;
}

// Remove a flow exception and clear its journal record after firewall cleanup succeeds.
bool GrantManager::remove_retained_tcp(const RetainedTcp& connection) {
    try {
        firewall_.remove_retained_tcp(connection);
        state_.finish_tcp_cleanup(connection.id);
        return true;
    } catch (const std::exception& error) {
        errors_.push_back("TCP retention cleanup will retry for " + hex_id(connection.id) + ": " + error.what());
        return false;
    }
}

// Transfer buffered errors to the caller for reporting.
std::vector<std::string> GrantManager::take_errors() { return std::exchange(errors_, {}); }

// Reconcile grant and retention rules, reporting progress after each attempted removal.
bool GrantManager::cleanup(std::optional<InstanceId> instance, void (*progress)()) {
    bool completed = true;
    for (const auto& grant : state_.pending()) {
        if (instance && grant.instance != *instance) continue;
        if (!remove_pair(grant)) completed = false;
        if (progress) progress();
    }
    for (const auto& connection : state_.retained_tcp()) {
        if (instance && connection.instance != *instance) continue;
        if (!remove_retained_tcp(connection)) completed = false;
        if (progress) progress();
    }
    return completed;
}
}
