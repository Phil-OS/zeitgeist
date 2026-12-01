#pragma once

#include "protocol.hpp"

#include <filesystem>
#include <vector>

struct sqlite3;

namespace zeitgeist {
using GrantId = Id;
using InstanceId = Id;
using Ipv4 = std::array<std::uint8_t, 4>;

struct Peer {
    Ipv4 local{};
    Ipv4 remote{};
};

struct Grant {
    GrantId id{};
    InstanceId instance{};
    Peer peer;
    std::uint16_t port = 0;
    std::int64_t expires_at = 0;
    std::int64_t deadline_ms = 0;
    std::int64_t started_at = 0;
};

struct TcpFlow {
    Peer peer;
    std::uint16_t local_port;
    std::uint16_t remote_port;
    std::int64_t created_at;  // 100 ns units since the Unix epoch.

    // Match endpoints and creation time to distinguish reused TCP tuples.
    bool operator==(const TcpFlow& other) const noexcept {
        return peer.local == other.peer.local && peer.remote == other.peer.remote &&
               local_port == other.local_port && remote_port == other.remote_port && created_at == other.created_at;
    }
};

struct RetainedTcp {
    GrantId id;
    InstanceId instance;
    TcpFlow flow;
    bool installed = false;
};

enum class ReserveResult { reserved, replay, clock_rollback, invalid };

class State {
public:
    // Initialize a new journal associated with the server ID and secret.
    static void provision(const std::filesystem::path& path, const Secret& secret, const ServerId& server);
    // Open an existing journal and verify its association with the secret.
    State(const std::filesystem::path& path, const Secret& secret);
    // Close the owned SQLite connection.
    ~State();
    // Keep exclusive ownership of the SQLite connection.
    State(const State&) = delete;
    // Prevent replacement of one instance's owned connection with another's.
    State& operator=(const State&) = delete;

    // Return the server ID stored in the journal configuration.
    const ServerId& server_id() const noexcept { return server_; }
    // Validate and record the request and its proposed grant in one transaction.
    ReserveResult reserve(const Request& request, const Grant& grant, std::int64_t now);
    // Read all grant entries that still need to be reconciled or expired.
    std::vector<Grant> pending();
    // Make a grant immediately eligible for cleanup.
    void mark_for_cleanup(const GrantId& id);
    // Delete a grant entry after its firewall rules have been removed.
    void finish_cleanup(const GrantId& id);
    // Read installed and pending TCP retention entries.
    std::vector<RetainedTcp> retained_tcp();
    // Persist a pending exception before installing its firewall rule.
    void journal_tcp(const RetainedTcp& flow);
    // Mark a flow exception as successfully installed.
    void mark_tcp_installed(const GrantId& id);
    // Delete the retention entry after the exception has been removed.
    void finish_tcp_cleanup(const GrantId& id);

private:
    sqlite3* db_;
    ServerId server_{};
};
}
