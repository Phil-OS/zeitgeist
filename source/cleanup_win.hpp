#pragma once

#include "win_support.hpp"
#include "grant.hpp"

namespace zeitgeist {
class InstanceLock {
public:
    // Hold the receiver's exclusive lock for this state directory.
    explicit InstanceLock(const std::filesystem::path& directory);
private:
    Handle file_;
};

class MutationMutex {
public:
    // Open the named firewall mutation mutex shared by a server's receiver and worker.
    explicit MutationMutex(const ServerId& server);
    class Guard {
    public:
        // Acquire the mutex for the lifetime of this guard.
        explicit Guard(const MutationMutex& mutex);
        // Release the mutex at scope exit.
        ~Guard();
        // Keep each acquisition tied to a single guard.
        Guard(const Guard&) = delete;
        // Preserve the acquisition already tied to this guard.
        Guard& operator=(const Guard&) = delete;
    private:
        HANDLE mutex_;
    };
private:
    Handle mutex_;
};

class Worker {
public:
    // Start the cleanup process and wait for it to become ready.
    Worker(const std::filesystem::path& directory, const InstanceId& instance);
    // Check whether the cleanup process is still running.
    bool alive() const;
    // Return the cleanup process ID for diagnostics.
    DWORD pid() const noexcept { return pid_; }
private:
    Handle process_;
    DWORD pid_ = 0;
};

// Provision a restricted state directory, shared secret, and database.
void init_state_directory(const std::filesystem::path& directory);
// Read the fixed-size shared secret from the state directory.
Secret load_secret(const std::filesystem::path& directory);
// Validate the state path and existing receiver files before opening them.
void verify_state_access(const std::filesystem::path& directory);
// Validate the installation paths that the service will load.
void verify_service_files(const std::filesystem::path& executable);
// Return the system uptime used to measure grant lifetimes.
Tick monotonic_tick();
// Reconcile expired grants and clean up after the receiver exits.
int run_cleanup(const std::filesystem::path& directory, InstanceId instance, HANDLE parent, HANDLE ready);
}
