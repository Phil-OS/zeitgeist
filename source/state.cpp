#include "state.hpp"

#include <sqlite3.h>

#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>

namespace zeitgeist {
namespace {
using Database = std::unique_ptr<sqlite3, decltype(&sqlite3_close)>;

// Throw an operation-specific error with the current SQLite diagnostic.
[[noreturn]] void db_error(sqlite3* db, const char* operation) {
    throw std::runtime_error(std::string(operation) + ": " + sqlite3_errmsg(db));
}

// Execute SQL that needs neither parameters nor returned rows.
void sql(sqlite3* db, const char* command) {
    if (sqlite3_exec(db, command, nullptr, nullptr, nullptr) != SQLITE_OK) db_error(db, "State database operation failed");
}

class Statement {
public:
    // Prepare a query and keep its connection for diagnostics.
    Statement(sqlite3* db, const char* query) : db_(db) {
        if (sqlite3_prepare_v2(db, query, -1, &stmt_, nullptr) != SQLITE_OK) db_error(db, "Prepare state query");
    }
    // Release the prepared statement when it goes out of scope.
    ~Statement() { sqlite3_finalize(stmt_); }
    // Keep the prepared statement owned by one wrapper.
    Statement(const Statement&) = delete;
    // Prevent assignment from creating another owner of the prepared statement.
    Statement& operator=(const Statement&) = delete;

    // Bind a fixed-size byte array and have SQLite copy the data.
    template <std::size_t N>
    void bind(int index, const std::array<std::uint8_t, N>& value) {
        if (sqlite3_bind_blob(stmt_, index, value.data(), static_cast<int>(N), SQLITE_TRANSIENT) != SQLITE_OK) {
            db_error(db_, "Bind state BLOB");
        }
    }
    // Bind a signed integer parameter without narrowing.
    void bind(int index, std::int64_t value) {
        if (sqlite3_bind_int64(stmt_, index, value) != SQLITE_OK) db_error(db_, "Bind state integer");
    }
    // Advance the statement and report whether it produced a row.
    bool row() {
        const auto result = sqlite3_step(stmt_);
        if (result == SQLITE_ROW) return true;
        if (result == SQLITE_DONE) return false;
        db_error(db_, "Execute state query");
    }
    // Run a statement and require it to complete without returning a row.
    void done() {
        if (row()) throw std::runtime_error("Unexpected state result row");
    }
    // Read and validate a fixed-size blob from the current row.
    template <std::size_t N>
    std::array<std::uint8_t, N> blob(int column) const {
        if (sqlite3_column_type(stmt_, column) != SQLITE_BLOB ||
            sqlite3_column_bytes(stmt_, column) != static_cast<int>(N)) throw std::runtime_error("Invalid state BLOB");
        std::array<std::uint8_t, N> value{};
        std::memcpy(value.data(), sqlite3_column_blob(stmt_, column), N);
        return value;
    }
    // Read an integer column after checking its stored SQLite type.
    std::int64_t integer(int column) const {
        if (sqlite3_column_type(stmt_, column) != SQLITE_INTEGER) throw std::runtime_error("Invalid state integer");
        return sqlite3_column_int64(stmt_, column);
    }

private:
    sqlite3* db_;
    sqlite3_stmt* stmt_ = nullptr;
};

class Transaction {
public:
    // Acquire SQLite's write reservation before reading or changing journal state.
    explicit Transaction(sqlite3* db) : db_(db) { sql(db_, "BEGIN IMMEDIATE"); }
    // Roll back any transaction that leaves scope before a successful commit.
    ~Transaction() { if (!committed_) sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr); }
    // Persist the transaction and disarm the destructor's rollback.
    void commit() {
        sql(db_, "COMMIT");
        committed_ = true;
    }
private:
    sqlite3* db_;
    bool committed_ = false;
};

// Open a writable journal and configure its locking and durability settings.
Database open_state(const std::filesystem::path& path, bool create) {
    sqlite3* handle = nullptr;
    const auto flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW | (create ? SQLITE_OPEN_CREATE : 0);
    const auto result = sqlite3_open_v2(path.u8string().c_str(), &handle, flags, nullptr);
    Database db(handle, sqlite3_close);
    if (db == nullptr) throw std::runtime_error("Could not allocate state database");
    if (result != SQLITE_OK || sqlite3_db_readonly(db.get(), "main") != 0) {
        db_error(db.get(), "Open writable state database");
    }
    sqlite3_busy_timeout(db.get(), 1000);
    sql(db.get(), "PRAGMA trusted_schema=OFF; PRAGMA journal_mode=DELETE; PRAGMA synchronous=EXTRA;");
    return db;
}

// Derive a server-specific verifier for checking the journal's configured secret.
Tag key_check(const Secret& secret, const ServerId& server) {
    return hmac_sha256(secret, "zeitgeist.state.v1:" + hex_id(server));
}

// Create the TCP retention table used by provisioning and the schema upgrade.
void create_retention_table(sqlite3* db) {
    sql(db, "CREATE TABLE retained_tcp(id BLOB PRIMARY KEY, instance BLOB NOT NULL, local BLOB NOT NULL,"
            " remote BLOB NOT NULL, local_port INTEGER NOT NULL, remote_port INTEGER NOT NULL,"
            " created_at INTEGER NOT NULL, installed INTEGER NOT NULL) WITHOUT ROWID");
}
}

// Create the current schema and store the server ID, verifier, and initial clock floor.
void State::provision(const std::filesystem::path& path, const Secret& secret, const ServerId& server) {
    if (std::filesystem::exists(path)) throw std::runtime_error("State database already exists");
    auto db = open_state(path, true);
    Transaction transaction(db.get());
    sql(db.get(), "CREATE TABLE config(slot INTEGER PRIMARY KEY CHECK(slot=1), version INTEGER NOT NULL,"
                  " server BLOB NOT NULL, verifier BLOB NOT NULL, time_floor INTEGER NOT NULL);"
                  "CREATE TABLE seen(id BLOB PRIMARY KEY, valid_through INTEGER NOT NULL) WITHOUT ROWID;"
                  "CREATE INDEX seen_until ON seen(valid_through);"
                  "CREATE TABLE grants(id BLOB PRIMARY KEY, instance BLOB NOT NULL, local BLOB NOT NULL,"
                  " remote BLOB NOT NULL, port INTEGER NOT NULL, expiry INTEGER NOT NULL,"
                  " deadline_ms INTEGER NOT NULL, started_at INTEGER NOT NULL) WITHOUT ROWID;");
    create_retention_table(db.get());
    Statement put(db.get(), "INSERT INTO config VALUES(1,2,?,?,0)");
    put.bind(1, server);
    put.bind(2, key_check(secret, server));
    put.done();
    transaction.commit();
}

// Validate the journal configuration and upgrade supported older schemas before use.
State::State(const std::filesystem::path& path, const Secret& secret) : db_(nullptr) {
    auto db = open_state(path, false);
    std::int64_t version = 0;
    {
        Statement read(db.get(), "SELECT version, server, verifier, time_floor FROM config WHERE slot=1");
        if (!read.row() || read.integer(3) < 0) throw std::runtime_error("Invalid state configuration");
        version = read.integer(0);
        server_ = read.blob<16>(1);
        if (!tags_equal(read.blob<32>(2), key_check(secret, server_))) {
            throw std::runtime_error("Secret does not match this state");
        }
    }
    if (version == 1) {
        Transaction upgrade(db.get());
        {
            Statement read(db.get(), "SELECT version FROM config WHERE slot=1");
            if (!read.row()) throw std::runtime_error("Missing state version");
            version = read.integer(0);
        }
        if (version == 1) {
            sql(db.get(), "ALTER TABLE grants ADD COLUMN started_at INTEGER NOT NULL DEFAULT 0");
            create_retention_table(db.get());
            sql(db.get(), "UPDATE config SET version=2 WHERE slot=1");
            version = 2;
        }
        upgrade.commit();
    }
    if (version != 2) throw std::runtime_error("Unsupported state version");
    db_ = db.release();
}

// Release the SQLite connection held by this journal.
State::~State() { sqlite3_close(db_); }

// Record the request ID, grant, and new clock floor atomically after validation.
ReserveResult State::reserve(const Request& request, const Grant& grant, std::int64_t now) {
    if (!fresh(request.issued_at, now) || request.server_id != server_ ||
        request.duration < 1 || request.duration > max_duration || request.port != grant.port ||
        now > std::numeric_limits<std::int64_t>::max() - request.duration ||
        grant.expires_at != now + request.duration) return ReserveResult::invalid;

    Transaction transaction(db_);
    {
        Statement read(db_, "SELECT time_floor FROM config WHERE slot=1");
        if (!read.row()) throw std::runtime_error("Missing replay state");
        if (now < read.integer(0)) return ReserveResult::clock_rollback;
    }
    {
        Statement prune(db_, "DELETE FROM seen WHERE valid_through < ?");
        prune.bind(1, now);
        prune.done();
    }
    {
        Statement seen(db_, "INSERT INTO seen VALUES(?,?) ON CONFLICT(id) DO NOTHING");
        seen.bind(1, request.request_id);
        seen.bind(2, static_cast<std::int64_t>(request.issued_at) + max_age);
        seen.done();
        if (sqlite3_changes(db_) == 0) return ReserveResult::replay;
    }
    {
        Statement journal(db_, "INSERT INTO grants VALUES(?,?,?,?,?,?,?,?)");
        journal.bind(1, grant.id);
        journal.bind(2, grant.instance);
        journal.bind(3, grant.peer.local);
        journal.bind(4, grant.peer.remote);
        journal.bind(5, grant.port);
        journal.bind(6, grant.expires_at);
        journal.bind(7, grant.deadline_ms);
        journal.bind(8, now);
        journal.done();
    }
    Statement floor(db_, "UPDATE config SET time_floor=? WHERE slot=1");
    floor.bind(1, now);
    floor.done();
    transaction.commit();
    return ReserveResult::reserved;
}

// Load the grant journal, rejecting rows with invalid ports, IDs, or timestamps.
std::vector<Grant> State::pending() {
    Statement read(db_, "SELECT id, instance, local, remote, port, expiry, deadline_ms, started_at FROM grants");
    std::vector<Grant> result;
    while (read.row()) {
        const auto port = read.integer(4);
        const auto expiry = read.integer(5);
        const auto deadline = read.integer(6);
        const auto started_at = read.integer(7);
        if (port < 0 || port > 65535 || expiry <= 0 || deadline < 0 || started_at < 0 || started_at >= expiry) {
            throw std::runtime_error("Invalid grant journal row");
        }
        result.push_back({read.blob<16>(0), read.blob<16>(1), {read.blob<4>(2), read.blob<4>(3)},
                          static_cast<std::uint16_t>(port), expiry, deadline, started_at});
    }
    return result;
}

// Use a zero deadline to schedule cleanup of a partially installed grant.
void State::mark_for_cleanup(const GrantId& id) {
    Statement update(db_, "UPDATE grants SET deadline_ms=0 WHERE id=?");
    update.bind(1, id);
    update.done();
}

// Forget a grant after both transport rules have been reconciled.
void State::finish_cleanup(const GrantId& id) {
    Statement remove(db_, "DELETE FROM grants WHERE id=?");
    remove.bind(1, id);
    remove.done();
}

// Load and validate each retained flow and its recorded installation state.
std::vector<RetainedTcp> State::retained_tcp() {
    Statement read(db_, "SELECT id, instance, local, remote, local_port, remote_port, created_at, installed FROM retained_tcp");
    std::vector<RetainedTcp> result;
    while (read.row()) {
        const auto local_port = read.integer(4);
        const auto remote_port = read.integer(5);
        const auto created_at = read.integer(6);
        const auto installed = read.integer(7);
        if (local_port <= 0 || local_port > 65535 || remote_port <= 0 || remote_port > 65535 ||
            created_at <= 0 || (installed != 0 && installed != 1)) {
            throw std::runtime_error("Invalid TCP retention journal row");
        }
        result.push_back({read.blob<16>(0), read.blob<16>(1),
                          {{read.blob<4>(2), read.blob<4>(3)}, static_cast<std::uint16_t>(local_port),
                           static_cast<std::uint16_t>(remote_port), created_at}, installed == 1});
    }
    return result;
}

// Record a flow with its installation flag clear so failed installs can be cleaned up.
void State::journal_tcp(const RetainedTcp& connection) {
    Statement put(db_, "INSERT INTO retained_tcp VALUES(?,?,?,?,?,?,?,0)");
    put.bind(1, connection.id);
    put.bind(2, connection.instance);
    put.bind(3, connection.flow.peer.local);
    put.bind(4, connection.flow.peer.remote);
    put.bind(5, connection.flow.local_port);
    put.bind(6, connection.flow.remote_port);
    put.bind(7, connection.flow.created_at);
    put.done();
}

// Set the installation flag after the firewall operation succeeds.
void State::mark_tcp_installed(const GrantId& id) {
    Statement update(db_, "UPDATE retained_tcp SET installed=1 WHERE id=?");
    update.bind(1, id);
    update.done();
}

// Remove the retained flow's record after its firewall exception is gone.
void State::finish_tcp_cleanup(const GrantId& id) {
    Statement remove(db_, "DELETE FROM retained_tcp WHERE id=?");
    remove.bind(1, id);
    remove.done();
}
}
