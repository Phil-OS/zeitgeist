#include "auth.hpp"

#include <arpa/inet.h>
#include <dirent.h>
#include <netdb.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

namespace {
using namespace zeitgeist;
using namespace std::chrono_literals;

class File {
public:
    explicit File(int fd = -1) : fd_(fd) {}
    ~File() { if (fd_ >= 0) close(fd_); }
    File(const File&) = delete;
    File& operator=(const File&) = delete;

    int get() const { return fd_; }

private:
    int fd_;
};

[[noreturn]] void system_error(const char* operation) {
    throw std::system_error(errno, std::generic_category(), operation);
}

void print_usage(std::ostream& output, bool shell = false) {
    output << "NAME\n"
              "    zeitgeist-knock - pair with listeners and request firewall grants\n\n"
              "SYNOPSIS\n";
    output << (shell ? "    COMMAND [ARGUMENTS]\n"
                     : "    zeitgeist-knock\n    zeitgeist-knock COMMAND [ARGUMENTS]\n");
    output << "\nCOMMANDS\n"
              "    pair HOST [HOST ...]\n"
              "        Pair with each host using one eight-digit code.\n\n"
              "    knock HOST|ID -p PORT|a [-t SECONDS] [--command TEXT]\n"
              "    knock --all -p PORT|a [-t SECONDS] [--command TEXT]\n"
              "        Request a grant from one listener or all saved listeners.\n"
              "        Use a for all ports. The duration defaults to 30 seconds.\n"
              "        The listener interprets optional command text as PowerShell with its own privileges.\n"
              "        The receipt reports only the firewall grant.\n\n"
              "    list\n"
              "        Show saved listener IDs, hostnames, and IPv4 addresses.\n\n"
              "    delete ID [ID ...]\n"
              "        Remove saved listeners by their two-digit IDs.\n\n"
              "    help, --help\n"
              "        Show this help.\n";
    if (shell) output << "\n    exit, quit\n        Close the interactive shell.\n";
}

int invalid_command() {
    std::cerr << "invalid command, type help for help\n";
    return 2;
}

bool valid_host(std::string_view name) {
    return !name.empty() && name.size() <= 253 && name.front() != '.' && name.front() != '-' &&
           name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") ==
               std::string_view::npos;
}

constexpr unsigned max_listener_id = 0xff;
constexpr char inventory_file[] = ".listener-ids";

unsigned short_id_number(std::string_view text) {
    if (text.size() != 2) return 0;
    unsigned id = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), id, 16);
    return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() ? id : 0;
}

std::string short_id(unsigned id) {
    constexpr char digits[] = "0123456789abcdef";
    return {digits[id >> 4], digits[id & 0xf]};
}

bool valid_id(std::string_view id) {
    return short_id_number(id) != 0;
}

std::uint16_t number(std::string_view value, unsigned maximum) {
    unsigned result = 0;
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), result);
    if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() || result == 0 || result > maximum) {
        throw std::invalid_argument("Invalid firewall port or duration");
    }
    return static_cast<std::uint16_t>(result);
}

struct Credential {
    Seed seed{};
    PublicKey server{};
    std::string hostname;
    ~Credential() { OPENSSL_cleanse(seed.data(), seed.size()); }
};

constexpr auto credential_size = static_cast<off_t>(Seed{}.size() + PublicKey{}.size());
constexpr std::string_view hostname_marker = "ZGH1";
constexpr auto hostname_offset = credential_size + static_cast<off_t>(hostname_marker.size());

bool valid_credential_size(off_t size) {
    return size == credential_size ||
           (size > hostname_offset && size <= hostname_offset + static_cast<off_t>(max_listener_hostname));
}

std::filesystem::path config_directory() {
    if (const char* xdg = std::getenv("XDG_CONFIG_HOME"); xdg && *xdg) return std::filesystem::path(xdg) / "zeitgeist";
    if (const char* home = std::getenv("HOME"); home && *home) return std::filesystem::path(home) / ".config/zeitgeist";
    throw std::runtime_error("Set HOME or XDG_CONFIG_HOME to store the knocker's keys");
}

File open_directory(bool create = false) {
    const auto path = config_directory();
    if (!path.is_absolute()) throw std::runtime_error("Use an absolute configuration directory");
    if (create) {
        std::filesystem::create_directories(path.parent_path());
        if (mkdir(path.c_str(), 0700) != 0 && errno != EEXIST) system_error("Create client key directory");
    }
    const int directory = open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0 && !create && errno == ENOENT) return File();
    if (directory < 0) system_error("Open client key directory");
    struct stat status{};
    if (fstat(directory, &status) != 0 || status.st_uid != geteuid() || (status.st_mode & 0077) != 0) {
        close(directory);
        throw std::runtime_error("Client key directory must be owned by you with mode 700");
    }
    return File(directory);
}

void read_all(int fd, std::uint8_t* value, std::size_t size) {
    while (size != 0) {
        const auto count = read(fd, value, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) throw std::runtime_error("Could not read client keys");
        value += count;
        size -= static_cast<std::size_t>(count);
    }
}

File open_key(int directory, const std::string& host, off_t& bytes) {
    const int key = openat(directory, host.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (key < 0) {
        if (errno == ENOENT) return File();
        system_error("Open client keys");
    }
    struct stat status{};
    if (fstat(key, &status) != 0 || !S_ISREG(status.st_mode) || status.st_uid != geteuid() ||
        (status.st_mode & 0077) != 0 || !valid_credential_size(status.st_size)) {
        close(key);
        throw std::runtime_error("Invalid client key file");
    }
    bytes = status.st_size;
    return File(key);
}

std::string read_hostname(int key, off_t bytes) {
    if (bytes == credential_size) return {};
    if (lseek(key, credential_size, SEEK_SET) != credential_size) system_error("Seek to saved listener hostname");
    std::string metadata(static_cast<std::size_t>(bytes - credential_size), '\0');
    read_all(key, reinterpret_cast<std::uint8_t*>(metadata.data()), metadata.size());
    const auto hostname = std::string_view(metadata).substr(hostname_marker.size());
    if (metadata.compare(0, hostname_marker.size(), hostname_marker) != 0 || !valid_listener_hostname(hostname)) {
        throw std::runtime_error("Invalid saved listener hostname");
    }
    return std::string(hostname);
}

bool load(int directory, const std::string& host, Credential& credential) {
    off_t bytes = 0;
    const auto key = open_key(directory, host, bytes);
    if (key.get() < 0) return false;
    read_all(key.get(), credential.seed.data(), credential.seed.size());
    read_all(key.get(), credential.server.data(), credential.server.size());
    credential.hostname = read_hostname(key.get(), bytes);
    return true;
}

void write_all(int fd, const std::uint8_t* value, std::size_t size) {
    while (size != 0) {
        const auto count = write(fd, value, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) system_error("Write client keys");
        value += count;
        size -= static_cast<std::size_t>(count);
    }
}

std::string hex_bytes(const std::array<std::uint8_t, 32>& bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2);
    for (auto byte : bytes) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 15]);
    }
    return result;
}

bool has_saved_hostname(int directory, const char* host) {
    const File key(openat(directory, host, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    if (key.get() < 0) {
        if (errno == ENOENT) return false;
        if (errno == EACCES) return true;
        system_error("Check saved listener metadata");
    }
    std::array<char, hostname_marker.size()> marker{};
    ssize_t count = 0;
    do {
        count = pread(key.get(), marker.data(), marker.size(), credential_size);
    } while (count < 0 && errno == EINTR);
    if (count < 0) system_error("Read saved listener metadata marker");
    return count == static_cast<ssize_t>(marker.size()) &&
           std::string_view(marker.data(), marker.size()) == hostname_marker;
}

std::vector<std::string> stored_hosts(int directory) {
    if (directory < 0) return {};
    const int entries = openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (entries < 0) system_error("Open client key inventory");
    DIR* stream = fdopendir(entries);
    if (!stream) {
        const int error = errno;
        close(entries);
        throw std::system_error(error, std::generic_category(), "Read client key inventory");
    }
    const std::unique_ptr<DIR, int (*)(DIR*)> owned(stream, closedir);

    std::vector<std::string> hosts;
    for (;;) {
        errno = 0;
        const auto* item = readdir(stream);
        if (!item) {
            if (errno) system_error("Read client key inventory");
            break;
        }
        if (!valid_host(item->d_name)) continue;
        struct stat status{};
        if (fstatat(directory, item->d_name, &status, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) continue;
            system_error("Read client key file attributes");
        }
        if (S_ISREG(status.st_mode) && status.st_uid == geteuid() && valid_credential_size(status.st_size) &&
            (status.st_size == credential_size || has_saved_hostname(directory, item->d_name))) {
            hosts.emplace_back(item->d_name);
        }
    }
    std::sort(hosts.begin(), hosts.end());
    return hosts;
}

template <typename Write>
void save_file(int directory, const std::string& name, Write write) {
    const auto temp = ".pair-" + hex_bytes(generate_seed());
    const File file(openat(directory, temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    if (file.get() < 0) system_error("Create temporary client store file");
    try {
        write(file.get());
        if (fsync(file.get()) != 0) system_error("Save client store file");
        if (renameat(directory, temp.c_str(), directory, name.c_str()) != 0 || fsync(directory) != 0) {
            system_error("Install client store file");
        }
    } catch (...) {
        unlinkat(directory, temp.c_str(), 0);
        throw;
    }
}

void save(int directory, const std::string& host, const Credential& credential) {
    save_file(directory, host, [&](int file) {
        write_all(file, credential.seed.data(), credential.seed.size());
        write_all(file, credential.server.data(), credential.server.size());
        if (!credential.hostname.empty()) {
            write_all(file, reinterpret_cast<const std::uint8_t*>(hostname_marker.data()), hostname_marker.size());
            write_all(file, reinterpret_cast<const std::uint8_t*>(credential.hostname.data()),
                      credential.hostname.size());
        }
    });
}

class InventoryLock {
public:
    explicit InventoryLock(int directory) : directory_(directory) {
        while (flock(directory_, LOCK_EX) != 0) {
            if (errno != EINTR) system_error("Lock saved listener inventory");
        }
    }

    ~InventoryLock() { flock(directory_, LOCK_UN); }
    InventoryLock(const InventoryLock&) = delete;
    InventoryLock& operator=(const InventoryLock&) = delete;

private:
    int directory_;
};

using ListenerIds = std::map<std::string, unsigned>;

ListenerIds read_ids(int directory) {
    const File file(openat(directory, inventory_file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    if (file.get() < 0) {
        if (errno == ENOENT) return {};
        system_error("Open saved listener IDs");
    }
    constexpr off_t max_size = max_listener_id * (253 + 4);
    struct stat status{};
    if (fstat(file.get(), &status) != 0 || !S_ISREG(status.st_mode) || status.st_uid != geteuid() ||
        (status.st_mode & 0077) != 0 || status.st_size < 0 || status.st_size > max_size) {
        throw std::runtime_error("Invalid saved listener ID file");
    }
    std::string contents(static_cast<std::size_t>(status.st_size), '\0');
    read_all(file.get(), reinterpret_cast<std::uint8_t*>(contents.data()), contents.size());

    ListenerIds ids;
    std::array<bool, max_listener_id + 1> used{};
    std::istringstream rows(contents);
    for (std::string row; std::getline(rows, row);) {
        if (row.size() < 4 || row[2] != '\t') throw std::runtime_error("Invalid saved listener ID");
        const auto id = short_id_number(std::string_view(row).substr(0, 2));
        const auto host = row.substr(3);
        if (!id || used[id] || !valid_host(host) || !ids.emplace(host, id).second) {
            throw std::runtime_error("Invalid or duplicate saved listener ID");
        }
        used[id] = true;
    }
    return ids;
}

void save_ids(int directory, const ListenerIds& ids) {
    std::string contents;
    for (const auto& [host, id] : ids) contents += short_id(id) + '\t' + host + '\n';
    save_file(directory, inventory_file, [&](int file) {
        write_all(file, reinterpret_cast<const std::uint8_t*>(contents.data()), contents.size());
    });
}

unsigned available_id(const ListenerIds& ids) {
    std::array<bool, max_listener_id + 1> used{};
    for (const auto& entry : ids) used[entry.second] = true;
    const auto free = std::find(used.begin() + 1, used.end(), false);
    return free == used.end() ? 0 : static_cast<unsigned>(free - used.begin());
}

// Reconcile the ID index under the inventory lock. Existing pairing files retain their format.
ListenerIds inventory_ids(int directory, const std::vector<std::string>& hosts) {
    auto ids = read_ids(directory);
    bool changed = false;
    for (auto it = ids.begin(); it != ids.end();) {
        if (std::binary_search(hosts.begin(), hosts.end(), it->first)) {
            ++it;
        } else {
            it = ids.erase(it);
            changed = true;
        }
    }
    for (const auto& host : hosts) {
        if (ids.count(host)) continue;
        const auto id = available_id(ids);
        if (!id) break;
        ids.emplace(host, id);
        changed = true;
    }
    if (changed) save_ids(directory, ids);
    return ids;
}

ListenerIds::const_iterator find_by_id(const ListenerIds& ids, unsigned number) {
    return std::find_if(ids.begin(), ids.end(), [&](const auto& item) { return item.second == number; });
}

std::string knock_target(int directory, const std::string& target) {
    const auto number = short_id_number(target);
    if (!number) return target;
    if (directory < 0) throw std::runtime_error("No stored listener with that ID");
    const InventoryLock lock(directory);
    const auto hosts = stored_hosts(directory);
    const auto ids = inventory_ids(directory, hosts);
    const auto entry = find_by_id(ids, number);
    const bool saved_hostname = std::binary_search(hosts.begin(), hosts.end(), target);
    if (entry != ids.end()) {
        if (saved_hostname && entry->first != target) {
            throw std::runtime_error("Target matches both a listener ID and a different saved hostname");
        }
        return entry->first;
    }
    if (saved_hostname) return target;
    throw std::runtime_error("No stored listener with that ID");
}

std::vector<sockaddr_in> receiver_addresses(const std::string& host) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* raw = nullptr;
    const auto result = getaddrinfo(host.c_str(), std::to_string(knock_port).c_str(), &hints, &raw);
    if (result != 0) throw std::runtime_error(std::string("Resolve receiver: ") + gai_strerror(result));
    const std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> addresses(raw, freeaddrinfo);
    std::vector<sockaddr_in> endpoints;
    for (const auto* address = raw; address != nullptr; address = address->ai_next) {
        if (address->ai_family == AF_INET && address->ai_addrlen == sizeof(sockaddr_in)) {
            endpoints.push_back(*reinterpret_cast<const sockaddr_in*>(address->ai_addr));
        }
    }
    if (endpoints.empty()) throw std::runtime_error("The receiver has no IPv4 address");
    return endpoints;
}

std::string inventory_hostname(int directory, const std::string& host) {
    try {
        off_t bytes = 0;
        const auto key = open_key(directory, host, bytes);
        if (key.get() >= 0) return read_hostname(key.get(), bytes);
    } catch (const std::runtime_error&) {
        // Keep an unusable entry visible and deletable in the inventory.
    }
    return {};
}

std::string inventory_addresses(const std::string& host) {
    try {
        std::set<std::string> addresses;
        for (const auto& address : receiver_addresses(host)) {
            std::array<char, INET_ADDRSTRLEN> text{};
            if (!inet_ntop(AF_INET, &address.sin_addr, text.data(), text.size())) {
                system_error("Format receiver address");
            }
            addresses.emplace(text.data());
        }
        std::string result;
        for (const auto& address : addresses) {
            if (!result.empty()) result += ", ";
            result += address;
        }
        return result;
    } catch (const std::runtime_error&) {
        return "(unresolved)";
    }
}

void list_entries() {
    using Row = std::array<std::string, 3>;
    const auto directory = open_directory();
    std::vector<std::string> hosts;
    ListenerIds ids;
    if (directory.get() >= 0) {
        const InventoryLock lock(directory.get());
        hosts = stored_hosts(directory.get());
        ids = inventory_ids(directory.get(), hosts);
    }
    std::vector<Row> rows{{"ID", "HOSTNAME", "IP ADDRESSES"}};
    for (const auto& host : hosts) {
        in_addr numeric{};
        const bool is_ip = inet_pton(AF_INET, host.c_str(), &numeric) == 1;
        auto hostname = inventory_hostname(directory.get(), host);
        if (hostname.empty()) hostname = is_ip ? "-" : host;
        const auto id = ids.find(host);
        rows.push_back({id == ids.end() ? "--" : short_id(id->second),
                        std::move(hostname), is_ip ? host : inventory_addresses(host)});
    }
    std::array<std::size_t, 3> widths{};
    for (const auto& row : rows) {
        for (std::size_t i = 0; i < row.size(); ++i) widths[i] = std::max(widths[i], row[i].size());
    }
    std::string border = "+";
    for (const auto width : widths) border += std::string(width + 2, '-') + '+';
    std::cout << border << '\n';
    for (std::size_t row = 0; row < rows.size(); ++row) {
        for (std::size_t col = 0; col < widths.size(); ++col) {
            const auto& cell = rows[row][col];
            std::cout << "| " << cell << std::string(widths[col] - cell.size() + 1, ' ');
        }
        std::cout << "|\n";
        if (row == 0 || row + 1 == rows.size()) std::cout << border << '\n';
    }
}

File connect_receiver(const sockaddr_in& address) {
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
    if (fd < 0) system_error("Create receiver socket");
    if (connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        close(fd);
        return File();
    }
    return File(fd);
}

template <typename Accept>
auto exchange(int fd, const std::string& message, Accept accept) {
    using Result = decltype(accept(std::string_view{}));
    std::array<char, max_auth_datagram + 1> buffer{};
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        const auto sent = send(fd, message.data(), message.size(), 0);
        if (sent < 0 && (errno == ECONNREFUSED || errno == EHOSTUNREACH || errno == ENETUNREACH || errno == EINTR)) {
            continue;
        }
        if (sent != static_cast<ssize_t>(message.size())) system_error("Send Zeitgeist request");
        const auto deadline = AuthClock::now() + 1s;
        for (;;) {
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - AuthClock::now()).count();
            if (remaining <= 0) break;
            pollfd wait{fd, POLLIN, 0};
            const auto ready = poll(&wait, 1, static_cast<int>(remaining));
            if (ready == 0) break;
            if (ready < 0 && errno == EINTR) continue;
            if (ready < 0) system_error("Wait for Zeitgeist reply");
            const auto count = recv(fd, buffer.data(), buffer.size(), MSG_DONTWAIT);
            if (count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNREFUSED)) {
                continue;
            }
            if (count < 0) system_error("Receive Zeitgeist reply");
            if (count == 0 || static_cast<std::size_t>(count) > max_auth_datagram) continue;
            Result value = accept({buffer.data(), static_cast<std::size_t>(count)});
            if constexpr (std::is_same_v<Result, std::string>) {
                if (!value.empty()) return value;
            } else {
                if (value.has_value()) return value;
            }
        }
    }
    return Result{};
}

void pair(int directory, const std::string& host, std::string_view code) {
    const InventoryLock lock(directory);
    const auto hosts = stored_hosts(directory);
    auto ids = inventory_ids(directory, hosts);
    const bool adding = !std::binary_search(hosts.begin(), hosts.end(), host);
    const auto id = adding ? available_id(ids) : 0;
    if (adding && !id) throw std::runtime_error("The knocker already has 255 listeners; delete an entry first");

    Credential credential;
    if (!load(directory, host, credential)) credential.seed = generate_seed();
    const auto addresses = receiver_addresses(host);
    if (adding) {
        ids.emplace(host, id);
        save_ids(directory, ids);
    }
    for (const auto& address : addresses) {
        const auto socket = connect_receiver(address);
        if (socket.get() < 0) continue;
        ClientPairing client(code, credential.seed);
        const auto answer = exchange(socket.get(), client.hello(),
                                     [&](std::string_view packet) { return client.answer(packet); });
        if (answer.empty()) continue;
        const auto server = exchange(socket.get(), answer, [&](std::string_view packet) { return client.finish(packet); });
        if (!server) throw std::runtime_error("The receiver did not confirm pairing");
        if (!server->hostname.empty() || credential.server != server->key) credential.hostname = server->hostname;
        credential.server = server->key;
        save(directory, host, credential);
        std::cout << "Paired with " << host << "\nClient key " << hex_bytes(public_key(credential.seed)) << '\n';
        return;
    }
    throw std::runtime_error("Pairing did not authenticate the receiver. Check the code and VM reachability.");
}

void knock(int directory, const std::string& host, const FirewallRequest& request) {
    Credential credential;
    if (directory < 0 || !load(directory, host, credential)) throw std::runtime_error("Pair with this receiver first");
    for (const auto& address : receiver_addresses(host)) {
        const auto socket = connect_receiver(address);
        if (socket.get() < 0) continue;
        ClientKnock client(credential.seed, credential.server, request);
        const auto answer = exchange(socket.get(), client.hello(),
                                     [&](std::string_view packet) { return client.answer(packet); });
        if (answer.empty()) continue;
        const auto granted = exchange(socket.get(), answer,
                                      [&](std::string_view packet) { return client.finish(packet); });
        if (!granted) throw std::runtime_error("The receiver did not confirm the grant");
        if (!*granted) throw std::runtime_error("The receiver rejected the firewall grant");
        return;
    }
    throw std::runtime_error("No authenticated response from the paired receiver");
}

std::vector<std::string> distinct_targets(const std::vector<std::string>& args, bool (*valid)(std::string_view)) {
    std::set<std::string_view> seen;
    std::vector<std::string> targets;
    for (std::size_t i = 1; i < args.size(); ++i) {
        const std::string_view target = args[i];
        if (!valid(target)) return {};
        if (seen.insert(target).second) targets.emplace_back(target);
    }
    return targets;
}

template <typename Action>
int process_targets(const std::vector<std::string>& targets, Action action) {
    int status = 0;
    for (const auto& target : targets) {
        try {
            action(target);
        } catch (const std::exception& error) {
            std::cerr << "zeitgeist-knock: " << target << ": " << error.what() << '\n';
            status = 1;
        }
    }
    return status;
}

int pair_hosts(const std::vector<std::string>& hosts) {
    struct PairingCode {
        std::string text;
        ~PairingCode() { OPENSSL_cleanse(text.data(), text.size()); }
    } code;
    std::cerr << "Eight-digit pairing code: ";
    if (!std::getline(std::cin, code.text)) throw std::runtime_error("Read pairing code");
    if (!valid_pairing_code(code.text)) throw std::invalid_argument("Enter the eight-digit pairing code");
    const auto directory = open_directory(true);
    return process_targets(hosts, [&](const std::string& host) { pair(directory.get(), host, code.text); });
}

int delete_entries(const std::vector<std::string>& ids) {
    const auto directory = open_directory();
    if (directory.get() < 0) throw std::runtime_error("No stored listeners");
    const InventoryLock lock(directory.get());
    auto assigned = inventory_ids(directory.get(), stored_hosts(directory.get()));
    std::set<std::string> removed;

    const auto outcome = process_targets(ids, [&](const std::string& id) {
        const auto number = short_id_number(id);
        const auto entry = find_by_id(assigned, number);
        if (entry == assigned.end()) throw std::runtime_error("No stored listener with that ID");
        if (removed.count(entry->first)) return;
        if (unlinkat(directory.get(), entry->first.c_str(), 0) != 0) system_error("Delete stored listener");
        removed.insert(entry->first);
        std::cout << "Deleted " << entry->first << '\n';
    });
    if (!removed.empty()) {
        for (const auto& host : removed) assigned.erase(host);
        save_ids(directory.get(), assigned);
    }
    return outcome;
}

int run_command(const std::vector<std::string>& args, bool shell = false) try {
    const auto& command = args.front();
    if (args.size() == 1 && (command == "--help" || command == "help")) {
        print_usage(std::cout, shell);
        return 0;
    }
    if (args.size() == 1 && (command == "clear" || command == "cls")) {
        if (isatty(STDOUT_FILENO)) std::cout << "\x1b[2J\x1b[H" << std::flush;
        return 0;
    }
    if (command == "list" && args.size() == 1) {
        list_entries();
        return 0;
    }
    if (command == "pair" || command == "delete") {
        const auto targets = distinct_targets(args, command == "pair" ? valid_host : valid_id);
        if (targets.empty()) return invalid_command();
        return command == "pair" ? pair_hosts(targets) : delete_entries(targets);
    }
    if (command != "knock" || args.size() < 4 || args.size() > 8 || args.size() % 2 != 0) {
        return invalid_command();
    }
    const auto& target = args[1];
    const bool all = target == "--all";
    if (!all && !valid_host(target)) return invalid_command();
    FirewallRequest request{0, 30};
    bool port = false;
    bool duration = false;
    for (std::size_t i = 2; i + 1 < args.size(); i += 2) {
        const auto& option = args[i];
        const auto& value = args[i + 1];
        if (option == "-p" && !port) {
            request.port = value == "a" ? 0 : number(value, 65535);
            port = true;
        } else if (option == "-t" && !duration) {
            request.seconds = number(value, maximum_grant_seconds);
            duration = true;
        } else if (option == "--command" && request.message.empty()) {
            if (value.empty() || value.size() > max_knock_message_bytes) {
                throw std::invalid_argument("Command text must be 1 to " +
                                            std::to_string(max_knock_message_bytes) + " bytes");
            }
            request.message = value;
        } else {
            return invalid_command();
        }
    }
    if (!port) return invalid_command();
    const auto directory = open_directory();
    const auto hosts = all ? stored_hosts(directory.get())
                           : std::vector<std::string>{knock_target(directory.get(), target)};
    if (hosts.empty()) throw std::runtime_error("No stored listeners");
    return process_targets(hosts, [&](const std::string& host) {
        knock(directory.get(), host, request);
        std::cout << "Granted for " << request.seconds << " seconds";
        if (all) std::cout << " on " << host;
        std::cout << '\n';
    });
} catch (const std::exception& error) {
    std::cerr << "zeitgeist-knock: " << error.what() << '\n';
    return 1;
}

std::optional<std::vector<std::string>> shell_words(std::string_view line) {
    constexpr std::string_view whitespace = " \t\r\f\v";
    std::vector<std::string> words;
    std::size_t i = 0;
    while ((i = line.find_first_not_of(whitespace, i)) != std::string_view::npos) {
        std::string word;
        char quote = 0;
        for (; i < line.size(); ++i) {
            const char ch = line[i];
            if (ch == '\\' && quote != '\'' && i + 1 < line.size()) {
                const char next = line[i + 1];
                const bool escaped = quote ? (next == quote || next == '\\')
                                           : (next == '\\' || next == '"' || next == '\'' ||
                                              whitespace.find(next) != std::string_view::npos);
                if (escaped) {
                    word += line[++i];
                    continue;
                }
            }
            if (quote) {
                if (ch == quote) quote = 0;
                else word += ch;
            } else if (ch == '"' || ch == '\'') {
                quote = ch;
            } else if (whitespace.find(ch) != std::string_view::npos) {
                break;
            } else {
                word += ch;
            }
        }
        if (quote) return std::nullopt;
        words.push_back(std::move(word));
    }
    return words;
}

int run_shell() {
    const bool terminal = isatty(STDIN_FILENO) != 0;
    if (terminal) std::cout << "Type help for commands or exit to quit.\n";
    for (;;) {
        if (terminal) std::cout << "zeitgeist> " << std::flush;
        std::string line;
        if (!std::getline(std::cin, line)) {
            if (terminal) std::cout << '\n';
            return std::cin.eof() ? 0 : 1;
        }
        const auto args = shell_words(line);
        if (!args) {
            invalid_command();
            continue;
        }
        if (args->empty()) continue;
        if (args->size() == 1 && (args->front() == "exit" || args->front() == "quit")) return 0;
        run_command(*args, true);
    }
}
}

int main(int argc, char** argv) {
    if (argc < 2) return run_shell();
    return run_command(std::vector<std::string>(argv + 1, argv + argc));
}
