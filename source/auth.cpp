#include "auth.hpp"

#include <openssl/crypto.h>
#include <openssl/curve25519.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <algorithm>
#include <map>
#include <stdexcept>
#include <tuple>
#include <utility>

namespace zeitgeist {
namespace {
using namespace std::chrono_literals;

constexpr std::string_view protocol = "ZGP1";
constexpr std::size_t header_size = 5;
constexpr std::size_t key_size = 32;
constexpr std::size_t signature_size = 64;
constexpr std::size_t tag_size = 32;
constexpr std::size_t grant_request_offset = header_size + key_size * 3;
constexpr std::size_t grant_message_offset = grant_request_offset + 4;
constexpr std::size_t legacy_grant_start_size = grant_message_offset + signature_size;
static_assert(legacy_grant_start_size + max_knock_message_bytes == max_auth_datagram);
constexpr std::string_view hostname_capability = "Zeitgeist hostname extension v1!";
constexpr std::size_t hostname_capability_offset = header_size + key_size * 2;
static_assert(hostname_capability.size() == key_size);
static_assert(header_size + max_listener_hostname + tag_size <= max_auth_datagram);
constexpr auto code_lifetime = 120s;
constexpr auto exchange_lifetime = 10s;
constexpr std::size_t max_grants = 128;
constexpr int max_requests_per_client = 8;
constexpr unsigned max_pair_attempts = 5;
constexpr std::uint32_t number_of_codes = 100'000'000;

enum class Frame : char {
    pair_start = 1, pair_offer, pair_answer, pair_done,
    grant_start, grant_offer, grant_answer, grant_done,
    pair_done_hostname, grant_start_message,
};

std::string header(Frame type) {
    std::string result(protocol);
    result.push_back(static_cast<char>(type));
    return result;
}

bool frame_header(std::string_view packet, Frame type) {
    return packet.size() >= header_size &&
           packet.substr(0, protocol.size()) == protocol && packet[protocol.size()] == static_cast<char>(type);
}

bool frame(std::string_view packet, Frame type, std::size_t body_size) {
    return packet.size() == header_size + body_size && frame_header(packet, type);
}

const std::uint8_t* bytes(std::string_view value) {
    return reinterpret_cast<const std::uint8_t*>(value.data());
}

template <std::size_t N>
std::string_view view(const std::array<std::uint8_t, N>& value) {
    return {reinterpret_cast<const char*>(value.data()), N};
}

PublicKey read_key(std::string_view input) {
    PublicKey key{};
    std::copy_n(bytes(input), key.size(), key.begin());
    return key;
}

void append_number(std::string& packet, std::uint16_t number) {
    packet.push_back(static_cast<char>(number >> 8));
    packet.push_back(static_cast<char>(number & 0xff));
}

std::uint16_t read_number(std::string_view input, std::size_t offset) {
    return static_cast<std::uint16_t>((bytes(input)[offset] << 8) | bytes(input)[offset + 1]);
}

void fill(std::uint8_t* output, std::size_t size) {
    if (RAND_bytes(output, size) != 1) throw std::runtime_error("Generate secure randomness");
}

std::string pairing_code() {
    std::uint32_t value = 0;
    constexpr auto limit = UINT32_MAX - UINT32_MAX % number_of_codes;
    do {
        fill(reinterpret_cast<std::uint8_t*>(&value), sizeof(value));
    } while (value >= limit);
    auto code = std::to_string(value % number_of_codes);
    code.insert(0, pairing_code_length - code.size(), '0');
    return code;
}

template <std::size_t N>
struct SecretBuffer {
    std::array<std::uint8_t, N> data{};

    SecretBuffer() = default;
    SecretBuffer(const SecretBuffer&) = delete;
    SecretBuffer& operator=(const SecretBuffer&) = delete;
    ~SecretBuffer() { OPENSSL_cleanse(data.data(), data.size()); }
};

struct SigningKey {
    explicit SigningKey(const Seed& seed) {
        ED25519_keypair_from_seed(public_key.data(), private_key.data.data(), seed.data());
    }

    std::string sign(std::string_view message) const {
        std::array<std::uint8_t, signature_size> signature{};
        if (ED25519_sign(signature.data(), bytes(message), message.size(), private_key.data.data()) != 1) {
            throw std::runtime_error("Sign authentication message");
        }
        return std::string(view(signature));
    }

    PublicKey public_key{};
    SecretBuffer<64> private_key;
};

bool verifies(const PublicKey& key, std::string_view transcript, std::string_view signature) {
    return signature.size() == signature_size &&
           ED25519_verify(bytes(transcript), transcript.size(), bytes(signature), key.data()) == 1;
}

struct Pake {
    explicit Pake(spake2_role_t role)
        : ctx(SPAKE2_CTX_new(role, bytes(role == spake2_role_alice ? "Zeitgeist client" : "Zeitgeist server"),
                           16, bytes(role == spake2_role_alice ? "Zeitgeist server" : "Zeitgeist client"), 16),
              SPAKE2_CTX_free) {
        if (!ctx) throw std::runtime_error("Initialize pairing exchange");
    }

    std::string start(std::string_view code) {
        std::array<std::uint8_t, SPAKE2_MAX_MSG_SIZE> message{};
        std::size_t size = 0;
        if (SPAKE2_generate_msg(ctx.get(), message.data(), &size, message.size(), bytes(code), code.size()) != 1 ||
            size != key_size) throw std::runtime_error("Start pairing exchange");
        return std::string(view(message));
    }

    bool process(std::string_view peer_message) {
        if (SPAKE2_process_msg(ctx.get(), shared.data.data(), &shared_size, shared.data.size(), bytes(peer_message),
                              peer_message.size()) != 1) return false;
        return shared_size == shared.data.size();
    }

    std::string tag(const std::string& transcript) const {
        std::array<std::uint8_t, tag_size> output{};
        unsigned length = 0;
        if (!HMAC(EVP_sha256(), shared.data.data(), shared_size, bytes(transcript), transcript.size(),
                  output.data(), &length) || length != output.size()) {
            throw std::runtime_error("Confirm pairing exchange");
        }
        return std::string(view(output));
    }

    bool verifies(const std::string& transcript, std::string_view received) const {
        return received.size() == tag_size && CRYPTO_memcmp(tag(transcript).data(), received.data(), tag_size) == 0;
    }

    std::unique_ptr<SPAKE2_CTX, decltype(&SPAKE2_CTX_free)> ctx;
    SecretBuffer<SPAKE2_MAX_KEY_SIZE> shared;
    std::size_t shared_size = 0;
};

struct PairExchange {
    explicit PairExchange(AuthClock::time_point expiry) : expires(expiry) {}

    Pake pake{spake2_role_bob};
    AuthClock::time_point expires;
    std::string start;
    std::string offer;
    std::string answer;
    std::string done;
};

struct GrantExchange {
    AuthClock::time_point expires;
    PublicKey sender;
    FirewallRequest request;
    std::string start;
    std::string offer;
    std::string answer;
    std::string done;
};

template <typename Map>
void prune(Map& map, AuthClock::time_point now) {
    for (auto it = map.begin(); it != map.end();) {
        if (it->second.expires <= now) {
            it = map.erase(it);
        } else {
            ++it;
        }
    }
}
}

bool DatagramPeer::operator==(const DatagramPeer& other) const noexcept {
    return std::tie(local, remote, remote_port) == std::tie(other.local, other.remote, other.remote_port);
}

bool DatagramPeer::operator<(const DatagramPeer& other) const noexcept {
    return std::tie(local, remote, remote_port) < std::tie(other.local, other.remote, other.remote_port);
}

Seed generate_seed() {
    Seed seed{};
    fill(seed.data(), seed.size());
    return seed;
}

PublicKey public_key(const Seed& seed) { return SigningKey(seed).public_key; }

bool valid_pairing_code(std::string_view code) {
    return code.size() == pairing_code_length &&
           std::all_of(code.begin(), code.end(), [](char ch) { return ch >= '0' && ch <= '9'; });
}

bool valid_listener_hostname(std::string_view hostname) {
    return !hostname.empty() && hostname.size() <= max_listener_hostname &&
           std::all_of(hostname.begin(), hostname.end(), [](char ch) {
               return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                      ch == '-' || ch == '_' || ch == '.';
           });
}

struct ServerAuth::Impl {
    Impl(const Seed& seed, Known known, Enroll enroll, Grant grant, std::string hostname)
        : identity(seed), known(std::move(known)), enroll(std::move(enroll)), grant(std::move(grant)),
          hostname(valid_listener_hostname(hostname) ? std::move(hostname) : std::string{}) {}
    ~Impl() { close_pairing(); }

    void close_pairing() {
        OPENSSL_cleanse(code.data(), code.size());
        code.clear();
        code_expiry.reset();
    }

    void open_pairing(std::string_view next_code, std::optional<AuthClock::time_point> expiry) {
        close_pairing();
        pairs.clear();
        code = next_code;
        code_expiry = expiry;
        attempts = 0;
    }

    std::string pair_start(const DatagramPeer& peer, std::string_view packet, AuthClock::time_point now) {
        const auto previous = pairs.find(peer);
        if (previous != pairs.end() && previous->second.start == packet) return previous->second.offer;
        if (code.empty() || attempts >= max_pair_attempts) return {};
        ++attempts;
        if (previous != pairs.end()) pairs.erase(previous);
        const auto attempt_expiry = now + exchange_lifetime;
        const auto it = pairs.try_emplace(peer, std::min(code_expiry.value_or(attempt_expiry), attempt_expiry)).first;
        auto& exchange = it->second;
        exchange.start = packet;
        auto offer = header(Frame::pair_offer) + exchange.pake.start(code);
        offer.append(view(identity.public_key));
        if (!exchange.pake.process(packet.substr(header_size, key_size))) {
            pairs.erase(it);
            return {};
        }
        offer += exchange.pake.tag(exchange.start + offer);
        exchange.offer = offer;
        return offer;
    }

    std::string pair_answer(const DatagramPeer& peer, std::string_view packet, AuthClock::time_point now) {
        const auto it = pairs.find(peer);
        if (it == pairs.end()) return {};
        auto& exchange = it->second;
        if (!exchange.done.empty()) return exchange.answer == packet ? exchange.done : std::string{};
        if (code.empty()) return {};
        const auto prefix = std::string(packet.substr(0, packet.size() - tag_size));
        const auto prior = exchange.start + exchange.offer + prefix;
        if (!exchange.pake.verifies(prior, packet.substr(prefix.size()))) {
            pairs.erase(it);
            return {};
        }
        const auto key = read_key(packet.substr(header_size, key_size));
        if (!verifies(key, exchange.start + exchange.offer + prefix.substr(0, header_size + key_size),
                      packet.substr(header_size + key_size, signature_size))) {
            pairs.erase(it);
            return {};
        }
        enroll(key);
        close_pairing();
        exchange.answer = packet;
        exchange.expires = now + exchange_lifetime;
        const bool send_hostname = !hostname.empty() &&
            std::string_view(exchange.start).substr(hostname_capability_offset) == hostname_capability;
        exchange.done = header(send_hostname ? Frame::pair_done_hostname : Frame::pair_done);
        if (send_hostname) exchange.done += hostname;
        exchange.done += exchange.pake.tag(exchange.start + exchange.offer + exchange.answer + exchange.done);
        return exchange.done;
    }

    std::string grant_start(const DatagramPeer& peer, std::string_view packet, AuthClock::time_point now) {
        const auto previous = grants.find(peer);
        if (previous != grants.end() && previous->second.start == packet) return previous->second.offer;
        if (previous == grants.end() && grants.size() >= max_grants) return {};
        const auto client = read_key(packet.substr(header_size, key_size));
        const auto server = read_key(packet.substr(header_size + key_size, key_size));
        const auto seconds = read_number(packet, grant_request_offset + 2);
        const auto prefix = packet.substr(0, packet.size() - signature_size);
        if (seconds == 0 || seconds > maximum_grant_seconds || server != identity.public_key ||
            !known(client) || !verifies(client, prefix, packet.substr(prefix.size()))) return {};
        if (std::any_of(grants.begin(), grants.end(),
                        [&](const auto& entry) { return entry.second.start == packet; })) return {};
        if (previous == grants.end() || previous->second.sender != client) {
            const auto requests = std::count_if(grants.begin(), grants.end(),
                                                [&](const auto& entry) { return entry.second.sender == client; });
            if (requests >= max_requests_per_client) return {};
        }
        auto offer = header(Frame::grant_offer);
        offer.append(view(generate_seed()));
        offer += identity.sign(std::string(packet) + offer);
        FirewallRequest request{read_number(packet, grant_request_offset), seconds,
                                std::string(prefix.substr(grant_message_offset))};
        grants.insert_or_assign(peer, GrantExchange{now + exchange_lifetime, client, std::move(request),
                                                    std::string(packet), offer, {}, {}});
        return offer;
    }

    std::string grant_answer(const DatagramPeer& peer, std::string_view packet, AuthClock::time_point now) {
        const auto it = grants.find(peer);
        if (it == grants.end()) return {};
        auto& exchange = it->second;
        if (!exchange.done.empty()) return exchange.answer == packet ? exchange.done : std::string{};
        const auto prior = exchange.start + exchange.offer;
        if (!known(exchange.sender) || !verifies(exchange.sender, prior + header(Frame::grant_answer),
                                                   packet.substr(header_size))) return {};
        exchange.answer = packet;
        exchange.expires = now + exchange_lifetime;
        exchange.done = header(Frame::grant_done);
        exchange.done.push_back(grant(peer, exchange.request) ? '\1' : '\0');
        exchange.done += identity.sign(prior + exchange.answer + exchange.done);
        return exchange.done;
    }

    SigningKey identity;
    Known known;
    Enroll enroll;
    Grant grant;
    std::string hostname;
    std::string code;
    std::optional<AuthClock::time_point> code_expiry;
    unsigned attempts = 0;
    std::map<DatagramPeer, PairExchange> pairs;
    std::map<DatagramPeer, GrantExchange> grants;
};

ServerAuth::ServerAuth(const Seed& identity, Known known, Enroll enroll, Grant grant, std::string hostname)
    : impl_(std::make_unique<Impl>(identity, std::move(known), std::move(enroll), std::move(grant),
                                   std::move(hostname))) {}
ServerAuth::~ServerAuth() = default;

std::string ServerAuth::open_pairing(AuthClock::time_point now) {
    auto code = pairing_code();
    impl_->open_pairing(code, now + code_lifetime);
    return code;
}

void ServerAuth::set_pairing_code(std::string_view code) {
    if (!valid_pairing_code(code)) throw std::invalid_argument("Enter the eight-digit pairing code");
    impl_->open_pairing(code, std::nullopt);
}

void ServerAuth::expire(AuthClock::time_point now) {
    auto& state = *impl_;
    if (state.code_expiry && *state.code_expiry <= now) state.close_pairing();
    prune(state.pairs, now);
    prune(state.grants, now);
}

std::string ServerAuth::receive(const DatagramPeer& peer, std::string_view packet, AuthClock::time_point now) {
    expire(now);
    if (frame(packet, Frame::pair_start, key_size * 3)) return impl_->pair_start(peer, packet, now);
    if (frame(packet, Frame::pair_answer, key_size + signature_size + tag_size)) return impl_->pair_answer(peer, packet, now);
    // A message occupies the bytes between the fixed grant fields and the closing signature.
    if (frame(packet, Frame::grant_start, legacy_grant_start_size - header_size) ||
        (frame_header(packet, Frame::grant_start_message) &&
         packet.size() > legacy_grant_start_size && packet.size() <= max_auth_datagram)) {
        return impl_->grant_start(peer, packet, now);
    }
    if (frame(packet, Frame::grant_answer, signature_size)) return impl_->grant_answer(peer, packet, now);
    return {};
}

struct ClientPairing::Impl {
    Impl(std::string_view code, const Seed& seed) : identity(seed) {
        if (!valid_pairing_code(code)) throw std::invalid_argument("Enter the eight-digit pairing code");
        start = header(Frame::pair_start) + pake.start(code);
        start.append(view(generate_seed()));
        // The old hello accepts any bytes here, and the pairing transcript authenticates them.
        start.append(hostname_capability);
    }

    SigningKey identity;
    Pake pake{spake2_role_alice};
    PublicKey server{};
    std::string start;
    std::string offer;
    std::string confirmation;
};

ClientPairing::ClientPairing(std::string_view code, const Seed& identity)
    : impl_(std::make_unique<Impl>(code, identity)) {}
ClientPairing::~ClientPairing() = default;
const std::string& ClientPairing::hello() const { return impl_->start; }

std::string ClientPairing::answer(std::string_view packet) {
    auto& state = *impl_;
    if (!state.confirmation.empty()) return state.offer == packet ? state.confirmation : std::string{};
    if (!frame(packet, Frame::pair_offer, key_size * 2 + tag_size) ||
        !state.pake.process(packet.substr(header_size, key_size))) return {};
    const auto prefix = std::string(packet.substr(0, packet.size() - tag_size));
    if (!state.pake.verifies(state.start + prefix, packet.substr(prefix.size()))) return {};
    state.server = read_key(packet.substr(header_size + key_size, key_size));
    state.offer = packet;
    auto answer = header(Frame::pair_answer);
    answer.append(view(state.identity.public_key));
    answer += state.identity.sign(state.start + state.offer + answer);
    answer += state.pake.tag(state.start + state.offer + answer);
    state.confirmation = answer;
    return answer;
}

std::optional<PairedListener> ClientPairing::finish(std::string_view packet) const {
    const auto& state = *impl_;
    if (state.confirmation.empty() || packet.size() < header_size + tag_size) return std::nullopt;
    const auto prefix = packet.substr(0, packet.size() - tag_size);
    const auto hostname = prefix.substr(header_size);
    if (frame_header(packet, Frame::pair_done_hostname)) {
        if (!valid_listener_hostname(hostname)) return std::nullopt;
    } else if (!frame(packet, Frame::pair_done, tag_size)) {
        return std::nullopt;
    }
    if (!state.pake.verifies(state.start + state.offer + state.confirmation + std::string(prefix),
                             packet.substr(prefix.size()))) return std::nullopt;
    return PairedListener{state.server, std::string(hostname)};
}

struct ClientKnock::Impl {
    Impl(const Seed& seed, const PublicKey& server, const FirewallRequest& request)
        : identity(seed), server(server) {
        if (request.seconds == 0 || request.seconds > maximum_grant_seconds) {
            throw std::invalid_argument("Invalid firewall grant duration");
        }
        if (request.message.size() > max_knock_message_bytes) {
            throw std::invalid_argument("Firewall knock message exceeds 255 bytes");
        }
        start = header(request.message.empty() ? Frame::grant_start : Frame::grant_start_message);
        start.append(view(identity.public_key));
        start.append(view(server));
        start.append(view(generate_seed()));
        append_number(start, request.port);
        append_number(start, request.seconds);
        start += request.message;
        start += identity.sign(start);
    }

    SigningKey identity;
    PublicKey server;
    std::string start;
    std::string offer;
    std::string proof;
};

ClientKnock::ClientKnock(const Seed& identity, const PublicKey& server, const FirewallRequest& request)
    : impl_(std::make_unique<Impl>(identity, server, request)) {}
ClientKnock::~ClientKnock() = default;
const std::string& ClientKnock::hello() const { return impl_->start; }

std::string ClientKnock::answer(std::string_view packet) {
    auto& state = *impl_;
    if (!state.proof.empty()) return state.offer == packet ? state.proof : std::string{};
    if (!frame(packet, Frame::grant_offer, key_size + signature_size)) return {};
    const auto prefix = std::string(packet.substr(0, packet.size() - signature_size));
    if (!verifies(state.server, state.start + prefix, packet.substr(prefix.size()))) return {};
    state.offer = packet;
    state.proof = header(Frame::grant_answer);
    state.proof += state.identity.sign(state.start + state.offer + state.proof);
    return state.proof;
}

std::optional<bool> ClientKnock::finish(std::string_view packet) const {
    const auto& state = *impl_;
    if (state.proof.empty() || !frame(packet, Frame::grant_done, 1 + signature_size) ||
        (packet[header_size] != '\0' && packet[header_size] != '\1')) return std::nullopt;
    const auto prefix = std::string(packet.substr(0, packet.size() - signature_size));
    if (!verifies(state.server, state.start + state.offer + state.proof + prefix, packet.substr(prefix.size()))) {
        return std::nullopt;
    }
    return packet[header_size] == '\1';
}
}
