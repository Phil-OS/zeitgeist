#include "protocol.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <iterator>
#include <limits>
#include <stdexcept>

namespace zeitgeist {
namespace {

// Wire token format
//   zeitgeist.<version>.<body>.<tag>[LF]
// The body and tag use unpadded base64url. The tag is HMAC-SHA-256 of
// "zeitgeist.<version>.<body>" using the shared secret.
//
// Both versions start with this 45-byte body. Integers are big-endian.
//   Offset  Bytes  Field
//        0     16  Server ID
//       16      1  Action (1 = grant)
//       17      2  Local port (0 = all ports)
//       19      2  Grant duration in seconds
//       21      8  Issue time in Unix seconds
//       29     16  Request ID (used for replay detection)
// Version 1 ends here. Version 2 appends one or more text fields.
constexpr std::string_view prefix_v1 = "zeitgeist.1.";
constexpr std::string_view prefix_v2 = "zeitgeist.2.";
constexpr std::string_view base64_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
constexpr std::string_view hex_digits = "0123456789abcdef";

constexpr std::size_t action_offset = 16;
constexpr std::size_t port_offset = 17;
constexpr std::size_t duration_offset = 19;
constexpr std::size_t issued_at_offset = 21;
constexpr std::size_t request_id_offset = 29;
constexpr std::size_t fixed_body_bytes = 45;
constexpr std::size_t issued_at_bytes = request_id_offset - issued_at_offset;
constexpr std::uint8_t grant_action = 1;
constexpr std::size_t text_field_header_bytes = 2;
static_assert(ServerId{}.size() == action_offset);
static_assert(RequestId{}.size() == fixed_body_bytes - request_id_offset);

// Count the unpadded base64url symbols required for a byte count.
constexpr std::size_t base64_encoded_size(std::size_t bytes) { return (bytes * 4 + 2) / 3; }
// Count the whole bytes represented by a base64url symbol count.
constexpr std::size_t base64_decoded_size(std::size_t chars) { return chars * 3 / 4; }

static_assert(prefix_v1.size() == prefix_v2.size());
constexpr std::size_t tag_chars = base64_encoded_size(Tag{}.size());
constexpr std::size_t token_overhead = prefix_v1.size() + 1 + tag_chars;
constexpr std::size_t min_token_chars = token_overhead + base64_encoded_size(fixed_body_bytes);
// Reserve a byte for the LF that the command-line helper adds.
constexpr std::size_t max_body_bytes = base64_decoded_size(max_knock_bytes - token_overhead - 1);
static_assert(max_text_option_bytes <= std::numeric_limits<std::uint8_t>::max());
static_assert(fixed_body_bytes + text_field_header_bytes + max_text_option_bytes <= max_body_bytes);

// The replay journal stores issued_at + max_age as a signed integer.
constexpr auto max_issued_at = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max() - max_age);

struct GrantField {
    std::uint16_t Request::* member;
    std::size_t offset;
    std::uint16_t minimum;
    std::uint16_t maximum;
};

// The encoder, decoder, and range checks share these two-byte grant fields.
constexpr GrantField grant_fields[]{
    {&Request::port, port_offset, 0, std::numeric_limits<std::uint16_t>::max()},
    {&Request::duration, duration_offset, 1, max_duration},
};

struct TextField {
    std::uint8_t id;
    std::string Request::* member;
};

// Each v2 text field is [one-byte ID][one-byte length][1 to 255 text bytes].
// Length counts bytes, so UTF-8 text may use several bytes per character.
// To add a text option, add a string to Request, give it a new ID here, and
// register its flag in helper/knock.cpp. Keep existing IDs stable. A receiver
// must recognize every ID in a token, so deploy receiver support first.
constexpr TextField text_fields_v2[]{
    {1, &Request::command},
};

// Convert bytes to unpadded base64url text.
std::string encode_base64url(const std::uint8_t* data, std::size_t size) {
    std::string result;
    std::uint32_t buffer = 0;
    int pending_bits = 0;
    for (std::size_t i = 0; i < size; ++i) {
        buffer = (buffer << 8) | data[i];
        pending_bits += 8;
        while (pending_bits >= 6) {
            pending_bits -= 6;
            result += base64_alphabet[(buffer >> pending_bits) & 0x3f];
        }
    }
    if (pending_bits > 0) result += base64_alphabet[(buffer << (6 - pending_bits)) & 0x3f];
    return result;
}

// Decode canonical unpadded base64url into an exact-size output buffer.
bool decode_base64url(std::string_view encoded, std::uint8_t* output, std::size_t size) {
    if (encoded.size() != base64_encoded_size(size)) return false;
    std::uint32_t buffer = 0;
    int pending_bits = 0;
    std::size_t written = 0;
    for (char symbol : encoded) {
        const auto value = base64_alphabet.find(symbol);
        if (value == std::string_view::npos) return false;
        buffer = (buffer << 6) | static_cast<std::uint32_t>(value);
        pending_bits += 6;
        if (pending_bits >= 8) {
            if (written == size) return false;
            pending_bits -= 8;
            output[written++] = static_cast<std::uint8_t>(buffer >> pending_bits);
        }
    }
    // Canonical base64url requires zeroes in the unused bits of the last symbol.
    const auto unused_bits_mask = (1u << pending_bits) - 1;
    return written == size && (buffer & unused_bits_mask) == 0;
}

// Write an integer field in network byte order using the requested byte width.
void write_big_endian(std::uint8_t* output, std::size_t length, std::uint64_t value) {
    while (length > 0) {
        output[--length] = static_cast<std::uint8_t>(value);
        value >>= 8;
    }
}

// Assemble an unsigned integer from a network-byte-order field.
std::uint64_t read_big_endian(const std::uint8_t* input, std::size_t length) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < length; ++i) value = (value << 8) | input[i];
    return value;
}

// Enforce the fixed field ranges shared by both wire versions.
bool fixed_fields_valid(const Request& request) {
    for (const auto& field : grant_fields) {
        const auto value = request.*field.member;
        if (value < field.minimum || value > field.maximum) return false;
    }
    return request.issued_at > 0 && request.issued_at <= max_issued_at;
}

// Read optional text fields and reject malformed, unknown, or repeated fields.
bool read_text_fields(Request& request, const std::uint8_t* input, std::size_t remaining) {
    while (remaining != 0) {
        if (remaining < text_field_header_bytes) return false;
        const auto id = input[0];
        const std::size_t length = input[1];
        input += text_field_header_bytes;
        remaining -= text_field_header_bytes;
        if (length == 0 || length > max_text_option_bytes || length > remaining) return false;
        const auto field = std::find_if(std::begin(text_fields_v2), std::end(text_fields_v2), [id](const auto& entry) {
            // Find the request member associated with the wire field ID.
            return entry.id == id;
        });
        if (field == std::end(text_fields_v2)) return false;
        auto& value = request.*field->member;
        // Wire values are nonempty, so a populated member marks a repeated ID.
        if (!value.empty()) return false;
        value.assign(reinterpret_cast<const char*>(input), length);
        input += length;
        remaining -= length;
    }
    return true;
}

} // namespace

// Check that the timestamp fits the replay journal and the receiver's freshness window.
bool fresh(std::uint64_t issued_at, std::int64_t now) {
    if (now <= 0 || issued_at == 0 || issued_at > max_issued_at) return false;
    const auto issued = static_cast<std::int64_t>(issued_at);
    return issued <= now ? now - issued <= max_age : issued - now <= future_skew;
}

// Serialize the request in the applicable wire version and append its authentication tag.
std::string encode(const Request& request, const Secret& secret) {
    if (!fixed_fields_valid(request)) throw std::invalid_argument("Invalid knock fields");
    std::array<std::uint8_t, max_body_bytes> body{};
    std::copy(request.server_id.begin(), request.server_id.end(), body.begin());
    body[action_offset] = grant_action;
    for (const auto& field : grant_fields) {
        write_big_endian(body.data() + field.offset, sizeof(std::uint16_t), request.*field.member);
    }
    write_big_endian(body.data() + issued_at_offset, issued_at_bytes, request.issued_at);
    std::copy(request.request_id.begin(), request.request_id.end(), body.data() + request_id_offset);

    std::size_t body_size = fixed_body_bytes;
    for (const auto& field : text_fields_v2) {
        const auto& value = request.*field.member;
        if (value.empty()) continue;
        if (value.size() > max_text_option_bytes ||
            text_field_header_bytes + value.size() > body.size() - body_size) {
            throw std::invalid_argument("Text options exceed the knock size limit");
        }
        body[body_size++] = field.id;
        body[body_size++] = static_cast<std::uint8_t>(value.size());
        std::memcpy(body.data() + body_size, value.data(), value.size());
        body_size += value.size();
    }

    // A fixed-body request uses v1 for compatibility with older receivers.
    std::string result(body_size == fixed_body_bytes ? prefix_v1 : prefix_v2);
    result += encode_base64url(body.data(), body_size);
    const auto tag = hmac_sha256(secret, result);
    result += '.';
    result += encode_base64url(tag.data(), tag.size());
    return result;
}

// Return a parsed request only when the wire format, tag, server ID, and timestamp pass validation.
std::optional<Request> decode(std::string_view token, const Secret& secret,
                              const ServerId& server, std::int64_t now) {
    // Check the datagram size before removing the optional LF.
    if (token.size() < min_token_chars || token.size() > max_knock_bytes) return std::nullopt;
    if (token.back() == '\n') token.remove_suffix(1);
    if (token.size() < min_token_chars) return std::nullopt;

    const auto prefix = token.substr(0, prefix_v1.size());
    const bool is_v2 = prefix == prefix_v2;
    if (prefix != prefix_v1 && !is_v2) return std::nullopt;
    const auto signed_size = token.size() - tag_chars - 1;
    if (token[signed_size] != '.') return std::nullopt;
    const auto signed_text = token.substr(0, signed_size);
    const auto encoded_body = signed_text.substr(prefix.size());
    const auto body_size = base64_decoded_size(encoded_body.size());
    const bool valid_body_size = is_v2 ? body_size > fixed_body_bytes && body_size <= max_body_bytes
                                      : body_size == fixed_body_bytes;
    if (!valid_body_size) return std::nullopt;

    // Verify the tag against the received bytes before decoding the body.
    const auto encoded_tag = token.substr(signed_size + 1);
    Tag tag{};
    if (!decode_base64url(encoded_tag, tag.data(), tag.size()) ||
        !tags_equal(tag, hmac_sha256(secret, signed_text))) return std::nullopt;

    std::array<std::uint8_t, max_body_bytes> body{};
    if (!decode_base64url(encoded_body, body.data(), body_size) || body[action_offset] != grant_action) {
        return std::nullopt;
    }
    Request request;
    std::copy_n(body.begin(), request.server_id.size(), request.server_id.begin());
    for (const auto& field : grant_fields) {
        const auto value = read_big_endian(body.data() + field.offset, sizeof(std::uint16_t));
        request.*field.member = static_cast<std::uint16_t>(value);
    }
    request.issued_at = read_big_endian(body.data() + issued_at_offset, issued_at_bytes);
    std::copy_n(body.data() + request_id_offset, request.request_id.size(), request.request_id.begin());

    // Decode checks freshness and server identity. The state layer records
    // request IDs and rejects replays before the receiver applies a grant.
    if (!fixed_fields_valid(request) || request.server_id != server || !fresh(request.issued_at, now)) {
        return std::nullopt;
    }
    if (!read_text_fields(request, body.data() + fixed_body_bytes, body_size - fixed_body_bytes)) {
        return std::nullopt;
    }
    return request;
}

// Format an ID in lowercase hexadecimal for the CLI and logs.
std::string hex_id(const Id& id) {
    std::string result;
    for (const auto byte : id) {
        result += hex_digits[byte >> 4];
        result += hex_digits[byte & 15];
    }
    return result;
}

// Convert complete pairs of lowercase hexadecimal digits to ID bytes.
std::optional<Id> parse_id(std::string_view text) {
    Id result{};
    if (text.size() != 2 * result.size()) return std::nullopt;
    for (std::size_t i = 0; i < result.size(); ++i) {
        const auto high = hex_digits.find(text[2 * i]);
        const auto low = hex_digits.find(text[2 * i + 1]);
        if (high == std::string_view::npos || low == std::string_view::npos) return std::nullopt;
        result[i] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return result;
}

// Fill a fresh ID directly from the cryptographic random source.
Id random_id() {
    Id result;
    random_bytes(result.data(), result.size());
    return result;
}

// Convert the system clock reading to the protocol's Unix-second representation.
std::int64_t utc_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}
} // namespace zeitgeist
