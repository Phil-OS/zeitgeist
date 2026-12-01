#pragma once

#include "crypto.hpp"

#include <optional>
#include <string>

namespace zeitgeist {
using Id = std::array<std::uint8_t, 16>;
using ServerId = Id;
using RequestId = Id;

constexpr std::uint16_t default_duration = 30;
constexpr std::uint16_t max_duration = 3600;
constexpr std::int64_t max_age = 60;
constexpr std::int64_t future_skew = 5;
constexpr std::size_t max_knock_bytes = 511; // Includes the optional trailing LF.
constexpr std::size_t max_text_option_bytes = 255;

struct Request {
    ServerId server_id{};
    RequestId request_id{};
    std::uint16_t port = 0;
    std::uint16_t duration = default_duration;
    std::uint64_t issued_at = 0;
    std::string command{};
};

// Serialize and authenticate a request for transport without a trailing newline.
std::string encode(const Request& request, const Secret& secret);
// Authenticate and parse a request, checking the server ID and timestamp.
std::optional<Request> decode(std::string_view token, const Secret& secret,
                              const ServerId& server, std::int64_t now);
// Check the request timestamp against the allowed age and future skew.
bool fresh(std::uint64_t issued_at, std::int64_t now);
// Render a 16-byte ID as 32 lowercase hexadecimal characters.
std::string hex_id(const Id& id);
// Parse an ID in its exact lowercase hexadecimal representation.
std::optional<Id> parse_id(std::string_view text);
// Generate an ID using the platform cryptographic random source.
Id random_id();
// Read the current wall clock in whole seconds since the Unix epoch.
std::int64_t utc_seconds();
}
