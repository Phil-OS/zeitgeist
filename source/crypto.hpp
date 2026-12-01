#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace zeitgeist {
using Secret = std::array<std::uint8_t, 32>;
using Tag = std::array<std::uint8_t, 32>;

// Compute a 32-byte HMAC-SHA-256 tag for the message with the shared secret.
Tag hmac_sha256(const Secret& secret, std::string_view message);
// Compare tags in constant time.
bool tags_equal(const Tag& left, const Tag& right);
// Fill the output buffer with cryptographically secure random bytes.
void random_bytes(std::uint8_t* output, std::size_t size);
}
