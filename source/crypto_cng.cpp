#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#include "crypto.hpp"

#include <limits>
#include <stdexcept>

namespace zeitgeist {
namespace {
// Raise an exception when a CNG operation returns a failing status.
void require(NTSTATUS status) {
    if (status < 0) throw std::runtime_error("Windows CNG failed");
}

struct Algorithm {
    BCRYPT_ALG_HANDLE handle = nullptr;
    // Open the SHA-256 provider configured for keyed hashing.
    Algorithm() {
        require(BCryptOpenAlgorithmProvider(&handle, BCRYPT_SHA256_ALGORITHM, nullptr,
                                             BCRYPT_ALG_HANDLE_HMAC_FLAG));
    }
    // Release the provider handle when the shared algorithm object is destroyed.
    ~Algorithm() { BCryptCloseAlgorithmProvider(handle, 0); }
};

struct Hash {
    BCRYPT_HASH_HANDLE handle = nullptr;
    // Release the per-message hash handle, including when hashing fails.
    ~Hash() { if (handle != nullptr) BCryptDestroyHash(handle); }
};
}

// Compute the HMAC-SHA-256 tag with CNG and wipe the temporary writable key copy.
Tag hmac_sha256(const Secret& secret, std::string_view message) {
    if (message.size() > std::numeric_limits<ULONG>::max()) throw std::length_error("HMAC input too long");
    static const Algorithm algorithm;
    Hash hash;
    auto key = secret; // CNG's input pointer is non-const.
    const auto status = BCryptCreateHash(algorithm.handle, &hash.handle, nullptr, 0,
                                         key.data(), static_cast<ULONG>(key.size()), 0);
    SecureZeroMemory(key.data(), key.size());
    require(status);
    require(BCryptHashData(hash.handle, reinterpret_cast<PUCHAR>(const_cast<char*>(message.data())),
                           static_cast<ULONG>(message.size()), 0));
    Tag tag{};
    require(BCryptFinishHash(hash.handle, tag.data(), static_cast<ULONG>(tag.size()), 0));
    return tag;
}

// Compare every tag byte without exiting at the first difference.
bool tags_equal(const Tag& left, const Tag& right) {
    const volatile std::uint8_t* a = left.data();
    const volatile std::uint8_t* b = right.data();
    std::uint8_t difference = 0;
    for (std::size_t i = 0; i < left.size(); ++i) difference |= a[i] ^ b[i];
    return difference == 0;
}

// Fill the caller's buffer using the system-preferred cryptographic random generator.
void random_bytes(std::uint8_t* output, std::size_t size) {
    if (size > std::numeric_limits<ULONG>::max()) throw std::length_error("Random request too long");
    require(BCryptGenRandom(nullptr, output, static_cast<ULONG>(size), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}
}
