#pragma once
// Encoding and randomness helpers shared by the server modules.
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace notes::server::enc {

// Standard Base64 (RFC 4648 section 4) with '=' padding. Used for ciphertext in JSON.
std::string base64_encode(std::string_view data);
// Strict decoder: rejects characters outside the alphabet and malformed padding.
std::optional<std::string> base64_decode(std::string_view text);

// URL-safe Base64 without padding (RFC 4648 section 5). Used by JWT.
std::string base64url_encode(std::string_view data);
std::optional<std::string> base64url_decode(std::string_view text);

std::string hex_encode(std::string_view data);
std::optional<std::string> hex_decode(std::string_view text);

// Cryptographically secure random bytes from OpenSSL RAND_bytes. Throws on failure.
std::string random_bytes(std::size_t count);

// Comparison whose running time does not depend on where the inputs differ.
bool constant_time_equal(std::string_view a, std::string_view b);

}  // namespace notes::server::enc
