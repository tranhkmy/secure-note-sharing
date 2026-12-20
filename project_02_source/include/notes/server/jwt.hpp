#pragma once
// JSON Web Token (RFC 7519) signed with HMAC-SHA256 (HS256). Only HS256 is accepted.
#include <cstdint>
#include <string>
#include <string_view>

namespace notes::server {

struct JwtClaims {
    std::int64_t user_id = 0;  // "sub"
    std::string username;      // "name"
    std::int64_t issued_at = 0;   // "iat", seconds since epoch
    std::int64_t expires_at = 0;  // "exp", seconds since epoch
    std::string token_id;         // "jti"
};

enum class JwtError { None, Malformed, BadAlgorithm, BadSignature, Expired, BadClaims };

const char* to_string(JwtError error);

struct JwtResult {
    JwtError error = JwtError::Malformed;
    JwtClaims claims;
    bool ok() const { return error == JwtError::None; }
};

class JwtManager {
public:
    static constexpr std::size_t kMinSecretBytes = 32;

    // Throws std::invalid_argument if the secret is shorter than kMinSecretBytes or ttl <= 0.
    JwtManager(std::string secret, std::int64_t ttl_seconds, std::string issuer = "secure-note-server");

    std::string issue(std::int64_t user_id, const std::string& username, std::int64_t now) const;
    JwtResult verify(std::string_view token, std::int64_t now) const;

    std::int64_t ttl_seconds() const { return ttl_; }

private:
    std::string sign(std::string_view signing_input) const;

    std::string secret_;
    std::int64_t ttl_;
    std::string issuer_;
};

}  // namespace notes::server
