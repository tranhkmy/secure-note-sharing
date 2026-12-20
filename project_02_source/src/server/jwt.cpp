#include "notes/server/jwt.hpp"

#include "notes/server/encoding.hpp"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <stdexcept>

namespace notes::server {
namespace {
constexpr std::int64_t kClockSkew = 60;  // seconds of tolerance for "iat" in the future
constexpr std::size_t kMaxTokenLength = 4096;
using json = nlohmann::json;
}  // namespace

const char* to_string(JwtError error) {
    switch (error) {
        case JwtError::None: return "ok";
        case JwtError::Malformed: return "malformed token";
        case JwtError::BadAlgorithm: return "unsupported algorithm";
        case JwtError::BadSignature: return "invalid signature";
        case JwtError::Expired: return "token expired";
        case JwtError::BadClaims: return "invalid claims";
    }
    return "unknown";
}

JwtManager::JwtManager(std::string secret, std::int64_t ttl_seconds, std::string issuer)
    : secret_(std::move(secret)), ttl_(ttl_seconds), issuer_(std::move(issuer)) {
    if (secret_.size() < kMinSecretBytes) throw std::invalid_argument("JWT secret must be at least 32 bytes");
    if (ttl_ <= 0) throw std::invalid_argument("JWT ttl must be positive");
}

std::string JwtManager::sign(std::string_view signing_input) const {
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;
    if (HMAC(EVP_sha256(), secret_.data(), static_cast<int>(secret_.size()),
             reinterpret_cast<const unsigned char*>(signing_input.data()), signing_input.size(), mac,
             &mac_len) == nullptr) {
        throw std::runtime_error("HMAC failed");
    }
    return std::string(reinterpret_cast<char*>(mac), mac_len);
}

std::string JwtManager::issue(std::int64_t user_id, const std::string& username, std::int64_t now) const {
    const json header = {{"alg", "HS256"}, {"typ", "JWT"}};
    const json payload = {{"iss", issuer_},
                          {"sub", std::to_string(user_id)},
                          {"name", username},
                          {"iat", now},
                          {"exp", now + ttl_},
                          {"jti", enc::hex_encode(enc::random_bytes(16))}};
    std::string input = enc::base64url_encode(header.dump()) + "." + enc::base64url_encode(payload.dump());
    const std::string signature = sign(input);
    return input + "." + enc::base64url_encode(signature);
}

JwtResult JwtManager::verify(std::string_view token, std::int64_t now) const {
    JwtResult result;
    if (token.empty() || token.size() > kMaxTokenLength) return result;
    const std::size_t dot1 = token.find('.');
    if (dot1 == std::string_view::npos) return result;
    const std::size_t dot2 = token.find('.', dot1 + 1);
    if (dot2 == std::string_view::npos || token.find('.', dot2 + 1) != std::string_view::npos) return result;

    const auto header_raw = enc::base64url_decode(token.substr(0, dot1));
    const auto payload_raw = enc::base64url_decode(token.substr(dot1 + 1, dot2 - dot1 - 1));
    const auto signature = enc::base64url_decode(token.substr(dot2 + 1));
    if (!header_raw || !payload_raw || !signature) return result;

    // 1. Header: the algorithm is fixed by the server, never chosen by the token ("alg":"none" is rejected).
    const json header = json::parse(*header_raw, nullptr, false);
    if (header.is_discarded() || !header.is_object()) return result;
    const auto alg = header.find("alg");
    if (alg == header.end() || !alg->is_string() || alg->get<std::string>() != "HS256") {
        result.error = JwtError::BadAlgorithm;
        return result;
    }

    // 2. Signature, compared in constant time, before trusting anything in the payload.
    if (!enc::constant_time_equal(sign(token.substr(0, dot2)), *signature)) {
        result.error = JwtError::BadSignature;
        return result;
    }

    // 3. Claims.
    const json payload = json::parse(*payload_raw, nullptr, false);
    result.error = JwtError::BadClaims;
    if (payload.is_discarded() || !payload.is_object()) return result;
    try {
        if (payload.at("iss").get<std::string>() != issuer_) return result;
        const std::string sub = payload.at("sub").get<std::string>();
        std::size_t used = 0;
        const long long uid = std::stoll(sub, &used);
        if (used != sub.size() || uid <= 0) return result;
        result.claims.user_id = uid;
        result.claims.username = payload.at("name").get<std::string>();
        result.claims.issued_at = payload.at("iat").get<std::int64_t>();
        result.claims.expires_at = payload.at("exp").get<std::int64_t>();
        result.claims.token_id = payload.value("jti", std::string());
    } catch (const std::exception&) {
        return result;
    }
    if (result.claims.issued_at > now + kClockSkew || result.claims.expires_at <= result.claims.issued_at) {
        return result;
    }
    if (now >= result.claims.expires_at) {
        result.error = JwtError::Expired;
        return result;
    }
    result.error = JwtError::None;
    return result;
}

}  // namespace notes::server
