#include "notes/server/password.hpp"

#include "notes/server/encoding.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <stdexcept>
#include <vector>

namespace notes::server {
namespace {
constexpr std::string_view kScheme = "pbkdf2-sha256";
constexpr std::uint32_t kMinIterations = 1000;     // lower bound accepted when decoding / for tests
constexpr std::uint32_t kMaxIterations = 10000000; // guards against a corrupted record causing a DoS

std::vector<std::string_view> split(std::string_view text, char sep) {
    std::vector<std::string_view> parts;
    std::size_t start = 0;
    while (true) {
        const std::size_t pos = text.find(sep, start);
        if (pos == std::string_view::npos) {
            parts.push_back(text.substr(start));
            return parts;
        }
        parts.push_back(text.substr(start, pos - start));
        start = pos + 1;
    }
}
}  // namespace

std::string PasswordRecord::encode() const {
    return std::string(kScheme) + "$" + std::to_string(iterations) + "$" + enc::base64_encode(salt) + "$" +
           enc::base64_encode(hash);
}

std::optional<PasswordRecord> PasswordRecord::decode(std::string_view text) {
    const auto parts = split(text, '$');
    if (parts.size() != 4 || parts[0] != kScheme) return std::nullopt;
    if (parts[1].empty() || parts[1].size() > 9) return std::nullopt;
    std::uint32_t iterations = 0;
    for (char c : parts[1]) {
        if (c < '0' || c > '9') return std::nullopt;
        iterations = iterations * 10 + static_cast<std::uint32_t>(c - '0');
    }
    if (iterations < kMinIterations || iterations > kMaxIterations) return std::nullopt;
    auto salt = enc::base64_decode(parts[2]);
    auto hash = enc::base64_decode(parts[3]);
    if (!salt || !hash || salt->size() < 16 || hash->size() != PasswordHasher::kHashBytes) return std::nullopt;
    return PasswordRecord{iterations, std::move(*salt), std::move(*hash)};
}

PasswordHasher::PasswordHasher(std::string pepper, std::uint32_t iterations)
    : pepper_(std::move(pepper)), iterations_(iterations) {
    if (iterations_ < kMinIterations || iterations_ > kMaxIterations) {
        throw std::invalid_argument("PBKDF2 iteration count out of range");
    }
}

std::string PasswordHasher::derive(std::string_view password, std::string_view salt,
                                   std::uint32_t iterations) const {
    // Pepper step: input = HMAC-SHA256(pepper, password). A stolen database alone is not enough
    // to brute-force passwords because the pepper is stored outside it.
    std::string input(password);
    if (!pepper_.empty()) {
        unsigned char mac[EVP_MAX_MD_SIZE];
        unsigned int mac_len = 0;
        if (HMAC(EVP_sha256(), pepper_.data(), static_cast<int>(pepper_.size()),
                 reinterpret_cast<const unsigned char*>(password.data()), password.size(), mac, &mac_len) == nullptr) {
            throw std::runtime_error("HMAC failed");
        }
        input.assign(reinterpret_cast<char*>(mac), mac_len);
    }
    std::string out(kHashBytes, '\0');
    if (PKCS5_PBKDF2_HMAC(input.data(), static_cast<int>(input.size()),
                          reinterpret_cast<const unsigned char*>(salt.data()), static_cast<int>(salt.size()),
                          static_cast<int>(iterations), EVP_sha256(), static_cast<int>(out.size()),
                          reinterpret_cast<unsigned char*>(&out[0])) != 1) {
        throw std::runtime_error("PBKDF2 failed");
    }
    OPENSSL_cleanse(&input[0], input.size());
    return out;
}

PasswordRecord PasswordHasher::hash(std::string_view password) const {
    PasswordRecord record;
    record.iterations = iterations_;
    record.salt = enc::random_bytes(kSaltBytes);
    record.hash = derive(password, record.salt, iterations_);
    return record;
}

bool PasswordHasher::verify(std::string_view password, const PasswordRecord& record) const {
    const std::string candidate = derive(password, record.salt, record.iterations);
    return enc::constant_time_equal(candidate, record.hash);
}

bool PasswordHasher::needs_rehash(const PasswordRecord& record) const { return record.iterations < iterations_; }

void PasswordHasher::dummy_verify(std::string_view password) const {
    static const std::string salt(kSaltBytes, '\x5a');
    (void)derive(password, salt, iterations_);
}

}  // namespace notes::server
