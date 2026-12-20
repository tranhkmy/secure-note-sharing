#pragma once
// Password hashing: PBKDF2-HMAC-SHA256 with a per-user random salt and a server-side pepper.
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace notes::server {

struct PasswordRecord {
    std::uint32_t iterations = 0;
    std::string salt;  // raw bytes
    std::string hash;  // raw bytes

    // Stored form: "pbkdf2-sha256$<iterations>$<salt b64>$<hash b64>".
    std::string encode() const;
    static std::optional<PasswordRecord> decode(std::string_view text);
};

class PasswordHasher {
public:
    static constexpr std::uint32_t kDefaultIterations = 600000;  // OWASP 2023+ for PBKDF2-SHA256
    static constexpr std::size_t kSaltBytes = 16;
    static constexpr std::size_t kHashBytes = 32;

    // pepper: secret kept outside the database (env NOTES_PEPPER or data/secrets/pepper).
    explicit PasswordHasher(std::string pepper, std::uint32_t iterations = kDefaultIterations);

    PasswordRecord hash(std::string_view password) const;
    bool verify(std::string_view password, const PasswordRecord& record) const;
    // True when the record uses fewer iterations than the current setting and should be re-hashed.
    bool needs_rehash(const PasswordRecord& record) const;
    // Spend the same time as a real verification; used when the username does not exist.
    void dummy_verify(std::string_view password) const;

    std::uint32_t iterations() const { return iterations_; }

private:
    std::string derive(std::string_view password, std::string_view salt, std::uint32_t iterations) const;

    std::string pepper_;
    std::uint32_t iterations_;
};

}  // namespace notes::server
