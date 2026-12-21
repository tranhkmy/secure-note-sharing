#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <openssl/evp.h>

namespace notes::server { class NoteServer; }
namespace notes::sharing {

using Bytes = std::vector<std::uint8_t>;
constexpr std::int64_t max_ttl_seconds = 30 * 24 * 60 * 60;
const char* status() noexcept;

// Move-only X25519 key pair. Keep the private key on the client, in memory.
// Generate a fresh recipient pair for each sharing operation.
using KeyPair = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
KeyPair generate_keypair();
std::optional<Bytes> public_key(const KeyPair& key);
std::optional<Bytes> derive_session_key(const KeyPair& local, const Bytes& peer_public,
                                       const Bytes& context);
// Caller must wipe any returned secret with crypto::secure_zero after use.

struct ShareContext {
    std::string note_id;
    std::int64_t owner_id;
    std::int64_t recipient_id;
};

struct Envelope {
    Bytes sender_public;
    Bytes recipient_public;
    Bytes nonce;
    Bytes ciphertext; // wrapped 32-byte AES file key, never plaintext
    Bytes tag;
};

// Recipient public key must be verified via an authenticated out-of-band channel.
// A fresh sender key pair is generated and destroyed per call.
std::optional<Envelope> wrap_file_key(const Bytes& file_key, const Bytes& recipient_public,
                                      const ShareContext& context);
// expected_sender_public must be verified out of band (sent with the share link).
std::optional<Bytes> unwrap_file_key(const Envelope& envelope, const KeyPair& recipient,
                                      const Bytes& expected_sender_public, const ShareContext& context);
std::string envelope_json(const Envelope& envelope);
std::optional<Envelope> parse_envelope(const std::string& json);

// Client helpers for Khang's CLI; uses Phuc's existing local key store and AES API.
struct SharePayload {
    std::string json_body;
    std::string sender_public_b64; // communicate alongside URL via authenticated channel
};
std::optional<SharePayload> prepare_share_payload(const ShareContext& context,
                                                  const std::string& recipient_public_b64,
                                                  const std::string& keystore_path,
                                                  std::int64_t ttl_seconds);
std::optional<Bytes> decrypt_shared_note(const std::string& response_json,
                                         const KeyPair& recipient,
                                         const std::string& expected_sender_public_b64,
                                         const ShareContext& expected_context);

// Register persistent /shares endpoints on the existing authenticated server.
void register_share_routes(server::NoteServer& app);
}
