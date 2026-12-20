#pragma once
// Sharing module: authenticated key exchange, file-key wrapping and share links.
//
// Crypto building blocks (all OpenSSL 3 EVP, usable from both client and server):
//   - Ed25519 identity key per user: signs X25519 public keys, so a MITM cannot swap them.
//   - X25519 Diffie-Hellman: shared secret between sender and recipient.
//   - HKDF-SHA256: turns the shared secret into a 32-byte session key (domain separated by `info`).
//   - AES-256-GCM: wraps (encrypts) the per-note file key with the session key.
//
// Server side: register_share_routes() adds /keys and /shares routes to NoteServer.
// The server only stores public keys, wrapped (encrypted) file keys and SHA-256 hashes of share tokens.
//
// All byte strings in this API are raw binary held in std::string (not Base64) unless stated otherwise.
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace notes::server {
class NoteServer;
}

namespace notes::sharing {

// Placeholder kept for the smoke test.
const char* status() noexcept;

// ---- Sizes ------------------------------------------------------------------------------
inline constexpr std::size_t kSessionKeyBytes = 32;   // AES-256 key
inline constexpr std::size_t kGcmNonceBytes = 12;     // 96-bit GCM nonce (NIST SP 800-38D)
inline constexpr std::size_t kGcmTagBytes = 16;       // 128-bit GCM tag
inline constexpr std::size_t kX25519KeyBytes = 32;
inline constexpr std::size_t kEd25519KeyBytes = 32;   // both raw private seed and public key
inline constexpr std::size_t kEd25519SigBytes = 64;
inline constexpr std::size_t kMaxFileKeyBytes = 64;
inline constexpr std::int64_t kMaxShareTtlSeconds = 7 * 24 * 3600;  // 604800

// Signature context for a user's long-lived X25519 "exchange key" published with PUT /keys/identity.
inline constexpr const char kExchangeKeyContext[] = "secure-note-sharing/v1/exchange-key";

// ---- Utilities --------------------------------------------------------------------------
// Overwrites the buffer with OPENSSL_cleanse (cannot be optimised away), then empties it.
void secure_wipe(std::string& secret) noexcept;

// Raw 32-byte SHA-256 digest.
std::string sha256(std::string_view data);

// Human-comparable fingerprint of an identity key: hex SHA-256, grouped by 4 ("ab12 cd34 ...").
// Users compare it out-of-band (phone, in person) to detect a server that substitutes keys.
std::string identity_fingerprint(std::string_view identity_public_key);

// ---- Key pairs --------------------------------------------------------------------------
// Raw key pair. The private key is wiped when the object is destroyed.
struct KeyPair {
    std::string private_key;
    std::string public_key;

    KeyPair() = default;
    KeyPair(std::string priv, std::string pub) : private_key(std::move(priv)), public_key(std::move(pub)) {}
    KeyPair(const KeyPair&) = default;
    KeyPair(KeyPair&&) noexcept = default;
    KeyPair& operator=(const KeyPair&) = default;
    KeyPair& operator=(KeyPair&&) noexcept = default;
    ~KeyPair() { secure_wipe(private_key); }
};

// Long-term Ed25519 identity key (private part never leaves the client).
KeyPair generate_identity_keypair();
// X25519 key pair: ephemeral (one per share) or a signed "exchange pre-key" published by a recipient.
KeyPair generate_x25519_keypair();
// Rebuilds the public key from a raw private key (used for fixed test vectors).
KeyPair x25519_keypair_from_private(std::string_view private_key);
KeyPair identity_keypair_from_private(std::string_view private_key);

// ---- Ed25519 signatures -----------------------------------------------------------------
std::string ed25519_sign(std::string_view private_key, std::string_view message);
// Never throws: any malformed input simply fails verification.
bool ed25519_verify(std::string_view public_key, std::string_view message, std::string_view signature) noexcept;

// An X25519 public key together with the owner's Ed25519 signature over it.
struct SignedPublicKey {
    std::string public_key;  // X25519, 32 bytes
    std::string signature;   // Ed25519, 64 bytes
};

// Exact bytes that get signed: a fixed label, the context and the X25519 key.
// The context binds the key to one purpose (e.g. note id + usernames) so it cannot be replayed elsewhere.
std::string x25519_signing_message(std::string_view x25519_public_key, std::string_view context);
SignedPublicKey sign_x25519_public_key(const KeyPair& identity, std::string_view x25519_public_key,
                                       std::string_view context);
bool verify_x25519_public_key(std::string_view identity_public_key, const SignedPublicKey& signed_key,
                              std::string_view context) noexcept;

// ---- Key agreement and derivation -------------------------------------------------------
// Raw X25519 output. Throws std::invalid_argument on bad sizes and std::runtime_error when the
// result is all zero (small-order peer key) or OpenSSL fails.
std::string x25519_shared_secret(std::string_view private_key, std::string_view peer_public_key);

// RFC 5869 HKDF with SHA-256 (EVP_KDF "HKDF").
std::string hkdf_sha256(std::string_view input_key, std::string_view salt, std::string_view info,
                        std::size_t length);

// session_key = HKDF-SHA256(ikm = shared secret,
//                           salt = both X25519 public keys in sorted order (same on both sides),
//                           info = "secure-note-sharing/v1/session-key|" + context)
std::string derive_session_key(std::string_view shared_secret, std::string_view public_key_a,
                               std::string_view public_key_b, std::string_view context);

// Authenticated DH, one side: verify the peer's signature FIRST, then X25519 + HKDF.
// Returns nullopt when the signature is invalid or the peer key is unusable.
std::optional<std::string> authenticated_session_key(const KeyPair& my_x25519, std::string_view peer_identity_public_key,
                                                     const SignedPublicKey& peer_x25519, std::string_view context);

// Both sides of an exchange computed locally (Lab01 derive_exchange pattern), for tests and demos.
struct ExchangeResult {
    std::optional<std::string> alice_session_key;
    std::optional<std::string> bob_session_key;

    ExchangeResult() = default;
    ExchangeResult(const ExchangeResult&) = default;
    ExchangeResult(ExchangeResult&&) noexcept = default;
    ExchangeResult& operator=(const ExchangeResult&) = default;
    ExchangeResult& operator=(ExchangeResult&&) noexcept = default;
    ~ExchangeResult();  // wipes both session keys
};
ExchangeResult derive_exchange(const KeyPair& alice_identity, const KeyPair& alice_x25519, const KeyPair& bob_identity,
                               const KeyPair& bob_x25519, std::string_view context);
// Fresh random identities and ephemeral keys for both parties.
ExchangeResult run_exchange(std::string_view context);

// ---- File-key wrapping (AES-256-GCM) ----------------------------------------------------
struct WrappedKey {
    std::string nonce;       // 12 random bytes
    std::string ciphertext;  // same length as the file key
    std::string tag;         // 16 bytes

    // {"alg":"AES-256-GCM","nonce":b64,"ciphertext":b64,"tag":b64}
    std::string to_json() const;
    static std::optional<WrappedKey> from_json(std::string_view json_text);
};

// Encrypts file_key under session_key. `aad` is authenticated but not encrypted (bind it to note/users).
WrappedKey wrap_file_key(std::string_view session_key, std::string_view file_key, std::string_view aad);
// Returns nullopt if the key, nonce, ciphertext, tag or AAD do not match (GCM authentication failure).
std::optional<std::string> unwrap_file_key(std::string_view session_key, const WrappedKey& wrapped,
                                           std::string_view aad);

// ---- Share envelope: everything the recipient needs, safe to give to the server ---------
// Canonical context string used for signatures, HKDF info and AAD.
std::string share_context(std::string_view note_id, std::string_view sender_username,
                          std::string_view recipient_username);

// Sender side: verifies the recipient's signed exchange key (context kExchangeKeyContext), creates an ephemeral X25519 key,
// signs it, derives the session key and wraps file_key. Returns the JSON envelope for POST /shares.
// Throws std::invalid_argument if the recipient's exchange key signature is invalid.
std::string seal_file_key(const KeyPair& sender_identity, std::string_view recipient_identity_public_key,
                          const SignedPublicKey& recipient_exchange_key, std::string_view file_key,
                          std::string_view context);
// Recipient side: verifies the sender's signature, derives the session key and unwraps the file key.
std::optional<std::string> open_file_key(const KeyPair& recipient_exchange_key,
                                         std::string_view sender_identity_public_key, std::string_view envelope_json,
                                         std::string_view context);

// ---- HTTP routes ------------------------------------------------------------------------
// Creates the user_keys/shares tables and registers:
//   PUT /keys/identity, GET /keys/:username, POST /shares, GET /shares/:token, DELETE /shares/:token
void register_share_routes(notes::server::NoteServer& app);

}  // namespace notes::sharing
