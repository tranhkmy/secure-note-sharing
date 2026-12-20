#include "notes/sharing.hpp"

#include "notes/server/app.hpp"
#include "notes/server/encoding.hpp"
#include "notes/server/storage.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <sqlite3.h>

#include <algorithm>
#include <cctype>
#include <climits>
#include <limits>
#include <memory>
#include <stdexcept>

namespace notes::sharing {
namespace {
using json = nlohmann::json;
namespace enc = notes::server::enc;
using notes::server::send_error;
using notes::server::send_json;
using notes::server::unix_now;

// Domain-separation labels: every derived value is bound to its purpose and protocol version.
constexpr const char kSignLabel[] = "secure-note-sharing/v1/x25519-signature|";
constexpr const char kSessionInfoLabel[] = "secure-note-sharing/v1/session-key|";
constexpr const char kWrapAadLabel[] = "secure-note-sharing/v1/file-key|";
constexpr const char kWrapAlg[] = "AES-256-GCM";
constexpr const char kEnvelopeScheme[] = "X25519+Ed25519/HKDF-SHA256/AES-256-GCM";
constexpr std::size_t kMaxWrappedKeyJson = 8 * 1024;
constexpr std::int64_t kMaxViewsLimit = 1000000;

// ---- OpenSSL RAII ------------------------------------------------------------------------
struct PkeyFree {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct PkeyCtxFree {
    void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};
struct MdCtxFree {
    void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
};
struct CipherCtxFree {
    void operator()(EVP_CIPHER_CTX* p) const noexcept { EVP_CIPHER_CTX_free(p); }
};
struct KdfFree {
    void operator()(EVP_KDF* p) const noexcept { EVP_KDF_free(p); }
};
struct KdfCtxFree {
    void operator()(EVP_KDF_CTX* p) const noexcept { EVP_KDF_CTX_free(p); }
};
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyFree>;
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxFree>;
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, MdCtxFree>;
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, CipherCtxFree>;
using KdfPtr = std::unique_ptr<EVP_KDF, KdfFree>;
using KdfCtxPtr = std::unique_ptr<EVP_KDF_CTX, KdfCtxFree>;

// Wipes a secret buffer when leaving scope, also on exceptions.
class WipeGuard {
public:
    explicit WipeGuard(std::string& secret) : secret_(secret) {}
    ~WipeGuard() { secure_wipe(secret_); }
    WipeGuard(const WipeGuard&) = delete;
    WipeGuard& operator=(const WipeGuard&) = delete;

private:
    std::string& secret_;
};

[[noreturn]] void openssl_fail(const std::string& what) {
    char buf[256] = {0};
    const unsigned long code = ERR_get_error();
    if (code != 0) ERR_error_string_n(code, buf, sizeof(buf));
    ERR_clear_error();
    throw std::runtime_error("openssl: " + what + (code != 0 ? std::string(" (") + buf + ")" : std::string()));
}

void require_size(std::string_view value, std::size_t expected, const char* what) {
    if (value.size() != expected) {
        throw std::invalid_argument(std::string(what) + " must be " + std::to_string(expected) + " bytes");
    }
}

const unsigned char* u8(std::string_view s) { return reinterpret_cast<const unsigned char*>(s.data()); }
unsigned char* u8(std::string& s) { return reinterpret_cast<unsigned char*>(s.data()); }

int checked_int(std::size_t n, const char* what) {
    if (n > static_cast<std::size_t>(INT_MAX)) throw std::invalid_argument(std::string(what) + " too large");
    return static_cast<int>(n);
}

// Exports the raw private/public key bytes of an OpenSSL key object.
KeyPair export_keypair(EVP_PKEY* pkey) {
    std::size_t priv_len = 0;
    std::size_t pub_len = 0;
    if (EVP_PKEY_get_raw_private_key(pkey, nullptr, &priv_len) != 1 ||
        EVP_PKEY_get_raw_public_key(pkey, nullptr, &pub_len) != 1) {
        openssl_fail("cannot query raw key sizes");
    }
    KeyPair kp(std::string(priv_len, '\0'), std::string(pub_len, '\0'));
    if (EVP_PKEY_get_raw_private_key(pkey, u8(kp.private_key), &priv_len) != 1 ||
        EVP_PKEY_get_raw_public_key(pkey, u8(kp.public_key), &pub_len) != 1) {
        openssl_fail("cannot export raw key");
    }
    return kp;
}

KeyPair generate_raw_keypair(int type) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(type, nullptr));
    if (!ctx) openssl_fail("EVP_PKEY_CTX_new_id");
    if (EVP_PKEY_keygen_init(ctx.get()) <= 0) openssl_fail("EVP_PKEY_keygen_init");
    EVP_PKEY* raw = nullptr;
    // Private key comes from OpenSSL's CSPRNG (DRBG seeded by the OS), not a home-made PRNG.
    if (EVP_PKEY_keygen(ctx.get(), &raw) <= 0) openssl_fail("EVP_PKEY_keygen");
    PkeyPtr pkey(raw);
    return export_keypair(pkey.get());
}

KeyPair keypair_from_private(int type, std::string_view private_key) {
    PkeyPtr pkey(EVP_PKEY_new_raw_private_key(type, nullptr, u8(private_key), private_key.size()));
    if (!pkey) openssl_fail("EVP_PKEY_new_raw_private_key");
    return export_keypair(pkey.get());
}

std::string lower_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string wrap_aad(std::string_view context) { return std::string(kWrapAadLabel) + std::string(context); }

json wrapped_to_object(const WrappedKey& w) {
    return {{"alg", kWrapAlg},
            {"nonce", enc::base64_encode(w.nonce)},
            {"ciphertext", enc::base64_encode(w.ciphertext)},
            {"tag", enc::base64_encode(w.tag)}};
}

std::optional<std::string> b64_field(const json& obj, const char* key) {
    const auto it = obj.find(key);
    if (it == obj.end() || !it->is_string()) return std::nullopt;
    return enc::base64_decode(it->get<std::string>());
}

std::optional<WrappedKey> wrapped_from_object(const json& obj) {
    if (!obj.is_object()) return std::nullopt;
    const auto alg = obj.find("alg");
    if (alg == obj.end() || !alg->is_string() || alg->get<std::string>() != kWrapAlg) return std::nullopt;
    auto nonce = b64_field(obj, "nonce");
    auto ciphertext = b64_field(obj, "ciphertext");
    auto tag = b64_field(obj, "tag");
    if (!nonce || !ciphertext || !tag) return std::nullopt;
    if (nonce->size() != kGcmNonceBytes || tag->size() != kGcmTagBytes || ciphertext->empty() ||
        ciphertext->size() > kMaxFileKeyBytes) {
        return std::nullopt;
    }
    return WrappedKey{std::move(*nonce), std::move(*ciphertext), std::move(*tag)};
}

}  // namespace

// =========================================================================================
// Utilities
// =========================================================================================
const char* status() noexcept { return "sharing: X25519 + Ed25519, HKDF-SHA256, AES-256-GCM key wrapping"; }

void secure_wipe(std::string& secret) noexcept {
    if (!secret.empty()) OPENSSL_cleanse(secret.data(), secret.size());
    secret.clear();
}

std::string sha256(std::string_view data) {
    std::string digest(EVP_MAX_MD_SIZE, '\0');
    unsigned int len = 0;
    if (EVP_Digest(data.data(), data.size(), u8(digest), &len, EVP_sha256(), nullptr) != 1) openssl_fail("EVP_Digest");
    digest.resize(len);
    return digest;
}

std::string identity_fingerprint(std::string_view identity_public_key) {
    const std::string hex = enc::hex_encode(sha256(identity_public_key));
    std::string out;
    for (std::size_t i = 0; i < hex.size(); i += 4) {
        if (!out.empty()) out += ' ';
        out += hex.substr(i, 4);
    }
    return out;
}

// =========================================================================================
// Keys and signatures
// =========================================================================================
KeyPair generate_identity_keypair() { return generate_raw_keypair(EVP_PKEY_ED25519); }
KeyPair generate_x25519_keypair() { return generate_raw_keypair(EVP_PKEY_X25519); }

KeyPair x25519_keypair_from_private(std::string_view private_key) {
    require_size(private_key, kX25519KeyBytes, "x25519 private key");
    return keypair_from_private(EVP_PKEY_X25519, private_key);
}

KeyPair identity_keypair_from_private(std::string_view private_key) {
    require_size(private_key, kEd25519KeyBytes, "ed25519 private key");
    return keypair_from_private(EVP_PKEY_ED25519, private_key);
}

std::string ed25519_sign(std::string_view private_key, std::string_view message) {
    require_size(private_key, kEd25519KeyBytes, "ed25519_sign: private key");
    PkeyPtr pkey(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, u8(private_key), private_key.size()));
    if (!pkey) openssl_fail("EVP_PKEY_new_raw_private_key");
    MdCtxPtr md(EVP_MD_CTX_new());
    if (!md) openssl_fail("EVP_MD_CTX_new");
    // Ed25519 is "pure": no separate digest, so the md argument is NULL and one-shot DigestSign is used.
    if (EVP_DigestSignInit(md.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) openssl_fail("EVP_DigestSignInit");
    std::string sig(kEd25519SigBytes, '\0');
    std::size_t sig_len = sig.size();
    if (EVP_DigestSign(md.get(), u8(sig), &sig_len, u8(message), message.size()) != 1 || sig_len != kEd25519SigBytes) {
        openssl_fail("EVP_DigestSign");
    }
    return sig;
}

bool ed25519_verify(std::string_view public_key, std::string_view message, std::string_view signature) noexcept {
    if (public_key.size() != kEd25519KeyBytes || signature.size() != kEd25519SigBytes) return false;
    PkeyPtr pkey(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, u8(public_key), public_key.size()));
    MdCtxPtr md(EVP_MD_CTX_new());
    bool ok = false;
    if (pkey && md && EVP_DigestVerifyInit(md.get(), nullptr, nullptr, nullptr, pkey.get()) == 1) {
        ok = EVP_DigestVerify(md.get(), u8(signature), signature.size(), u8(message), message.size()) == 1;
    }
    ERR_clear_error();  // a failed verification leaves entries in the OpenSSL error queue
    return ok;
}

std::string x25519_signing_message(std::string_view x25519_public_key, std::string_view context) {
    // label | len(context) | context | public key  (length prefix: no ambiguity between fields)
    std::string msg(kSignLabel);
    msg += std::to_string(context.size());
    msg += '|';
    msg += context;
    msg += '|';
    msg += x25519_public_key;
    return msg;
}

SignedPublicKey sign_x25519_public_key(const KeyPair& identity, std::string_view x25519_public_key,
                                       std::string_view context) {
    require_size(x25519_public_key, kX25519KeyBytes, "sign_x25519_public_key: public key");
    return SignedPublicKey{std::string(x25519_public_key),
                           ed25519_sign(identity.private_key, x25519_signing_message(x25519_public_key, context))};
}

bool verify_x25519_public_key(std::string_view identity_public_key, const SignedPublicKey& signed_key,
                              std::string_view context) noexcept {
    if (signed_key.public_key.size() != kX25519KeyBytes) return false;
    try {
        return ed25519_verify(identity_public_key, x25519_signing_message(signed_key.public_key, context),
                              signed_key.signature);
    } catch (const std::exception&) {  // e.g. std::bad_alloc while building the message
        return false;
    }
}

// =========================================================================================
// Key agreement and derivation
// =========================================================================================
std::string x25519_shared_secret(std::string_view private_key, std::string_view peer_public_key) {
    require_size(private_key, kX25519KeyBytes, "x25519_shared_secret: private key");
    require_size(peer_public_key, kX25519KeyBytes, "x25519_shared_secret: peer public key");
    PkeyPtr priv(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, u8(private_key), private_key.size()));
    PkeyPtr peer(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, u8(peer_public_key), peer_public_key.size()));
    if (!priv || !peer) openssl_fail("cannot load X25519 keys");
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new(priv.get(), nullptr));
    if (!ctx) openssl_fail("EVP_PKEY_CTX_new");
    if (EVP_PKEY_derive_init(ctx.get()) <= 0) openssl_fail("EVP_PKEY_derive_init");
    if (EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) <= 0) openssl_fail("EVP_PKEY_derive_set_peer");
    std::string secret(kX25519KeyBytes, '\0');
    std::size_t len = secret.size();
    if (EVP_PKEY_derive(ctx.get(), u8(secret), &len) <= 0 || len != kX25519KeyBytes) {
        secure_wipe(secret);
        openssl_fail("X25519 derivation failed (invalid or small-order peer key)");
    }
    // RFC 7748 section 6.1: reject an all-zero result (peer sent a small-order point).
    // OR-accumulate so the check takes the same time whatever the bytes are.
    unsigned char acc = 0;
    for (char c : secret) acc = static_cast<unsigned char>(acc | static_cast<unsigned char>(c));
    if (acc == 0) {
        secure_wipe(secret);
        throw std::runtime_error("x25519_shared_secret: all-zero shared secret");
    }
    return secret;
}

std::string hkdf_sha256(std::string_view input_key, std::string_view salt, std::string_view info,
                        std::size_t length) {
    if (input_key.empty()) throw std::invalid_argument("hkdf_sha256: input key must not be empty");
    if (length == 0 || length > 255 * 32) throw std::invalid_argument("hkdf_sha256: length must be 1..8160");
    KdfPtr kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
    if (!kdf) openssl_fail("EVP_KDF_fetch(HKDF)");
    KdfCtxPtr kctx(EVP_KDF_CTX_new(kdf.get()));
    if (!kctx) openssl_fail("EVP_KDF_CTX_new");

    char digest_name[] = "SHA256";
    OSSL_PARAM params[5];
    std::size_t n = 0;
    params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0);
    params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<char*>(input_key.data()),
                                                    input_key.size());
    if (!salt.empty()) {
        params[n++] =
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<char*>(salt.data()), salt.size());
    }
    if (!info.empty()) {
        params[n++] =
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<char*>(info.data()), info.size());
    }
    params[n] = OSSL_PARAM_construct_end();

    std::string out(length, '\0');
    if (EVP_KDF_derive(kctx.get(), u8(out), out.size(), params) != 1) {
        secure_wipe(out);
        openssl_fail("EVP_KDF_derive(HKDF)");
    }
    return out;
}

std::string derive_session_key(std::string_view shared_secret, std::string_view public_key_a,
                               std::string_view public_key_b, std::string_view context) {
    require_size(shared_secret, kX25519KeyBytes, "derive_session_key: shared secret");
    require_size(public_key_a, kX25519KeyBytes, "derive_session_key: public key a");
    require_size(public_key_b, kX25519KeyBytes, "derive_session_key: public key b");
    // Salt = both public keys in a fixed (sorted) order, so Alice and Bob build the same salt
    // without agreeing on roles, and the key is bound to this exact pair of keys.
    const auto [lo, hi] = std::minmax(public_key_a, public_key_b);
    const std::string salt = std::string(lo) + std::string(hi);
    const std::string info = std::string(kSessionInfoLabel) + std::string(context);
    return hkdf_sha256(shared_secret, salt, info, kSessionKeyBytes);
}

std::optional<std::string> authenticated_session_key(const KeyPair& my_x25519, std::string_view peer_identity_public_key,
                                                     const SignedPublicKey& peer_x25519, std::string_view context) {
    if (my_x25519.private_key.size() != kX25519KeyBytes || my_x25519.public_key.size() != kX25519KeyBytes) {
        return std::nullopt;
    }
    // Anti-MITM: the peer's X25519 key is accepted only if signed by the peer's identity key.
    // This check happens BEFORE any Diffie-Hellman computation.
    if (!verify_x25519_public_key(peer_identity_public_key, peer_x25519, context)) return std::nullopt;
    std::string shared;
    WipeGuard wipe_shared(shared);
    try {
        shared = x25519_shared_secret(my_x25519.private_key, peer_x25519.public_key);
    } catch (const std::runtime_error&) {
        return std::nullopt;  // small-order / unusable peer key
    }
    return derive_session_key(shared, my_x25519.public_key, peer_x25519.public_key, context);
}

ExchangeResult::~ExchangeResult() {
    if (alice_session_key) secure_wipe(*alice_session_key);
    if (bob_session_key) secure_wipe(*bob_session_key);
}

ExchangeResult derive_exchange(const KeyPair& alice_identity, const KeyPair& alice_x25519, const KeyPair& bob_identity,
                               const KeyPair& bob_x25519, std::string_view context) {
    // Each side signs its own X25519 public key, then verifies the other's before deriving.
    const SignedPublicKey alice_signed = sign_x25519_public_key(alice_identity, alice_x25519.public_key, context);
    const SignedPublicKey bob_signed = sign_x25519_public_key(bob_identity, bob_x25519.public_key, context);
    ExchangeResult result;
    result.alice_session_key = authenticated_session_key(alice_x25519, bob_identity.public_key, bob_signed, context);
    result.bob_session_key = authenticated_session_key(bob_x25519, alice_identity.public_key, alice_signed, context);
    return result;
}

ExchangeResult run_exchange(std::string_view context) {
    return derive_exchange(generate_identity_keypair(), generate_x25519_keypair(), generate_identity_keypair(),
                           generate_x25519_keypair(), context);
}

// =========================================================================================
// File-key wrapping with AES-256-GCM
// =========================================================================================
std::string WrappedKey::to_json() const { return wrapped_to_object(*this).dump(); }

std::optional<WrappedKey> WrappedKey::from_json(std::string_view json_text) {
    const json obj = json::parse(json_text.begin(), json_text.end(), nullptr, false);
    if (obj.is_discarded()) return std::nullopt;
    return wrapped_from_object(obj);
}

WrappedKey wrap_file_key(std::string_view session_key, std::string_view file_key, std::string_view aad) {
    require_size(session_key, kSessionKeyBytes, "wrap_file_key: session key");
    if (file_key.empty() || file_key.size() > kMaxFileKeyBytes) {
        throw std::invalid_argument("wrap_file_key: file key must be 1..64 bytes");
    }
    WrappedKey out;
    // Fresh random 96-bit nonce per wrap: (key, nonce) must never repeat in GCM.
    out.nonce = enc::random_bytes(kGcmNonceBytes);
    out.ciphertext.assign(file_key.size(), '\0');
    out.tag.assign(kGcmTagBytes, '\0');

    CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) openssl_fail("EVP_CIPHER_CTX_new");
    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kGcmNonceBytes), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, u8(session_key), u8(out.nonce)) != 1) {
        openssl_fail("AES-GCM encrypt init");
    }
    int len = 0;
    // AAD (note id, usernames...) is authenticated by the tag but not encrypted.
    if (!aad.empty() && EVP_EncryptUpdate(ctx.get(), nullptr, &len, u8(aad), checked_int(aad.size(), "aad")) != 1) {
        openssl_fail("AES-GCM aad");
    }
    if (EVP_EncryptUpdate(ctx.get(), u8(out.ciphertext), &len, u8(file_key), static_cast<int>(file_key.size())) != 1) {
        openssl_fail("AES-GCM encrypt");
    }
    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), u8(out.ciphertext) + len, &final_len) != 1 ||
        static_cast<std::size_t>(len + final_len) != file_key.size()) {
        openssl_fail("AES-GCM encrypt final");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(kGcmTagBytes), u8(out.tag)) != 1) {
        openssl_fail("AES-GCM get tag");
    }
    return out;
}

std::optional<std::string> unwrap_file_key(std::string_view session_key, const WrappedKey& wrapped,
                                           std::string_view aad) {
    if (session_key.size() != kSessionKeyBytes || wrapped.nonce.size() != kGcmNonceBytes ||
        wrapped.tag.size() != kGcmTagBytes || wrapped.ciphertext.empty() ||
        wrapped.ciphertext.size() > kMaxFileKeyBytes || aad.size() > static_cast<std::size_t>(INT_MAX)) {
        return std::nullopt;
    }
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) openssl_fail("EVP_CIPHER_CTX_new");
    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kGcmNonceBytes), nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, u8(session_key), u8(wrapped.nonce)) != 1) {
        openssl_fail("AES-GCM decrypt init");
    }
    int len = 0;
    if (!aad.empty() && EVP_DecryptUpdate(ctx.get(), nullptr, &len, u8(aad), static_cast<int>(aad.size())) != 1) {
        openssl_fail("AES-GCM aad");
    }
    std::string plain(wrapped.ciphertext.size(), '\0');
    if (EVP_DecryptUpdate(ctx.get(), u8(plain), &len, u8(wrapped.ciphertext),
                          static_cast<int>(wrapped.ciphertext.size())) != 1) {
        secure_wipe(plain);
        openssl_fail("AES-GCM decrypt");
    }
    std::string tag = wrapped.tag;  // EVP_CTRL_GCM_SET_TAG takes a non-const pointer
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(kGcmTagBytes), u8(tag)) != 1) {
        secure_wipe(plain);
        openssl_fail("AES-GCM set tag");
    }
    // Final verifies the tag (constant time inside OpenSSL). On mismatch, release nothing.
    int final_len = 0;
    if (EVP_DecryptFinal_ex(ctx.get(), u8(plain) + len, &final_len) <= 0) {
        ERR_clear_error();
        secure_wipe(plain);
        return std::nullopt;
    }
    return plain;
}

// =========================================================================================
// Share envelope
// =========================================================================================
std::string share_context(std::string_view note_id, std::string_view sender_username,
                          std::string_view recipient_username) {
    // Usernames are case-insensitive on the server, so normalise them to lower case.
    return "note=" + std::string(note_id) + "|from=" + lower_ascii(sender_username) +
           "|to=" + lower_ascii(recipient_username);
}

std::string seal_file_key(const KeyPair& sender_identity, std::string_view recipient_identity_public_key,
                          const SignedPublicKey& recipient_exchange_key, std::string_view file_key,
                          std::string_view context) {
    // 1. Authenticate the recipient's exchange key with the recipient's identity key.
    if (!verify_x25519_public_key(recipient_identity_public_key, recipient_exchange_key, kExchangeKeyContext)) {
        throw std::invalid_argument("seal_file_key: recipient exchange key signature is invalid");
    }
    // 2. Fresh ephemeral key per share, signed by the sender (bound to this share's context).
    const KeyPair ephemeral = generate_x25519_keypair();
    const SignedPublicKey ephemeral_signed = sign_x25519_public_key(sender_identity, ephemeral.public_key, context);
    // 3. X25519 -> HKDF-SHA256 -> session key.
    std::string shared = x25519_shared_secret(ephemeral.private_key, recipient_exchange_key.public_key);
    WipeGuard wipe_shared(shared);
    std::string session_key =
        derive_session_key(shared, ephemeral.public_key, recipient_exchange_key.public_key, context);
    WipeGuard wipe_session(session_key);
    // 4. AES-256-GCM wrap of the file key, AAD bound to the same context.
    const WrappedKey wrapped = wrap_file_key(session_key, file_key, wrap_aad(context));

    json envelope = wrapped_to_object(wrapped);
    envelope["v"] = 1;
    envelope["scheme"] = kEnvelopeScheme;
    envelope["sender_ephemeral_pubkey"] = enc::base64_encode(ephemeral_signed.public_key);
    envelope["sender_signature"] = enc::base64_encode(ephemeral_signed.signature);
    envelope["recipient_exchange_pubkey"] = enc::base64_encode(recipient_exchange_key.public_key);
    return envelope.dump();
}

std::optional<std::string> open_file_key(const KeyPair& recipient_exchange_key,
                                         std::string_view sender_identity_public_key, std::string_view envelope_json,
                                         std::string_view context) {
    const json envelope = json::parse(envelope_json.begin(), envelope_json.end(), nullptr, false);
    if (envelope.is_discarded() || !envelope.is_object()) return std::nullopt;
    const auto scheme = envelope.find("scheme");
    if (scheme == envelope.end() || !scheme->is_string() || scheme->get<std::string>() != kEnvelopeScheme) {
        return std::nullopt;
    }
    auto sender_pub = b64_field(envelope, "sender_ephemeral_pubkey");
    auto sender_sig = b64_field(envelope, "sender_signature");
    const auto recipient_pub = b64_field(envelope, "recipient_exchange_pubkey");
    const auto wrapped = wrapped_from_object(envelope);
    if (!sender_pub || !sender_sig || !recipient_pub || !wrapped) return std::nullopt;
    // Sealed for a different exchange key (e.g. after key rotation): cannot open.
    if (!enc::constant_time_equal(*recipient_pub, recipient_exchange_key.public_key)) return std::nullopt;

    const SignedPublicKey sender{std::move(*sender_pub), std::move(*sender_sig)};
    auto session_key = authenticated_session_key(recipient_exchange_key, sender_identity_public_key, sender, context);
    if (!session_key) return std::nullopt;  // forged signature or bad key: stop before decrypting
    WipeGuard wipe_session(*session_key);
    return unwrap_file_key(*session_key, *wrapped, wrap_aad(context));
}

// =========================================================================================
// HTTP routes
// =========================================================================================
namespace {

[[noreturn]] void db_fail(sqlite3* db, const std::string& what) {
    throw std::runtime_error("sharing sqlite " + what + ": " + (db ? sqlite3_errmsg(db) : "no database"));
}

// Prepared statement with bound parameters only: user input never becomes SQL text.
class Stmt {
public:
    Stmt(sqlite3* db, const char* sql) : db_(db) {
        if (sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr) != SQLITE_OK) db_fail(db, "prepare");
    }
    ~Stmt() { sqlite3_finalize(stmt_); }
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;

    Stmt& bind(int index, std::int64_t value) {
        check(sqlite3_bind_int64(stmt_, index, value));
        return *this;
    }
    Stmt& bind(int index, const std::string& value) {
        check(sqlite3_bind_text(stmt_, index, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT));
        return *this;
    }
    Stmt& bind(int index, const std::optional<std::int64_t>& value) {
        check(value ? sqlite3_bind_int64(stmt_, index, *value) : sqlite3_bind_null(stmt_, index));
        return *this;
    }
    Stmt& bind(int index, const std::optional<std::string>& value) {
        return value ? bind(index, *value) : (check(sqlite3_bind_null(stmt_, index)), *this);
    }
    // true while a row is available; throws on any error.
    bool step() {
        const int rc = sqlite3_step(stmt_);
        if (rc == SQLITE_ROW) return true;
        if (rc == SQLITE_DONE) return false;
        db_fail(db_, "step");
    }
    int step_raw() { return sqlite3_step(stmt_); }
    std::int64_t int64(int col) const { return sqlite3_column_int64(stmt_, col); }
    bool is_null(int col) const { return sqlite3_column_type(stmt_, col) == SQLITE_NULL; }
    std::optional<std::int64_t> opt_int64(int col) const {
        return is_null(col) ? std::nullopt : std::optional<std::int64_t>(int64(col));
    }
    std::string text(int col) const {
        const auto* p = reinterpret_cast<const char*>(sqlite3_column_text(stmt_, col));
        return p ? std::string(p, static_cast<std::size_t>(sqlite3_column_bytes(stmt_, col))) : std::string();
    }
    std::optional<std::string> opt_text(int col) const {
        return is_null(col) ? std::nullopt : std::optional<std::string>(text(col));
    }

private:
    void check(int rc) {
        if (rc != SQLITE_OK) db_fail(db_, "bind");
    }
    sqlite3* db_;
    sqlite3_stmt* stmt_ = nullptr;
};

void create_tables(sqlite3* db) {
    static const char* const kSchema =
        // Public keys only. exchange_* = signed X25519 key so senders can share while the recipient is offline.
        "CREATE TABLE IF NOT EXISTS user_keys ("
        "  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,"
        "  identity_pubkey TEXT NOT NULL,"
        "  exchange_pubkey TEXT,"
        "  exchange_signature TEXT,"
        "  updated_at INTEGER NOT NULL"
        ");"
        // token_hash = hex SHA-256 of the share token; the token itself is never stored.
        "CREATE TABLE IF NOT EXISTS shares ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  note_id TEXT NOT NULL REFERENCES notes(id) ON DELETE CASCADE,"
        "  token_hash TEXT NOT NULL UNIQUE,"
        "  owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
        "  recipient_id INTEGER REFERENCES users(id) ON DELETE CASCADE,"
        "  wrapped_key_json TEXT NOT NULL,"
        "  expires_at INTEGER NOT NULL,"
        "  max_views INTEGER CHECK (max_views IS NULL OR max_views > 0),"
        "  view_count INTEGER NOT NULL DEFAULT 0,"
        "  revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),"
        "  created_at INTEGER NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_shares_note ON shares(note_id);"
        "CREATE INDEX IF NOT EXISTS idx_shares_owner ON shares(owner_id);";
    char* err = nullptr;
    if (sqlite3_exec(db, kSchema, nullptr, nullptr, &err) != SQLITE_OK) {
        const std::string msg = err ? err : "unknown";
        sqlite3_free(err);
        throw std::runtime_error("sharing schema: " + msg);
    }
}

std::optional<json> parse_body(const httplib::Request& req, httplib::Response& res) {
    json body = json::parse(req.body, nullptr, false);
    if (body.is_discarded() || !body.is_object()) {
        send_error(res, 400, "request body must be a JSON object");
        return std::nullopt;
    }
    return body;
}

std::optional<std::string> string_field(const json& body, const char* key) {
    const auto it = body.find(key);
    if (it == body.end() || !it->is_string()) return std::nullopt;
    return it->get<std::string>();
}

// Integer field within [lo, hi]. Rejects floats, booleans, strings and out-of-range values.
std::optional<std::int64_t> int_field(const json& value, std::int64_t lo, std::int64_t hi) {
    if (!value.is_number_integer()) return std::nullopt;
    if (value.is_number_unsigned() &&
        value.get<std::uint64_t>() > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return std::nullopt;
    }
    const auto v = value.get<std::int64_t>();
    if (v < lo || v > hi) return std::nullopt;
    return v;
}

// Share tokens are base64url(32 random bytes) = 43 characters. Anything else cannot exist.
bool valid_share_token(const std::string& token) {
    if (token.size() != 43) return false;
    const auto raw = enc::base64url_decode(token);
    return raw && raw->size() == 32;
}

std::string token_hash(const std::string& token) { return enc::hex_encode(sha256(token)); }

json note_to_json(const notes::server::NoteMeta& note) {
    json metadata = json::parse(note.metadata_json, nullptr, false);
    if (metadata.is_discarded()) metadata = json::object();
    return {{"id", note.id},
            {"filename", note.filename},
            {"size", note.size},
            {"metadata", metadata},
            {"created_at", note.created_at}};
}

json user_json(notes::server::Storage& storage, std::optional<std::int64_t> user_id) {
    if (!user_id) return nullptr;
    const auto user = storage.find_user_by_id(*user_id);
    if (!user) return nullptr;
    return {{"id", user->id}, {"username", user->username}};
}

// ---- PUT /keys/identity ------------------------------------------------------------------
void handle_put_identity(notes::server::NoteServer& app, const httplib::Request& req, httplib::Response& res) {
    const auto user = app.authenticate(req, res);
    if (!user) return;
    const auto body = parse_body(req, res);
    if (!body) return;

    const auto identity_b64 = string_field(*body, "identity_pubkey");
    const auto identity = identity_b64 ? enc::base64_decode(*identity_b64) : std::nullopt;
    if (!identity || identity->size() != kEd25519KeyBytes) {
        return send_error(res, 400, "identity_pubkey must be a base64 Ed25519 public key (32 bytes)");
    }
    const bool has_pub = body->contains("exchange_pubkey");
    const bool has_sig = body->contains("exchange_signature");
    std::optional<std::string> exchange_b64;
    std::optional<std::string> signature_b64;
    if (has_pub || has_sig) {
        exchange_b64 = string_field(*body, "exchange_pubkey");
        signature_b64 = string_field(*body, "exchange_signature");
        const auto exchange = exchange_b64 ? enc::base64_decode(*exchange_b64) : std::nullopt;
        const auto signature = signature_b64 ? enc::base64_decode(*signature_b64) : std::nullopt;
        if (!exchange || !signature || exchange->size() != kX25519KeyBytes ||
            signature->size() != kEd25519SigBytes) {
            return send_error(res, 400, "exchange_pubkey (32 bytes) and exchange_signature (64 bytes) are required together");
        }
        // Reject a key that is not signed by the identity key being registered.
        if (!verify_x25519_public_key(*identity, SignedPublicKey{*exchange, *signature}, kExchangeKeyContext)) {
            return send_error(res, 400, "exchange_signature does not verify with identity_pubkey");
        }
        exchange_b64 = enc::base64_encode(*exchange);  // store canonical encodings
        signature_b64 = enc::base64_encode(*signature);
    }
    const std::string identity_canonical = enc::base64_encode(*identity);
    const std::int64_t now = unix_now();
    app.storage().with_db([&](sqlite3* db) {
        Stmt st(db,
                "INSERT INTO user_keys(user_id, identity_pubkey, exchange_pubkey, exchange_signature, updated_at) "
                "VALUES(?, ?, ?, ?, ?) "
                "ON CONFLICT(user_id) DO UPDATE SET identity_pubkey = excluded.identity_pubkey, "
                "exchange_pubkey = excluded.exchange_pubkey, exchange_signature = excluded.exchange_signature, "
                "updated_at = excluded.updated_at");
        st.bind(1, user->id).bind(2, identity_canonical).bind(3, exchange_b64).bind(4, signature_b64).bind(5, now);
        if (st.step_raw() != SQLITE_DONE) db_fail(db, "upsert user_keys");
    });
    send_json(res, 200,
              json{{"user_id", user->id},
                   {"username", user->username},
                   {"identity_pubkey", identity_canonical},
                   {"exchange_pubkey", exchange_b64 ? json(*exchange_b64) : json(nullptr)},
                   {"fingerprint", identity_fingerprint(*identity)},
                   {"updated_at", now}}
                  .dump());
}

// ---- GET /keys/:username -----------------------------------------------------------------
void handle_get_keys(notes::server::NoteServer& app, const httplib::Request& req, httplib::Response& res) {
    const auto user = app.authenticate(req, res);
    if (!user) return;
    const auto target = app.storage().find_user_by_username(req.path_params.at("username"));
    if (!target) return send_error(res, 404, "user not found");

    std::optional<json> keys;
    app.storage().with_db([&](sqlite3* db) {
        Stmt st(db, "SELECT identity_pubkey, exchange_pubkey, exchange_signature, updated_at "
                    "FROM user_keys WHERE user_id = ?");
        st.bind(1, target->id);
        if (!st.step()) return;
        const auto exchange = st.opt_text(1);
        const auto signature = st.opt_text(2);
        keys = json{{"identity_pubkey", st.text(0)},
                    {"exchange_pubkey", exchange ? json(*exchange) : json(nullptr)},
                    {"exchange_signature", signature ? json(*signature) : json(nullptr)},
                    {"updated_at", st.int64(3)}};
    });
    if (!keys) return send_error(res, 404, "user has no registered identity key");
    const auto identity = enc::base64_decode((*keys)["identity_pubkey"].get<std::string>());
    (*keys)["user_id"] = target->id;
    (*keys)["username"] = target->username;
    (*keys)["fingerprint"] = identity ? identity_fingerprint(*identity) : std::string();
    send_json(res, 200, keys->dump());
}

// ---- POST /shares ------------------------------------------------------------------------
void handle_create_share(notes::server::NoteServer& app, const httplib::Request& req, httplib::Response& res) {
    const auto user = app.authenticate(req, res);
    if (!user) return;
    const auto body = parse_body(req, res);
    if (!body) return;

    const auto note_id = string_field(*body, "note_id");
    if (!note_id) return send_error(res, 400, "note_id is required");
    // Ownership check: only the owner may share. 404 also for foreign notes (no id probing).
    const auto note = app.storage().get_note_for_owner(*note_id, user->id);
    if (!note) return send_error(res, 404, "note not found");

    const auto ttl_it = body->find("ttl_seconds");
    const auto ttl = ttl_it != body->end() ? int_field(*ttl_it, 1, kMaxShareTtlSeconds) : std::nullopt;
    if (!ttl) return send_error(res, 400, "ttl_seconds must be an integer in 1..604800");

    std::optional<std::int64_t> max_views;
    if (const auto it = body->find("max_views"); it != body->end() && !it->is_null()) {
        max_views = int_field(*it, 1, kMaxViewsLimit);
        if (!max_views) return send_error(res, 400, "max_views must be an integer in 1..1000000");
    }

    std::optional<std::int64_t> recipient_id;
    json recipient_out = nullptr;
    if (const auto it = body->find("recipient"); it != body->end() && !it->is_null()) {
        if (!it->is_string()) return send_error(res, 400, "recipient must be a username");
        const auto recipient = app.storage().find_user_by_username(it->get<std::string>());
        if (!recipient) return send_error(res, 404, "recipient not found");
        recipient_id = recipient->id;
        recipient_out = json{{"id", recipient->id}, {"username", recipient->username}};
    }

    // The wrapped key is opaque to the server (it cannot unwrap it); only shape and size are checked.
    const auto wk = body->find("wrapped_key");
    if (wk == body->end() || !wk->is_object() || wk->empty()) {
        return send_error(res, 400, "wrapped_key must be a non-empty JSON object");
    }
    const std::string wrapped_json = wk->dump();
    if (wrapped_json.size() > kMaxWrappedKeyJson) return send_error(res, 413, "wrapped_key too large");

    // 256-bit random bearer token (OpenSSL RAND_bytes). Only its SHA-256 is persisted, so a database
    // leak does not reveal usable links.
    const std::string token = enc::base64url_encode(enc::random_bytes(32));
    const std::string hash = token_hash(token);
    const std::int64_t now = unix_now();
    const std::int64_t expires_at = now + *ttl;

    bool inserted = false;
    app.storage().with_db([&](sqlite3* db) {
        Stmt st(db,
                "INSERT INTO shares(note_id, token_hash, owner_id, recipient_id, wrapped_key_json, expires_at, "
                "max_views, view_count, revoked, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, 0, 0, ?)");
        st.bind(1, note->id).bind(2, hash).bind(3, user->id).bind(4, recipient_id).bind(5, wrapped_json);
        st.bind(6, expires_at).bind(7, max_views).bind(8, now);
        const int rc = st.step_raw();
        if (rc == SQLITE_CONSTRAINT) return;  // note deleted meanwhile (foreign key)
        if (rc != SQLITE_DONE) db_fail(db, "insert share");
        inserted = true;
    });
    if (!inserted) return send_error(res, 404, "note not found");

    res.set_header("Location", "/shares/" + token);
    send_json(res, 201,
              json{{"share_token", token},
                   {"share_path", "/shares/" + token},
                   {"note_id", note->id},
                   {"recipient", recipient_out},
                   {"expires_at", expires_at},
                   {"max_views", max_views ? json(*max_views) : json(nullptr)},
                   {"created_at", now}}
                  .dump());
}

// ---- GET /shares/:token ------------------------------------------------------------------
struct ShareRow {
    std::int64_t id = 0;
    std::string note_id;
    std::int64_t owner_id = 0;
    std::optional<std::int64_t> recipient_id;
    std::string wrapped_key_json;
    std::int64_t expires_at = 0;
    std::optional<std::int64_t> max_views;
    std::int64_t view_count = 0;
    bool revoked = false;
};

void handle_open_share(notes::server::NoteServer& app, const httplib::Request& req, httplib::Response& res) {
    const std::string token = req.path_params.at("token");
    if (!valid_share_token(token)) return send_error(res, 404, "share not found");
    const std::string hash = token_hash(token);

    std::optional<ShareRow> row;
    app.storage().with_db([&](sqlite3* db) {
        Stmt st(db, "SELECT id, note_id, owner_id, recipient_id, wrapped_key_json, expires_at, max_views, "
                    "view_count, revoked FROM shares WHERE token_hash = ?");
        st.bind(1, hash);
        if (!st.step()) return;
        row = ShareRow{st.int64(0),     st.text(1),      st.int64(2),     st.opt_int64(3),   st.text(4),
                       st.int64(5),     st.opt_int64(6), st.int64(7),     st.int64(8) != 0};
    });
    if (!row) return send_error(res, 404, "share not found");

    // Validity checks use the server clock only (client time is never trusted).
    const std::int64_t now = unix_now();
    if (row->revoked) return send_error(res, 410, "share revoked");
    if (now >= row->expires_at) return send_error(res, 410, "share expired");
    if (row->max_views && row->view_count >= *row->max_views) return send_error(res, 410, "share view limit reached");

    // Restricted share: the bearer token alone is not enough, the caller must log in as the recipient.
    // (authenticate() is called outside with_db: it also locks the storage mutex.)
    if (row->recipient_id) {
        const auto viewer = app.authenticate(req, res);
        if (!viewer) return;
        if (viewer->id != *row->recipient_id) return send_error(res, 403, "share is restricted to another user");
    }

    // Atomic consume: all conditions are re-checked inside one UPDATE, so concurrent requests can
    // never push view_count past max_views or use a link revoked in the meantime.
    bool consumed = false;
    std::int64_t view_count = 0;
    app.storage().with_db([&](sqlite3* db) {
        Stmt up(db, "UPDATE shares SET view_count = view_count + 1 WHERE id = ? AND revoked = 0 AND expires_at > ? "
                    "AND (max_views IS NULL OR view_count < max_views)");
        up.bind(1, row->id).bind(2, now);
        if (up.step_raw() != SQLITE_DONE) db_fail(db, "consume share");
        if (sqlite3_changes(db) != 1) return;
        consumed = true;
        Stmt sel(db, "SELECT view_count FROM shares WHERE id = ?");
        sel.bind(1, row->id);
        if (sel.step()) view_count = sel.int64(0);
    });
    if (!consumed) return send_error(res, 410, "share no longer available");

    const auto note = app.storage().get_note(row->note_id);
    const auto blob = note ? app.storage().read_blob(note->id) : std::nullopt;
    if (!note || !blob) return send_error(res, 404, "note not found");

    json wrapped = json::parse(row->wrapped_key_json, nullptr, false);
    if (wrapped.is_discarded()) wrapped = json::object();
    send_json(res, 200,
              json{{"note", note_to_json(*note)},
                   {"ciphertext", enc::base64_encode(*blob)},
                   {"wrapped_key", wrapped},
                   {"owner", user_json(app.storage(), row->owner_id)},
                   {"recipient", user_json(app.storage(), row->recipient_id)},
                   {"expires_at", row->expires_at},
                   {"views_left", row->max_views ? json(std::max<std::int64_t>(0, *row->max_views - view_count))
                                                 : json(nullptr)}}
                  .dump());
}

// ---- DELETE /shares/:token ---------------------------------------------------------------
void handle_revoke_share(notes::server::NoteServer& app, const httplib::Request& req, httplib::Response& res) {
    const auto user = app.authenticate(req, res);
    if (!user) return;
    const std::string token = req.path_params.at("token");
    if (!valid_share_token(token)) return send_error(res, 404, "share not found");
    const std::string hash = token_hash(token);
    bool revoked = false;
    app.storage().with_db([&](sqlite3* db) {
        // owner_id in the WHERE clause: someone else's share looks exactly like a missing one.
        Stmt st(db, "UPDATE shares SET revoked = 1 WHERE token_hash = ? AND owner_id = ?");
        st.bind(1, hash).bind(2, user->id);
        if (st.step_raw() != SQLITE_DONE) db_fail(db, "revoke share");
        revoked = sqlite3_changes(db) == 1;
    });
    if (!revoked) return send_error(res, 404, "share not found");
    res.status = 204;
}

}  // namespace

void register_share_routes(notes::server::NoteServer& app) {
    app.storage().with_db(create_tables);
    auto& http = app.http();
    http.Put("/keys/identity",
             [&app](const httplib::Request& q, httplib::Response& r) { handle_put_identity(app, q, r); });
    http.Get("/keys/:username", [&app](const httplib::Request& q, httplib::Response& r) { handle_get_keys(app, q, r); });
    http.Post("/shares", [&app](const httplib::Request& q, httplib::Response& r) { handle_create_share(app, q, r); });
    http.Get("/shares/:token", [&app](const httplib::Request& q, httplib::Response& r) { handle_open_share(app, q, r); });
    http.Delete("/shares/:token",
                [&app](const httplib::Request& q, httplib::Response& r) { handle_revoke_share(app, q, r); });
}

}  // namespace notes::sharing
