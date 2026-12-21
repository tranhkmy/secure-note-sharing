#include "notes/sharing.hpp"
#include "notes/crypto.hpp"
#include "notes/server/encoding.hpp"

#include <openssl/kdf.h>
#include <openssl/crypto.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <memory>
#include <string_view>

namespace notes::sharing {
namespace {
using json = nlohmann::json;
using Pctx = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
namespace enc = notes::server::enc;
constexpr std::size_t key_size = 32;
constexpr char protocol[] = "notes-share-x25519-hkdf-sha256-aes256gcm-v1";

struct Wipe {
    Bytes& bytes;
    ~Wipe() { crypto::secure_zero(bytes); }
};

bool valid_context(const ShareContext& context) {
    return context.note_id.size() == 32 &&
        std::all_of(context.note_id.begin(), context.note_id.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        }) && context.owner_id > 0 && context.recipient_id > 0 &&
        context.owner_id != context.recipient_id;
}

std::string b64(const Bytes& bytes) {
    return enc::base64_encode(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
}
std::optional<Bytes> unb64(const std::string& text, std::size_t size) {
    const auto decoded = enc::base64_decode(text);
    if (!decoded || decoded->size() != size) return std::nullopt;
    return Bytes(decoded->begin(), decoded->end());
}

Bytes context_bytes(const ShareContext& ctx, const Bytes& sender, const Bytes& recipient) {
    // All fields canonical: numeric IDs, fixed hex ID and fixed length Base64 public keys.
    const std::string data = std::string(protocol) + "|" + ctx.note_id + "|" +
        std::to_string(ctx.owner_id) + "|" + std::to_string(ctx.recipient_id) +
        "|" + b64(sender) + "|" + b64(recipient);
    return Bytes(data.begin(), data.end());
}

bool well_formed(const Envelope& e) {
    const auto nonzero = [](const Bytes& b) { return std::any_of(b.begin(), b.end(), [](auto x) { return x != 0; }); };
    return e.sender_public.size() == key_size && e.recipient_public.size() == key_size &&
           nonzero(e.sender_public) && nonzero(e.recipient_public) &&
           e.nonce.size() == 12 && e.ciphertext.size() == key_size && e.tag.size() == 16;
}
}

const char* status() noexcept { return "sharing: X25519 / HKDF / AES-GCM"; }

KeyPair generate_keypair() {
    Pctx ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY* key = nullptr;
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 || EVP_PKEY_keygen(ctx.get(), &key) != 1) {
        EVP_PKEY_free(key);
        return KeyPair(nullptr, EVP_PKEY_free);
    }
    return KeyPair(key, EVP_PKEY_free);
}

std::optional<Bytes> public_key(const KeyPair& key) {
    if (!key || EVP_PKEY_id(key.get()) != EVP_PKEY_X25519) return std::nullopt;
    Bytes out(key_size);
    std::size_t length = out.size();
    if (EVP_PKEY_get_raw_public_key(key.get(), out.data(), &length) != 1 || length != key_size)
        return std::nullopt;
    return out;
}

std::optional<Bytes> derive_session_key(const KeyPair& local, const Bytes& peer_public,
                                        const Bytes& context) {
    if (!local || EVP_PKEY_id(local.get()) != EVP_PKEY_X25519 || peer_public.size() != key_size ||
        context.empty() || context.size() > 4096) return std::nullopt;
    KeyPair peer(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer_public.data(),
                                            peer_public.size()), EVP_PKEY_free);
    Pctx dh(EVP_PKEY_CTX_new(local.get(), nullptr), EVP_PKEY_CTX_free);
    if (!peer || !dh || EVP_PKEY_derive_init(dh.get()) != 1 ||
        EVP_PKEY_derive_set_peer(dh.get(), peer.get()) != 1) return std::nullopt;
    Bytes secret(key_size);
    Wipe wipe_secret{secret};
    std::size_t length = secret.size();
    if (EVP_PKEY_derive(dh.get(), secret.data(), &length) != 1 || length != key_size ||
        std::all_of(secret.begin(), secret.end(), [](auto b){ return b == 0; })) return std::nullopt;

    Pctx hkdf(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    Bytes result(key_size);
    length = result.size();
    // Domain-separated HKDF-Extract-and-Expand; the fresh ECDH secret supplies entropy.
    const unsigned char salt[] = "secure-note-sharing-v1";
    if (!hkdf || EVP_PKEY_derive_init(hkdf.get()) != 1 ||
        EVP_PKEY_CTX_set_hkdf_md(hkdf.get(), EVP_sha256()) != 1 ||
        EVP_PKEY_CTX_set1_hkdf_salt(hkdf.get(), salt, sizeof(salt)-1) != 1 ||
        EVP_PKEY_CTX_set1_hkdf_key(hkdf.get(), secret.data(), static_cast<int>(secret.size())) != 1 ||
        EVP_PKEY_CTX_add1_hkdf_info(hkdf.get(), context.data(), static_cast<int>(context.size())) != 1 ||
        EVP_PKEY_derive(hkdf.get(), result.data(), &length) != 1 || length != key_size) {
        crypto::secure_zero(result);
        return std::nullopt;
    }
    return result;
}

std::optional<Envelope> wrap_file_key(const Bytes& file_key, const Bytes& recipient_public,
                                      const ShareContext& context) {
    if (file_key.size() != key_size || recipient_public.size() != key_size || !valid_context(context))
        return std::nullopt;
    auto sender = generate_keypair();
    auto sender_public = public_key(sender);
    if (!sender_public) return std::nullopt;
    const auto aad = context_bytes(context, *sender_public, recipient_public);
    auto session = derive_session_key(sender, recipient_public, aad);
    if (!session) return std::nullopt;
    Wipe wipe{*session};
    auto encrypted = crypto::encrypt_aes_gcm(file_key, *session, aad);
    if (!encrypted) return std::nullopt;
    return Envelope{*sender_public, recipient_public, std::move(encrypted->nonce),
                    std::move(encrypted->ciphertext), std::move(encrypted->tag)};
}

std::optional<Bytes> unwrap_file_key(const Envelope& envelope, const KeyPair& recipient,
                                      const Bytes& expected_sender_public, const ShareContext& context) {
    const auto own_public = public_key(recipient);
    if (!valid_context(context) || !well_formed(envelope) || !own_public ||
        *own_public != envelope.recipient_public || expected_sender_public != envelope.sender_public)
        return std::nullopt;
    const auto aad = context_bytes(context, envelope.sender_public, envelope.recipient_public);
    auto session = derive_session_key(recipient, envelope.sender_public, aad);
    if (!session) return std::nullopt;
    Wipe wipe{*session};
    return crypto::decrypt_aes_gcm({envelope.ciphertext, envelope.nonce, envelope.tag, "AES-256-GCM"},
                                   *session, aad);
}

std::string envelope_json(const Envelope& e) {
    return json{{"alg", protocol}, {"sender_public", b64(e.sender_public)},
                {"recipient_public", b64(e.recipient_public)}, {"nonce", b64(e.nonce)},
                {"ciphertext", b64(e.ciphertext)}, {"tag", b64(e.tag)}}.dump();
}

std::optional<Envelope> parse_envelope(const std::string& body) {
    if (body.size() > 4096) return std::nullopt;
    try {
        const auto j = json::parse(body);
        if (!j.is_object() || j.size() != 6 || j.at("alg") != protocol) return std::nullopt;
        auto sender = unb64(j.at("sender_public").get<std::string>(), key_size);
        auto recipient = unb64(j.at("recipient_public").get<std::string>(), key_size);
        auto nonce = unb64(j.at("nonce").get<std::string>(), 12);
        auto ct = unb64(j.at("ciphertext").get<std::string>(), key_size);
        auto tag = unb64(j.at("tag").get<std::string>(), 16);
        if (!sender || !recipient || !nonce || !ct || !tag) return std::nullopt;
        Envelope e{*sender, *recipient, *nonce, *ct, *tag};
        if (!well_formed(e)) return std::nullopt;
        return e;
    } catch (const json::exception&) { return std::nullopt; }
}

std::optional<SharePayload> prepare_share_payload(const ShareContext& ctx,
                                                  const std::string& recipient_public_b64,
                                                  const std::string& keystore_path,
                                                  std::int64_t ttl) {
    if (!valid_context(ctx) || ttl <= 0 || ttl > max_ttl_seconds) return std::nullopt;
    const auto recipient_public = unb64(recipient_public_b64, key_size);
    if (!recipient_public) return std::nullopt;
    auto file_key = crypto::load_key_local(keystore_path, ctx.note_id);
    if (!file_key) return std::nullopt;
    Wipe wipe{*file_key};
    auto env = wrap_file_key(*file_key, *recipient_public, ctx);
    if (!env) return std::nullopt;
    return SharePayload{json{{"note_id", ctx.note_id}, {"recipient_id", ctx.recipient_id},
                        {"ttl_seconds", ttl}, {"envelope", json::parse(envelope_json(*env))}}.dump(),
                        b64(env->sender_public)};
}

std::optional<Bytes> decrypt_shared_note(const std::string& response, const KeyPair& recipient,
                                         const std::string& expected_sender_public_b64,
                                         const ShareContext& ctx) {
    try {
        const auto j = json::parse(response);
        if (j.at("id") != ctx.note_id || j.at("owner_id") != ctx.owner_id ||
            j.at("recipient_id") != ctx.recipient_id) return std::nullopt;
        const auto sender = unb64(expected_sender_public_b64, key_size);
        const auto env = parse_envelope(j.at("envelope").dump());
        if (!sender || !env) return std::nullopt;
        auto file_key = unwrap_file_key(*env, recipient, *sender, ctx);
        if (!file_key) return std::nullopt;
        Wipe wipe{*file_key};
        const auto& meta = j.at("metadata");
        if (meta.at("alg") != "AES-256-GCM") return std::nullopt;
        const auto nonce = unb64(meta.at("nonce").get<std::string>(), 12);
        const auto tag = unb64(meta.at("tag").get<std::string>(), 16);
        const auto ct = enc::base64_decode(j.at("ciphertext").get<std::string>());
        const auto filename = j.at("filename").get<std::string>();
        if (!nonce || !tag || !ct || ct->empty()) return std::nullopt;
        return crypto::decrypt_aes_gcm({Bytes(ct->begin(), ct->end()), *nonce, *tag, "AES-256-GCM"},
                                      *file_key, Bytes(filename.begin(), filename.end()));
    } catch (const json::exception&) { return std::nullopt; }
}
}
