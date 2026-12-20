#include "notes/crypto.hpp"
#include "notes/server/encoding.hpp"

#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <fstream>
#include <memory>

namespace notes::crypto {

namespace {
using CtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using Json = nlohmann::json;

std::vector<uint8_t> random_bytes(std::size_t n) {
    std::vector<uint8_t> out(n);
    if (n > 0 && RAND_bytes(out.data(), static_cast<int>(n)) != 1) {
        return {};
    }
    return out;
}

bool read_keystore_json(const std::string& path, Json& out) {
    std::ifstream in(path);
    if (!in.is_open()) {
        out = Json::object();
        return true;
    }
    try {
        in >> out;
        if (!out.is_object()) {
            out = Json::object();
        }
        return true;
    } catch (...) {
        return false;
    }
}
}  // namespace

const char* status() noexcept {
    return "crypto module: AES-256-GCM ready";
}

std::vector<uint8_t> generate_key() {
    return random_bytes(kKeySize);
}

std::vector<uint8_t> generate_nonce() {
    return random_bytes(kNonceSize);
}

void secure_zero(std::vector<uint8_t>& buf) noexcept {
    if (!buf.empty()) {
        OPENSSL_cleanse(buf.data(), buf.size());
        buf.clear();
    }
}

std::optional<EncryptedNote> encrypt_aes_gcm(
    const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& aad) {
    if (key.size() != kKeySize) return std::nullopt;

    auto nonce = generate_nonce();
    if (nonce.size() != kNonceSize) return std::nullopt;

    CtxPtr ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) return std::nullopt;

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
        return std::nullopt;
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kNonceSize), nullptr) != 1)
        return std::nullopt;
    if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1)
        return std::nullopt;

    int len = 0;
    if (!aad.empty()) {
        if (EVP_EncryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1)
            return std::nullopt;
    }

    std::vector<uint8_t> ciphertext(plaintext.size());
    int total_len = 0;
    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(ctx.get(), ciphertext.data(), &len, plaintext.data(),
                              static_cast<int>(plaintext.size())) != 1)
            return std::nullopt;
        total_len += len;
    }

    if (EVP_EncryptFinal_ex(ctx.get(), ciphertext.data() + total_len, &len) != 1)
        return std::nullopt;
    total_len += len;
    ciphertext.resize(static_cast<std::size_t>(total_len));

    std::vector<uint8_t> tag(kTagSize);
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(kTagSize), tag.data()) != 1)
        return std::nullopt;

    return EncryptedNote{std::move(ciphertext), std::move(nonce), std::move(tag), "AES-256-GCM"};
}

std::optional<std::vector<uint8_t>> decrypt_aes_gcm(
    const EncryptedNote& encrypted,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& aad) {
    if (key.size() != kKeySize || encrypted.nonce.size() != kNonceSize || encrypted.tag.size() != kTagSize)
        return std::nullopt;

    CtxPtr ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) return std::nullopt;

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
        return std::nullopt;
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kNonceSize), nullptr) != 1)
        return std::nullopt;
    if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), encrypted.nonce.data()) != 1)
        return std::nullopt;

    int len = 0;
    if (!aad.empty()) {
        if (EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1)
            return std::nullopt;
    }

    std::vector<uint8_t> plaintext(encrypted.ciphertext.size());
    int total_len = 0;
    if (!encrypted.ciphertext.empty()) {
        if (EVP_DecryptUpdate(ctx.get(), plaintext.data(), &len, encrypted.ciphertext.data(),
                              static_cast<int>(encrypted.ciphertext.size())) != 1)
            return std::nullopt;
        total_len += len;
    }

    std::vector<uint8_t> tag_copy = encrypted.tag;
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(kTagSize), tag_copy.data()) != 1)
        return std::nullopt;

    // Trả về <= 0 nếu sai khóa hoặc ciphertext/tag/AAD bị chỉnh sửa
    if (EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + total_len, &len) <= 0) {
        secure_zero(plaintext);
        return std::nullopt;
    }
    total_len += len;
    plaintext.resize(static_cast<std::size_t>(total_len));
    return plaintext;
}

std::optional<std::vector<uint8_t>> read_file_bytes(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) return std::nullopt;
    auto size = in.tellg();
    if (size < 0) return std::nullopt;
    std::vector<uint8_t> data(static_cast<std::size_t>(size));
    in.seekg(0, std::ios::beg);
    if (size > 0 && !in.read(reinterpret_cast<char*>(data.data()), size)) {
        return std::nullopt;
    }
    return data;
}

bool write_file_bytes(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) return false;
    if (!data.empty()) {
        out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }
    return out.good();
}

bool save_key_local(const std::string& keystore_path,
                    const std::string& note_id,
                    const std::vector<uint8_t>& key) {
    if (note_id.empty() || key.size() != kKeySize) return false;
    Json store;
    if (!read_keystore_json(keystore_path, store)) return false;

    std::string_view key_view(reinterpret_cast<const char*>(key.data()), key.size());
    store[note_id] = notes::server::enc::base64_encode(key_view);
    std::ofstream out(keystore_path, std::ios::trunc);
    if (!out.is_open()) return false;
    out << store.dump(2) << '\n';
    return out.good();
}

std::optional<std::vector<uint8_t>> load_key_local(
    const std::string& keystore_path,
    const std::string& note_id) {
    Json store;
    if (!read_keystore_json(keystore_path, store)) return std::nullopt;
    if (!store.contains(note_id) || !store[note_id].is_string()) return std::nullopt;

    auto decoded = notes::server::enc::base64_decode(store[note_id].get<std::string>());
    if (!decoded || decoded->size() != kKeySize) return std::nullopt;

    return std::vector<uint8_t>(decoded->begin(), decoded->end());
}

bool delete_key_local(const std::string& keystore_path,
                      const std::string& note_id) {
    Json store;
    if (!read_keystore_json(keystore_path, store)) return false;
    if (!store.contains(note_id)) return true;

    store.erase(note_id);
    std::ofstream out(keystore_path, std::ios::trunc);
    if (!out.is_open()) return false;
    out << store.dump(2) << '\n';
    return out.good();
}

std::optional<UploadPayload> prepare_upload_payload(
    const std::string& file_path,
    const std::string& filename) {
    auto plaintext = read_file_bytes(file_path);
    if (!plaintext) return std::nullopt;

    auto key = generate_key();
    if (key.size() != kKeySize) return std::nullopt;

    std::vector<uint8_t> aad(filename.begin(), filename.end());
    auto enc = encrypt_aes_gcm(*plaintext, key, aad);
    secure_zero(*plaintext);
    if (!enc) {
        secure_zero(key);
        return std::nullopt;
    }

    auto to_b64 = [](const std::vector<uint8_t>& v) {
        return notes::server::enc::base64_encode(
            std::string_view(reinterpret_cast<const char*>(v.data()), v.size()));
    };

    Json body = {
        {"filename", filename},
        {"ciphertext", to_b64(enc->ciphertext)},
        {"metadata", {
            {"alg", enc->alg},
            {"nonce", to_b64(enc->nonce)},
            {"tag", to_b64(enc->tag)}
        }}
    };

    return UploadPayload{body.dump(), std::move(key)};
}

bool decrypt_downloaded_note(
    const std::string& response_json,
    const std::string& keystore_path,
    const std::string& output_path) {
    Json response;
    try {
        response = Json::parse(response_json);
    } catch (...) {
        return false;
    }

    if (!response.contains("id") || !response.contains("filename") ||
        !response.contains("ciphertext") || !response.contains("metadata")) {
        return false;
    }

    std::string note_id = response.at("id").get<std::string>();
    std::string filename = response.at("filename").get<std::string>();
    const auto& meta = response.at("metadata");
    if (!meta.contains("nonce") || !meta.contains("tag")) {
        return false;
    }

    auto key = load_key_local(keystore_path, note_id);
    if (!key) return false;

    auto from_b64 = [](const std::string& s) -> std::optional<std::vector<uint8_t>> {
        auto d = notes::server::enc::base64_decode(s);
        if (!d) return std::nullopt;
        return std::vector<uint8_t>(d->begin(), d->end());
    };

    auto ct = from_b64(response.at("ciphertext").get<std::string>());
    auto nonce = from_b64(meta.at("nonce").get<std::string>());
    auto tag = from_b64(meta.at("tag").get<std::string>());
    if (!ct || !nonce || !tag) {
        secure_zero(*key);
        return false;
    }

    EncryptedNote enc{std::move(*ct), std::move(*nonce), std::move(*tag), "AES-256-GCM"};
    std::vector<uint8_t> aad(filename.begin(), filename.end());
    auto plaintext = decrypt_aes_gcm(enc, *key, aad);
    secure_zero(*key);

    if (!plaintext) return false;
    bool ok = write_file_bytes(output_path, *plaintext);
    secure_zero(*plaintext);
    return ok;
}

}  // namespace notes::crypto