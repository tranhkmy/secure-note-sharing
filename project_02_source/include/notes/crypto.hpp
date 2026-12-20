#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace notes::crypto {

constexpr std::size_t kKeySize = 32;    // AES-256 (256-bit)
constexpr std::size_t kNonceSize = 12;  // GCM recommended 96-bit nonce
constexpr std::size_t kTagSize = 16;    // GCM 128-bit auth tag

// Giữ lại hàm status() để smoke_test cũ vẫn chạy bình thường
const char* status() noexcept;

struct EncryptedNote {
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> nonce;  // 12 bytes
    std::vector<uint8_t> tag;    // 16 bytes
    std::string alg = "AES-256-GCM";
};

// Sinh ngẫu nhiên an toàn bằng OpenSSL RAND_bytes
std::vector<uint8_t> generate_key();
std::vector<uint8_t> generate_nonce();

// Mã hóa / giải mã AES-256-GCM trên dữ liệu nhị phân (hỗ trợ .txt, .pdf, .docx, ...)
// aad: dữ liệu xác thực bổ sung (tùy chọn, ví dụ filename hoặc note_id)
std::optional<EncryptedNote> encrypt_aes_gcm(
    const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& aad = {});

std::optional<std::vector<uint8_t>> decrypt_aes_gcm(
    const EncryptedNote& encrypted,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& aad = {});

// Helper đọc/ghi file nhị phân để mã hóa trực tiếp tập tin ở client
std::optional<std::vector<uint8_t>> read_file_bytes(const std::string& path);
bool write_file_bytes(const std::string& path, const std::vector<uint8_t>& data);

// Helper xóa sạch khóa khỏi bộ nhớ RAM sau khi dùng
void secure_zero(std::vector<uint8_t>& buf) noexcept;

// Quản lý khóa cục bộ tại client (lưu cặp note_id -> key dạng Base64 trong JSON)
bool save_key_local(const std::string& keystore_path,
                    const std::string& note_id,
                    const std::vector<uint8_t>& key);

std::optional<std::vector<uint8_t>> load_key_local(
    const std::string& keystore_path,
    const std::string& note_id);

bool delete_key_local(const std::string& keystore_path,
                      const std::string& note_id);

// Chuẩn bị JSON body cho POST /notes và trả kèm khóa AES (client lưu sau khi server trả note_id)
struct UploadPayload {
    std::string json_body;
    std::vector<uint8_t> key;
};

std::optional<UploadPayload> prepare_upload_payload(
    const std::string& file_path,
    const std::string& filename);

// Giải mã response JSON từ GET /notes/:id và ghi ra file output_path
bool decrypt_downloaded_note(
    const std::string& response_json,
    const std::string& keystore_path,
    const std::string& output_path);

}  // namespace notes::crypto