#include "notes/crypto.hpp"

#include <cassert>
#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

using namespace notes::crypto;

int main() {
    // 1. Mã hóa và giải mã đúng
    std::string msg = "Ghi chu mat: AES-256-GCM test 123!";
    std::vector<uint8_t> plaintext(msg.begin(), msg.end());
    std::vector<uint8_t> aad = {'n', 'o', 't', 'e', '_', '1'};
    auto key = generate_key();
    assert(key.size() == kKeySize);

    auto enc = encrypt_aes_gcm(plaintext, key, aad);
    assert(enc.has_value());
    assert(enc->nonce.size() == kNonceSize);
    assert(enc->tag.size() == kTagSize);

    auto dec = decrypt_aes_gcm(*enc, key, aad);
    assert(dec.has_value());
    assert(*dec == plaintext);
    std::cout << "[PASS] Encrypt/Decrypt valid note\n";

    // 2. Giải mã sai khóa -> phải thất bại
    auto wrong_key = generate_key();
    auto dec_wrong = decrypt_aes_gcm(*enc, wrong_key, aad);
    assert(!dec_wrong.has_value());
    std::cout << "[PASS] Reject wrong key\n";

    // 3. Ciphertext bị chỉnh sửa -> GCM tag mismatch -> phải thất bại
    auto tampered = *enc;
    tampered.ciphertext[0] ^= 0x01;
    auto dec_tampered = decrypt_aes_gcm(tampered, key, aad);
    assert(!dec_tampered.has_value());
    std::cout << "[PASS] Reject tampered ciphertext\n";

    // 4. Lưu / đọc / xóa khóa cục bộ
    const std::string ks = "test_keystore_tmp.json";
    assert(save_key_local(ks, "note_abc", key));
    auto loaded = load_key_local(ks, "note_abc");
    assert(loaded.has_value() && *loaded == key);
    assert(delete_key_local(ks, "note_abc"));
    assert(!load_key_local(ks, "note_abc").has_value());
    std::remove(ks.c_str());
    std::cout << "[PASS] Local keystore save/load/delete\n";

    secure_zero(key);
    assert(key.empty());

    // 5. Mô phỏng luồng Upload (POST /notes) -> Download (GET /notes/:id)
    const std::string in_file = "test_note_in.txt";
    const std::string out_file = "test_note_out.txt";
    const std::string ks_int = "test_keystore_int.json";
    const std::string content = "Noi dung ghi chu tich hop upload/download!";
    assert(write_file_bytes(in_file, std::vector<uint8_t>(content.begin(), content.end())));

    auto payload = prepare_upload_payload(in_file, "secret.txt");
    assert(payload.has_value());

    // Lưu khóa sau khi server giả lập trả về note_id = "note123"
    assert(save_key_local(ks_int, "note123", payload->key));
    secure_zero(payload->key);

    // Tạo response JSON giả lập GET /notes/note123 (thêm "id" vào payload gốc)
    std::string mock_res = payload->json_body;
    mock_res.insert(1, "\"id\":\"note123\",");

    assert(decrypt_downloaded_note(mock_res, ks_int, out_file));
    auto out_bytes = read_file_bytes(out_file);
    assert(out_bytes.has_value());
    assert(std::string(out_bytes->begin(), out_bytes->end()) == content);

    std::remove(in_file.c_str());
    std::remove(out_file.c_str());
    std::remove(ks_int.c_str());
    std::cout << "[PASS] Upload/Download payload integration\n";
    
    std::cout << "ALL CRYPTO TESTS PASSED!\n";
    return 0;
}