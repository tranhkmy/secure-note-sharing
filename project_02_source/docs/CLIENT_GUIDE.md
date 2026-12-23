# Client & Integration Guide (Lab02)

Tài liệu mô tả kiến trúc, cách build/chạy giao diện CLI và bộ kiểm thử tích hợp của module `notes::client`.
- Header: `include/notes/client.hpp`
- Cài đặt lõi: `src/client/client.cpp`
- Menu CLI: `src/client/main.cpp`
- Kiểm thử tích hợp: `../project_02_test/integration_test.cpp`

---

## 1. Hướng dẫn Build & Chạy

Từ thư mục gốc repo `secure-note-sharing` (hoặc `project_02_source`):

```sh
# Biên dịch server, client và chạy toàn bộ bộ test (smoke, server, crypto, integration)
make test

# Khởi động Server ở terminal 1
./build/server --host 127.0.0.1 --port 8080 --data ./data

# Khởi động Client ở terminal 2 (mặc định lưu dữ liệu ở ./client_data)
./build/client --host 127.0.0.1 --port 8080 --dir ./client_data
```

Có thể mở nhiều cửa sổ terminal chạy `./build/client` trên cùng một máy: mỗi tài khoản được cô lập hoàn toàn trong thư mục con `<dir>/<username>/` (quyền `0700`/`0600` trên POSIX), không ghi đè khóa của nhau.

---

## 2. Kiến trúc 2 lớp của `notes::client`

1. **`ClientSession` (`client.hpp` / `client.cpp`)**:
   - Độc lập hoàn toàn với `std::cin` / `std::cout`; mọi thao tác trả về `ApiResult { ok, http_status, error }`.
   - Quản lý vòng đời JWT trong RAM (xóa bằng `OPENSSL_cleanse` khi `logout()` hoặc hủy đối tượng) và lưu phiên tại `<dir>/<username>/session.json`.
   - Tự động kiểm tra lại phiên bằng `GET /auth/me` khi khởi động (`resume_saved_session()`); nếu token hết hạn (`401 token expired`), tự động thu dọn session cũ để người dùng đăng nhập lại mà không crash.
   - Kết nối trực tiếp với `notes::crypto` (`prepare_upload_payload`, `save_key_local`, `load_key_local`, `delete_key_local`, `decrypt_downloaded_note`, `decrypt_aes_gcm`, `secure_zero`).

2. **Interactive CLI (`src/client/main.cpp`)**:
   - Tách riêng 2 trạng thái menu:
     - **Chưa đăng nhập**: `1. Register`, `2. Login`, `3. Check server health`, `0. Exit`.
     - **Đã đăng nhập**: `1. Whoami`, `2. Key fingerprint`, `3. Upload note`, `4. List notes`, `5. Download & decrypt`, `6. Delete note`, `7. Share note`, `8. Open shared link`, `9. Revoke share`, `10. Logout`, `0. Exit`.
   - Chuẩn hóa input, kiểm tra số nguyên dương cho port/TTL/max_views, xóa mật khẩu khỏi RAM ngay sau khi gửi request.

---

## 3. Cấu trúc lưu trữ cục bộ của Client

```text
client_data/
├── active_user.txt            # Username đăng nhập gần nhất để resume phiên
├── alice/                     # Thư mục riêng của Alice (mode 0700)
│   ├── session.json           # JWT hiện hành (mode 0600, bị xóa khi logout)
│   ├── keystore.json          # Map note_id -> Base64(32-byte AES-256 key)
│   └── identity.json          # Cặp khóa Ed25519 + X25519 (khi bật module sharing)
└── bob/                       # Thư mục riêng của Bob (cô lập với Alice)
    ├── session.json
    └── keystore.json
```

> **Lưu ý Git**: Đảm bảo không commit `client_data/`, `data/`, `build/` lên repository.

---

## 4. Luồng mã hóa & Tương thích Metadata với `notes::crypto`

Qua kiểm tra trực tiếp `src/crypto/crypto.cpp`:
- Khi upload (`prepare_upload_payload(file_path, filename)`):
  - Sinh khóa ngẫu nhiên `key` 32 byte (`RAND_bytes`) và `nonce` 12 byte cho từng tập tin.
  - Mã hóa **AES-256-GCM** với **AAD = các byte của `filename`**.
  - Đóng gói JSON gửi `POST /notes`:
    ```json
    {
      "filename": "report.pdf",
      "ciphertext": "<Base64>",
      "metadata": {
        "alg": "AES-256-GCM",
        "nonce": "<Base64 12B>",
        "tag": "<Base64 16B>"
      }
    }
    ```
  - Server chỉ nhận ciphertext + metadata, trả về `note.id` (32 ký tự hex). Client lưu `note.id -> key` vào `keystore.json` rồi gọi `secure_zero(payload->key)`.
- Khi giải mã note chia sẻ (`decrypt_shared_note_payload` trong `src/client/client.cpp`):
  - Đọc đúng `note.filename` làm AAD, giải Base64 cho `ciphertext`, `metadata.nonce` và `metadata.tag`, gọi `notes::crypto::decrypt_aes_gcm(encrypted, file_key, aad)`, ghi ra đĩa bằng `write_file_bytes` và xóa sạch cả `file_key` lẫn buffer plaintext bằng `secure_zero`.

---

## 5. Trạng thái tích hợp & Điểm nối chờ module `sharing`

| Thành phần | Trạng thái trên `feature/client` hiện tại | Ghi chú |
|---|---|---|
| `GET /health`, `POST /auth/register`, `POST /auth/login`, `GET /auth/me` | **Hoàn chỉnh & đã pass test** | Tự động thu hồi JWT hết hạn |
| `POST /notes`, `GET /notes`, `GET /notes/:id`, `DELETE /notes/:id` + `notes::crypto` | **Hoàn chỉnh & đã pass test** | Kiểm thử byte-for-byte cả file text và nhị phân |
| Khung hàm giải mã payload chia sẻ (`decrypt_shared_note_payload`) | **Đã viết sẵn khớp 100% `crypto.cpp`** | Xác thực GCM tag + AAD = `filename` |
| Gọi `notes::sharing` & routes `/keys/*`, `/shares/*` | **Đang để stub trả `HTTP 501` an toàn** | Chờ nhánh `sharing` được duyệt & merge vào `main` |

### Checklist nối nốt sau khi `sharing` được merge vào `main`
1. Merge `main` mới vào `feature/client`.
2. Thay 6 hàm stub cuối `src/client/client.cpp` (`ensure_identity_keys`, `my_fingerprint`, `peer_fingerprint`, `create_share`, `open_share`, `revoke_share`) bằng lời gọi tới `notes::sharing` (`generate_identity_keypair`, `seal_file_key`, `open_file_key`...) và gọi `decrypt_shared_note_payload(...)` đã viết sẵn.
3. Mở rộng test case cuối trong `project_02_test/integration_test.cpp` cho kịch bản Alice $\rightarrow$ Bob (`max_views`, TTL hết hạn `410`, Charlie `403`, revoke `410`, xóa note gốc `404`).
