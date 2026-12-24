# Client & Integration Guide (Lab02 — Khang)

Tài liệu mô tả kiến trúc, cách build/chạy giao diện CLI, luồng tích hợp đầu-cuối (4 module `server` + `crypto` + `sharing` + `client`) và hướng dẫn đóng gói bài nộp.
- Header: `include/notes/client.hpp`
- Cài đặt lõi: `src/client/client.cpp`
- Menu CLI: `src/client/main.cpp`
- Kiểm thử tích hợp: `../project_02_test/integration_test.cpp`

---

## 1. Hướng dẫn Build, Kiểm thử & Chạy CLI

### Yêu cầu môi trường (Ubuntu / Debian / WSL)
```sh
sudo apt update && sudo apt install -y build-essential libssl-dev libsqlite3-dev
```

### Build và chạy đầy đủ 5 bộ test
Từ thư mục gốc repo `secure-note-sharing` (hoặc bên trong `project_02_source`):
```sh
make test
```
Lệnh `make test` biên dịch sạch với `-std=c++17 -Wall -Wextra -Wpedantic` và chạy tuần tự cả 5 bộ kiểm thử:
1. `smoke_test`: kiểm tra liên kết 4 module.
2. `server_test`: kiểm thử PBKDF2, JWT HS256, SQLite storage, `/auth/*` & `/notes/*`.
3. `sharing_test`: kiểm thử X25519, HKDF-SHA256, bọc khóa AES-256-GCM và `/shares/*`.
4. `crypto_test`: kiểm thử mã hóa/giải mã file AES-256-GCM và local keystore.
5. `integration_test`: kiểm thử tích hợp end-to-end qua `ClientSession` (Alice, Bob, Charlie) với server thật trên port ngẫu nhiên.

### Chạy ứng dụng thực tế (2 terminal Client + 1 terminal Server)
```sh
# Terminal 1 — Khởi động Server
./build/server --host 127.0.0.1 --port 8080 --data ./data

# Terminal 2 — Client cho Alice
./build/client --host 127.0.0.1 --port 8080 --dir ./client_data_alice

# Terminal 3 — Client cho Bob
./build/client --host 127.0.0.1 --port 8080 --dir ./client_data_bob
```
*(Ngay cả khi dùng chung `--dir ./client_data`, dữ liệu của mỗi user vẫn được tách riêng vào thư mục con `<dir>/<username>/` với quyền `0700`/`0600` trên POSIX).*

---

## 2. Kiến trúc 2 lớp của `notes::client`

1. **`ClientSession` (`client.hpp` / `client.cpp`)**:
   - Độc lập hoàn toàn với `std::cin` / `std::cout`; mọi thao tác trả về `ApiResult { ok, http_status, error }`.
   - Quản lý JWT trong RAM (xóa bằng `OPENSSL_cleanse` khi `logout()` hoặc hủy đối tượng) và lưu phiên tại `<dir>/<username>/session.json`.
   - Tự động kiểm tra lại phiên bằng `GET /auth/me` khi khởi động (`resume_saved_session()`); nếu token hết hạn (`401 token expired`), tự động xóa session cũ để người dùng đăng nhập lại mà không crash.
   - Kết nối trực tiếp với `notes::crypto` (Phúc) và `notes::sharing` (My).

2. **Interactive CLI (`src/client/main.cpp`)**:
   - **Menu chưa đăng nhập**: `1. Register`, `2. Login`, `3. Check server health`, `0. Exit`.
   - **Menu đã đăng nhập**:
     `1. Whoami / Session info` · `2. Generate X25519 receive key` · `3. Upload encrypted note` · `4. List my notes` · `5. Download & decrypt note` · `6. Delete note` · `7. Share note (E2EE)` · `8. Open shared note link` · `9. Revoke share link` · `10. Logout` · `0. Exit`.

---

## 3. Cấu trúc lưu trữ cục bộ của Client

```text
client_data/
├── active_user.txt            # Username đăng nhập gần nhất để resume phiên
├── alice/                     # Thư mục riêng của Alice (mode 0700)
│   ├── session.json           # JWT hiện hành (mode 0600, ghi đè "{}" và xóa khi logout)
│   └── keystore.json          # Map note_id -> Base64(32-byte AES-256 file key)
└── bob/                       # Thư mục riêng của Bob
    ├── session.json
    └── keystore.json
```
> **Lưu ý bảo mật khóa nhận X25519 (`receive_keypair_`)**: Theo đúng thiết kế trong `docs/SHARING.md`, cặp khóa X25519 của người nhận **chỉ tồn tại trong RAM** (`EVP_PKEY` unique_ptr), không bao giờ ghi xuống đĩa và tự động bị hủy (`receive_keypair_.reset()`) ngay sau khi giải mã xong 1 share hoặc khi logout.

---

## 4. Quy trình Chia sẻ E2EE 5 bước (khớp 100% `docs/SHARING.md`)

Do X25519 thuần không tự xác thực danh tính và server không đóng vai trò CA phân phối khóa công khai, hai bên xác thực khóa công khai qua kênh ngoài băng tần (out-of-band):

1. **Bob (Menu 2 — `prepare_receive_key`)**: Xác nhận `user_id` qua `GET /auth/me`, gọi `sharing::generate_keypair()` tạo cặp khóa X25519 trong RAM, xuất `{recipient_id, recipient_public_b64}` gửi cho Alice qua kênh xác thực. Giữ client mở để đợi nhận link.
2. **Alice (Menu 3 — `upload_note`)**: Mã hóa tập tin bằng `crypto::prepare_upload_payload` (AES-256-GCM, khóa 256-bit mới, `AAD = filename`), gửi `POST /notes`, lưu khóa vào `keystore.json` và `secure_zero` khóa trong RAM.
3. **Alice (Menu 7 — `create_share`)**: Lập `ShareContext{note_id, alice_id, bob_id}`, gọi `sharing::prepare_share_payload(...)` (tự đọc `file_key` từ `keystore.json`, sinh khóa X25519 tạm cho người gửi, dẫn xuất `session_key` bằng HKDF-SHA256 và bọc `file_key` bằng AES-256-GCM), gửi `POST /shares` (TTL `1..2592000` giây). Gửi `{share_url, note_id, sender_id, sender_public_b64}` cho Bob qua kênh xác thực.
4. **Bob (Menu 8 — `open_share`)**: Gọi `GET /shares/:token` kèm JWT của Bob, truyền response + `receive_keypair_` + `expected_sender_public_b64` + `ShareContext` vào `sharing::decrypt_shared_note(...)`. Nếu cả 2 tầng xác thực GCM (envelope khóa + nội dung tập tin với `AAD = filename`) thành công, ghi plaintext ra file đích, gọi `crypto::secure_zero` xóa vùng đệm và hủy ngay `receive_keypair_`.
5. **Alice (Menu 9 — `revoke_share` / Menu 6 — `delete_note`)**: Thu hồi quyền truy cập share bằng `DELETE /shares/:token` (`204`, lần truy cập sau của Bob nhận `410 Gone`) hoặc xóa note gốc bằng `DELETE /notes/:id` (SQLite `ON DELETE CASCADE` tự xóa mọi share liên quan, truy cập sau nhận `404`).

---

## 5. Hướng dẫn đóng gói bài nộp (`.zip`)

Theo quy định nộp bài Lab02, file nén `.zip` chỉ bao gồm **đúng 3 thư mục** sạch (`project_02_source`, `project_02_report`, `project_02_test`), **tuyệt đối không** kèm thư mục/file sinh ra lúc chạy (`build/`, `data/`, `client_data/`, `*.o`, `*.d`, `*.db`, `.DS_Store`):

```sh
# Chạy từ thư mục gốc secure-note-sharing:
make clean
rm -rf build data client_data client-data project_02_source/build project_02_source/data project_02_source/client_data

zip -r project_02.zip project_02_source project_02_report project_02_test \
    -x "*/build/*" "*/data/*" "*/client_data/*" "*/client-data/*" \
       "*.o" "*.d" "*.exe" "*.db" "*/.DS_Store"
```

Kiểm tra nhanh nội dung gói nộp trước khi gửi:
```sh
unzip -l project_02.zip
```
