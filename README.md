# Secure Note Sharing (Lab02)

Ứng dụng chia sẻ ghi chú bảo mật, nhóm 4 người, C++17. Module server (xác thực, JWT, API ghi chú) đã chạy được; xem `project_02_source/docs/API.md`.

## Yêu cầu
- Git, compiler C++17 (Clang hoặc GCC), Make.
- macOS: `xcode-select --install` (nếu chưa có compiler).
- Linux (Debian/Ubuntu): `sudo apt install build-essential git`.
- Thư viện: OpenSSL 3 (libcrypto) và SQLite 3. cpp-httplib và nlohmann/json đã nằm sẵn trong `project_02_source/third_party/`. Danh sách phiên bản: `project_02_source/requirements.txt`.
- macOS (kể cả Big Sur): `bash project_02_source/scripts/setup_macos.sh` (cài Command Line Tools và build OpenSSL 3.5 LTS vào `~/.local/openssl-3.5`, khoảng 15-30 phút, chỉ một lần).
- Ubuntu/Debian: `sudo apt install build-essential libssl-dev libsqlite3-dev`.
- Nếu OpenSSL nằm chỗ khác: `make OPENSSL_PREFIX=/duong/dan/openssl`.

## Build và test
Tại thư mục gốc:
```sh
make
make test
./build/server
./build/client
```
`./build/server` chạy HTTP server ở `http://127.0.0.1:8080` (dữ liệu trong `./data`, `--help` để xem tùy chọn). Client hiện vẫn là starter.
`make clean` xóa thư mục build. Có thể dùng `make CXX=clang++` hoặc `make CXX=g++`.

## Phân công
| Thành viên | Branch | Phần chính |
|---|---|---|
| Khôi Vũ | feature/server-auth | Server, Authentication, File API |
| My | feature/file-encryption | AES, file encryption, client key storage |
| Phúc | feature/client | Client, CLI/GUI, HTTP, integration |
| Khang | feature/secure-sharing | Diffie-Hellman, URL, expiry, revocation |

## Workflow Git
- main: phiên bản ổn định/nộp bài.
- develop: nhánh tích hợp chung.
- Mỗi người checkout branch của mình từ develop; dùng pull request vào develop.
- Merge nhỏ theo từng module, không đợi đến ngày cuối.
- Không commit khóa, token, mật khẩu, dữ liệu người dùng hoặc thư mục build.
- Chỉ merge vào main sau khi chạy kiểm thử và review.

## Cấu trúc
- `project_02_source/`: mã nguồn và tài liệu thiết kế.
- `project_02_test/`: file hỗ trợ kiểm thử.
- `project_02_report/`: báo cáo PDF.
- `project_02_source/docs/CONTRACT.md`: API đề xuất cần thống nhất.
- `project_02_source/docs/TASKS.md`: phân công và mốc tiến độ.

Khi nộp, đóng gói đúng ba thư mục theo đề (đặt tên ZIP theo MSSV và thứ tự danh sách lớp). Makefile nằm sẵn trong project_02_source để bản nộp vẫn build được; xem hướng dẫn trong project_02_source/README.md.
