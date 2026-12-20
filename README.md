# Secure Note Sharing (Lab02)

Starter repo cho nhóm 4 người, C++17. Đây chỉ là bộ khung buildable, chưa triển khai chức năng ứng dụng.

## Yêu cầu
- Git, compiler C++17 (Clang hoặc GCC), Make.
- macOS: `xcode-select --install` (nếu chưa có compiler).
- Linux (Debian/Ubuntu): `sudo apt install build-essential git`.
- Cần thống nhất thư viện mật mã, HTTP, JWT và lưu trữ trước khi triển khai. Đề cho phép dùng thư viện chuẩn/phổ biến. OpenSSL là một lựa chọn đề xuất cho AES-GCM/ECDH; starter chưa phụ thuộc thư viện bên ngoài.

## Build và test
Tại thư mục gốc:
```sh
make
make test
./build/server
./build/client
```
Hai chương trình hiện chỉ in trạng thái starter rồi thoát, chưa kết nối mạng.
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
