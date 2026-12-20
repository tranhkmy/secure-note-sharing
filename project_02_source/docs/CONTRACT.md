# Contract đề xuất (thống nhất ngày 1)

Các route /auth và /notes đã triển khai; định dạng chi tiết, status code và cách gắn thêm route chia sẻ nằm trong docs/API.md. Các route /shares vẫn là đề xuất.

## API dự kiến

| Method | Route | Trách nhiệm |
|---|---|---|
| POST | /auth/register | Khôi Vũ |
| POST | /auth/login | Khôi Vũ |
| GET | /auth/me | Khôi Vũ |
| POST | /notes | Khôi Vũ |
| GET | /notes | Khôi Vũ |
| GET | /notes/:id | Khôi Vũ |
| DELETE | /notes/:id | Khôi Vũ |
| POST | /shares | Khang |
| GET | /shares/:token | Khang |
| DELETE | /shares/:token | Khang |

Phúc viết client gọi API. My cung cấp giao diện hàm encrypt/decrypt và cơ chế truy xuất khóa cá nhân. Khang và My thống nhất cách bọc khóa tập tin bằng khóa phiên; bổ sung endpoint phục vụ trao đổi khóa sau khi thống nhất quy trình.

## Các nguyên tắc
- Mật khẩu lưu dạng password hash, không lưu plaintext; thống nhất thuật toán/thư viện.
- API ghi chú xác thực token, kiểm tra owner; API chia sẻ kiểm tra hạn và người nhận theo thiết kế.
- Tập tin mã hóa tại client; server không nhận khóa AES gốc hoặc nội dung plaintext.
- Phân biệt authentication token, share token, file key và session key.
- Thiết kế trao đổi khóa có xác thực; không coi DH thuần túy là đủ chống giả mạo khóa công khai.
- Server kiểm tra hết hạn bằng thời gian của server. Hết hạn URL không thu hồi bản sao đã tải.
- Chỉ thử nghiệm trên localhost trong giai đoạn đầu, không công bố ra Internet.
- Chốt cơ chế bảo vệ mật khẩu, token, private key, khóa phiên, lỗi và TLS trước khi mở rộng sang LAN.
