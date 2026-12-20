# Test
`make test` ở root chạy `smoke_test` (build/link) và `server_test.cpp` (module server).
Chạy riêng một nhóm test: `./build/server_test jwt` (lọc theo tên).

## server_test.cpp (đã có)
- Mã hóa Base64/Base64url: round-trip, từ chối dữ liệu sai.
- Mật khẩu: verify đúng/sai, salt ngẫu nhiên, pepper, định dạng lưu, re-hash.
- JWT: hợp lệ, hết hạn, sai secret, sửa payload, sửa chữ ký, `alg=none`/`HS512`, claims sai, token hỏng, secret ngắn.
- Lưu trữ: tài khoản trùng (không phân biệt hoa thường), quyền sở hữu, xóa file, dữ liệu còn sau khi khởi động lại.
- HTTP API (server thật trên port ngẫu nhiên): đăng ký, đăng nhập, thiếu/sai/hết hạn token, upload/list/download/delete,
  người dùng khác không đọc/xóa được, giới hạn kích thước, id sai, route không tồn tại.
Cần bổ sung test thật:
- auth: đăng ký, đăng nhập, mật khẩu sai, tài khoản trùng, token hết hạn.
- encryption: round-trip, sai khóa, ciphertext bị sửa, bảo vệ khóa.
- sharing: trao đổi khóa, khóa phiên, link còn hạn/hết hạn/hủy, người nhận sai.
- integration: hai tài khoản thật, upload/list/download/share/revoke/delete.
