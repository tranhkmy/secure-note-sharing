# Test
`make test` ở root hiện chỉ kiểm tra build/link starter.
Cần bổ sung test thật:
- auth: đăng ký, đăng nhập, mật khẩu sai, tài khoản trùng, token hết hạn.
- encryption: round-trip, sai khóa, ciphertext bị sửa, bảo vệ khóa.
- sharing: trao đổi khóa, khóa phiên, link còn hạn/hết hạn/hủy, người nhận sai.
- integration: hai tài khoản thật, upload/list/download/share/revoke/delete.
