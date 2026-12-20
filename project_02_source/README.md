# Build from submission
C++17, compiler Clang/GCC, Make, OpenSSL 3, SQLite 3 (xem `requirements.txt`; macOS: `bash scripts/setup_macos.sh`). Giữ `project_02_test/` cùng cấp với `project_02_source/`.

```sh
cd project_02_source
make
make test
./build/server
./build/client
```

`make test` chạy smoke test và `server_test` (29 test cho băm mật khẩu, JWT, lưu trữ và HTTP API). API của server: docs/API.md. Xem thêm docs/CONTRACT.md và docs/TASKS.md.
