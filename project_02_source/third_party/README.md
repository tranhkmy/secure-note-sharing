# Third-party headers (vendored)

| Library | Version | File | License | Source |
|---|---|---|---|---|
| cpp-httplib | 0.60.1 | `httplib.h` | MIT (header of the file) | https://github.com/yhirose/cpp-httplib/releases/tag/v0.60.1 |
| nlohmann/json | 3.11.3 | `nlohmann/json.hpp` | MIT (SPDX header in the file) | https://github.com/nlohmann/json/releases/tag/v3.11.3 |

Both are header-only and copied unchanged, so nothing has to be downloaded to build.
They are included with `-isystem third_party` so their internal warnings do not drown ours.
httplib is used without `CPPHTTPLIB_OPENSSL_SUPPORT` (plain HTTP on localhost); OpenSSL is only used
for libcrypto (PBKDF2, HMAC, RAND).
