# Sharing API (module Sharing — Khang)

Chia sẻ ghi chú đã mã hóa giữa hai người dùng mà **server không bao giờ thấy file key hay plaintext**.
Code: `include/notes/sharing.hpp`, `src/sharing/sharing.cpp`. Test: `../project_02_test/sharing_test.cpp`.

## 1. Thuật toán

| Mục đích | Thuật toán (OpenSSL 3 EVP) | Ghi chú |
|---|---|---|
| Danh tính người dùng | **Ed25519** (`EVP_PKEY_ED25519`, `EVP_DigestSign/Verify`) | private key chỉ nằm ở client |
| Trao đổi khóa | **X25519** (`EVP_PKEY_X25519`, `EVP_PKEY_derive`) | ephemeral mỗi lần share; loại bỏ kết quả toàn 0 (điểm bậc nhỏ) |
| Chống MITM | Chữ ký Ed25519 lên X25519 public key + context | **verify trước**, rồi mới tính DH |
| Khóa phiên | **HKDF-SHA256** (`EVP_KDF "HKDF"`) | `salt` = 2 public key sắp xếp; `info` = `"secure-note-sharing/v1/session-key|" + context` |
| Bọc file key | **AES-256-GCM** | nonce ngẫu nhiên 12 byte, tag 16 byte, AAD = `"secure-note-sharing/v1/file-key|" + context` |
| Share token | `RAND_bytes(32)` → base64url (43 ký tự) | DB chỉ lưu `hex(SHA-256(token))` |
| Xóa khóa | `OPENSSL_cleanse` (`secure_wipe`, `KeyPair` destructor, `WipeGuard`) | shared secret, session key, private key |

`context = share_context(note_id, sender, recipient)` = `"note=<id>|from=<sender>|to=<recipient>"` (username viết thường).
Context được đưa vào **cả** chữ ký, HKDF `info` và GCM AAD ⇒ một envelope không thể bị "gắn" sang note/người khác.

## 2. Luồng Alice chia sẻ note cho Bob

```mermaid
sequenceDiagram
    participant A as Alice (client)
    participant S as Server
    participant B as Bob (client)
    B->>B: identity Ed25519 (IK_B), exchange key X25519 (XK_B), sig_B = Sign(IK_B, XK_B)
    B->>S: PUT /keys/identity {IK_B.pub, XK_B.pub, sig_B}
    S->>S: verify sig_B, lưu public keys (user_keys)
    A->>S: GET /keys/bob
    S-->>A: IK_B.pub, XK_B.pub, sig_B, fingerprint
    A->>A: verify sig_B bằng IK_B.pub (so fingerprint ngoài kênh)
    A->>A: EK_A ephemeral X25519, sig_A = Sign(IK_A, EK_A.pub || context)
    A->>A: ss = X25519(EK_A, XK_B) → session_key = HKDF(ss)
    A->>A: wrapped = AES-256-GCM(session_key, file_key, AAD=context)
    A->>S: POST /shares {note_id, recipient:"bob", ttl_seconds, max_views, wrapped_key: envelope}
    S-->>A: 201 {share_token} (DB chỉ lưu SHA-256(token))
    A-->>B: gửi link /shares/<token> (kênh bất kỳ)
    B->>S: GET /shares/<token> + JWT của Bob
    S->>S: token tồn tại? chưa revoke? chưa hết hạn? còn lượt xem? đúng recipient? → view_count+1 (atomic)
    S-->>B: ciphertext note + envelope + owner
    B->>S: GET /keys/alice
    B->>B: verify sig_A bằng IK_A.pub → ss = X25519(XK_B, EK_A.pub) → HKDF → unwrap → file_key
    B->>B: giải mã ciphertext note bằng file_key (module crypto của My)
```

Envelope (`wrapped_key`) do `seal_file_key()` tạo, server lưu nguyên văn và không thể mở:

```json
{
  "v": 1, "scheme": "X25519+Ed25519/HKDF-SHA256/AES-256-GCM", "alg": "AES-256-GCM",
  "sender_ephemeral_pubkey": "<b64 32B>", "sender_signature": "<b64 64B>",
  "recipient_exchange_pubkey": "<b64 32B>",
  "nonce": "<b64 12B>", "ciphertext": "<b64>", "tag": "<b64 16B>"
}
```

> **Vì sao cần exchange key X25519 đã ký?** X25519 thuần cần cả hai bên online cùng lúc. Bob công bố sẵn một X25519
> public key có chữ ký Ed25519 (giống "signed pre-key" của Signal) để Alice chia sẻ khi Bob offline. Phía Alice vẫn dùng
> khóa **ephemeral mới cho mỗi share**. Hạn chế: nếu private exchange key của Bob lộ, các envelope cũ gửi cho Bob bị lộ
> (forward secrecy chỉ một phía) ⇒ khuyến nghị Bob xoay vòng exchange key định kỳ bằng `PUT /keys/identity`.

## 3. API C++ cho client (Phúc / My)

```cpp
#include "notes/sharing.hpp"
namespace sh = notes::sharing;

// Đăng ký (một lần, lưu private key cục bộ — phần key management của My)
sh::KeyPair identity = sh::generate_identity_keypair();      // Ed25519
sh::KeyPair exchange = sh::generate_x25519_keypair();        // X25519
sh::SignedPublicKey xk = sh::sign_x25519_public_key(identity, exchange.public_key, sh::kExchangeKeyContext);
// PUT /keys/identity {identity_pubkey: b64(identity.public_key), exchange_pubkey: b64(xk.public_key),
//                     exchange_signature: b64(xk.signature)}

// Alice chia sẻ
std::string ctx = sh::share_context(note_id, "alice", "bob");
std::string envelope = sh::seal_file_key(alice_identity, bob_identity_pub, bob_signed_exchange, file_key, ctx);
// POST /shares {..., "wrapped_key": json::parse(envelope)}

// Bob mở
std::optional<std::string> file_key = sh::open_file_key(bob_exchange, alice_identity_pub, wrapped_key_json, ctx);
if (!file_key) { /* chữ ký sai / bị sửa / sai người: từ chối */ }
```

Hàm cấp thấp (dùng cho test, báo cáo): `ed25519_sign/verify`, `x25519_shared_secret`, `hkdf_sha256`,
`derive_session_key`, `authenticated_session_key`, `derive_exchange`/`run_exchange`, `wrap_file_key`/`unwrap_file_key`,
`WrappedKey::to_json/from_json`, `identity_fingerprint`, `secure_wipe`.
Quy ước lỗi: tham số sai kích thước → `std::invalid_argument`; lỗi nội bộ OpenSSL → `std::runtime_error`;
xác thực thất bại (chữ ký/tag sai) → `std::nullopt` hoặc `false` (không ném ngoại lệ).

## 4. HTTP routes

Mọi lỗi có dạng `{"error": "..."}`, header `Cache-Control: no-store`. Khóa/chữ ký trong JSON là **Base64 chuẩn**.

### PUT /keys/identity (JWT)
```json
{"identity_pubkey": "<b64 32B>", "exchange_pubkey": "<b64 32B>", "exchange_signature": "<b64 64B>"}
```
`exchange_*` tùy chọn nhưng phải đi cùng nhau; server kiểm tra chữ ký (context `kExchangeKeyContext`).
200 `{user_id, username, identity_pubkey, exchange_pubkey, fingerprint, updated_at}` · 400 dữ liệu sai · 401.

### GET /keys/:username (JWT)
200 `{user_id, username, identity_pubkey, exchange_pubkey, exchange_signature, fingerprint, updated_at}` ·
404 user không tồn tại hoặc chưa đăng ký khóa · 401.

### POST /shares (JWT, chỉ owner của note)
```json
{"note_id": "<32 hex>", "recipient": "bob", "ttl_seconds": 3600, "max_views": 3, "wrapped_key": { ... }}
```
- `ttl_seconds`: số nguyên 1..604800 (7 ngày). `max_views`: tùy chọn, 1..1000000 (`null` = không giới hạn).
- `recipient`: tùy chọn; nếu có, chỉ user đó (đăng nhập) mở được link. Không có = link công khai (ai có token đều mở).
- `wrapped_key`: object JSON khác rỗng, ≤ 8 KiB, server coi là opaque.

201 `{share_token, share_path, note_id, recipient, expires_at, max_views, created_at}` + `Location` ·
400 sai field · 401 · 404 note không tồn tại/không phải của bạn hoặc recipient không tồn tại · 413.

### GET /shares/:token (JWT bắt buộc nếu share có recipient)
Thứ tự kiểm tra: định dạng token → tồn tại → `revoked` → `unix_now() < expires_at` → `view_count < max_views`
→ recipient khớp JWT → `UPDATE ... view_count = view_count + 1 WHERE ...` (kiểm tra lại mọi điều kiện trong cùng câu lệnh).

200 `{note:{id, filename, size, metadata, created_at}, ciphertext, wrapped_key, owner:{id, username}, recipient, expires_at, views_left}`
(`views_left = null` nếu không giới hạn) · 404 không tồn tại / note đã xóa · 410 revoked / expired / hết lượt ·
401 thiếu JWT (share có recipient) · 403 sai người nhận.

### DELETE /shares/:token (JWT, chỉ owner)
204 đã thu hồi (idempotent) · 404 không tồn tại **hoặc không phải share của bạn** (không tiết lộ) · 401.

## 5. Cơ sở dữ liệu (tạo bằng `storage().with_db`, chỉ prepared statements)

```sql
user_keys(user_id PK -> users(id) ON DELETE CASCADE, identity_pubkey, exchange_pubkey, exchange_signature, updated_at)
shares(id PK, note_id -> notes(id) ON DELETE CASCADE, token_hash UNIQUE, owner_id -> users(id) ON DELETE CASCADE,
       recipient_id NULL -> users(id) ON DELETE CASCADE, wrapped_key_json, expires_at, max_views NULL,
       view_count DEFAULT 0, revoked 0/1, created_at)
```
Xóa note (`DELETE /notes/:id`) ⇒ mọi share của note tự mất (cần `PRAGMA foreign_keys = ON`, Storage đã bật).

## 6. Kế thừa từ Lab01 và phần viết mới

| Lab01 (`lab01-diffie-hellman-main`) | Lab02 | Lý do |
|---|---|---|
| Tách module `dh.h / dh.cpp`, header khai báo API + comment | **Kế thừa**: `sharing.hpp` khai báo API, `sharing.cpp` cài đặt | dễ review, dễ test riêng |
| `derive_exchange(p, g, a, b)` tính cả hai phía Alice/Bob để kiểm tra | **Kế thừa ý tưởng**: `derive_exchange(...)` / `run_exchange(...)` trả `ExchangeResult{alice_session_key, bob_session_key}` | test "hai bên ra cùng khóa" |
| Validate tham số, ném `std::invalid_argument` kèm tên hàm | **Kế thừa** (`require_size`, kiểm tra kích thước khóa, TTL...) | lỗi rõ ràng, fail sớm |
| Test vector cố định, kết quả tất định | **Kế thừa**: RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 5869 (HKDF) | chứng minh cài đặt đúng chuẩn |
| DH modulo safe prime 512-bit tự viết (`uint512_t`, Miller–Rabin) | **Viết mới bằng X25519** (OpenSSL) | 512-bit đã bị phá được (Logjam); bigint tự viết không constant-time ⇒ rò rỉ qua timing |
| DH thuần, không xác thực | **Viết mới**: chữ ký Ed25519 lên khóa X25519 + context, verify trước khi DH | DH thuần bị MITM thay public key |
| Dùng trực tiếp shared secret | **Viết mới**: HKDF-SHA256 với salt/info | shared secret không đồng đều, cần tách miền khóa |
| PRNG riêng (SHAKE/`fips202` + `/dev/urandom`) | **Viết mới**: OpenSSL DRBG (`EVP_PKEY_keygen`, `RAND_bytes` qua `enc::random_bytes`) | CSPRNG đã kiểm định, đa nền tảng |
| Không có xóa khóa | **Viết mới**: `OPENSSL_cleanse` | giảm thời gian khóa nằm trong RAM |

## 7. Giới hạn đã biết / khuyến nghị

- **Tin cậy khóa công khai**: server phân phối public key, nên một server độc hại vẫn có thể đưa khóa giả *lúc đăng ký đầu tiên*.
  Biện pháp: so `fingerprint` ngoài kênh (TOFU — trust on first use), client nên ghim (pin) fingerprint đã thấy.
- **Token trong log**: logger của server ghi `req.path`, tức `/shares/<token>`. Nên che token trong logger (phần server)
  hoặc chạy `--quiet`. DB thì an toàn vì chỉ lưu hash.
- **Link công khai** (không `recipient`): ai có token đều tải được ciphertext + envelope, nhưng không mở được envelope nếu
  không có private exchange key của người nhận dự kiến.
- **Hết hạn không thu hồi bản đã tải** (đúng CONTRACT): chỉ chặn truy cập mới.
- **HTTP thuần trên localhost**: cần TLS trước khi chạy qua mạng (token là bearer secret).
