# Server API (module Server & Authentication)

Base URL: `http://127.0.0.1:8080` (localhost only by default). All bodies are JSON (`Content-Type: application/json`).
Every error has the form `{"error": "<message>"}`. Responses carry `Cache-Control: no-store`.

## Running the server

```sh
cd project_02_source
make
./build/server                      # http://127.0.0.1:8080, data in ./data
./build/server --port 9000 --data /tmp/notes-data --quiet
```

| Option / variable | Meaning | Default |
|---|---|---|
| `--host` | address to listen on | `127.0.0.1` |
| `--port` | TCP port | `8080` |
| `--data` | data directory | `./data` |
| `--quiet` | do not log requests | logging on |
| `JWT_SECRET` | HMAC key for tokens (>= 32 bytes) | generated once in `<data>/secrets/jwt_secret` |
| `NOTES_PEPPER` | password pepper | generated once in `<data>/secrets/pepper` |

`data/` is in `.gitignore`: never commit it (it holds the database, the secrets and the ciphertexts).

## Authentication

### POST /auth/register
Request: `{"username": "alice", "password": "password123"}`
- username: 3-32 characters `A-Z a-z 0-9 _ . -`, unique without regard to case.
- password: 8-128 bytes.

| Status | Body |
|---|---|
| 201 | `{"id": 1, "username": "alice"}` |
| 400 | missing field, invalid username, password too short/long, body is not JSON |
| 409 | username already exists |

### POST /auth/login
Request: `{"username": "alice", "password": "password123"}`

| Status | Body |
|---|---|
| 200 | `{"token": "<JWT>", "token_type": "Bearer", "expires_in": 3600, "user": {"id": 1, "username": "alice"}}` |
| 400 | missing field |
| 401 | `{"error": "invalid username or password"}` (same message for unknown user and wrong password) |

Send the token on every protected route: `Authorization: Bearer <JWT>`.
When it expires (1 hour) the routes answer 401 `token expired`: log in again.

### GET /auth/me  (token)
200 `{"id": 1, "username": "alice"}`. Useful for the client to check a saved token.

Errors on every protected route: 401 with `WWW-Authenticate: Bearer` and one of
`missing bearer token`, `malformed token`, `unsupported algorithm`, `invalid signature`, `token expired`,
`invalid claims`, `unknown user`.

## Notes (encrypted files)

The server never sees plaintext or AES keys. The client encrypts the file, then uploads the
ciphertext as Base64 plus any metadata it needs to decrypt later (nonce, tag, wrapped key...).
The server stores `metadata` as-is and returns it unchanged.

### POST /notes  (token)
```json
{
  "filename": "report.pdf",
  "ciphertext": "<standard Base64 with padding>",
  "metadata": {"alg": "AES-256-GCM", "nonce": "...", "wrapped_key": "..."}
}
```
- filename: 1-255 bytes, no control characters, no `/` or `\`.
- ciphertext: non-empty, at most 10 MiB after Base64 decoding.
- metadata: optional JSON object, at most 64 KiB.

| Status | Body |
|---|---|
| 201 | `{"id": "<32 hex>", "filename": "report.pdf", "size": 12345, "metadata": {...}, "created_at": 1700000000}` and header `Location: /notes/<id>` |
| 400 | invalid field |
| 401 | token problem |
| 413 | note or metadata too large |

### GET /notes  (token)
200 `{"notes": [ {id, filename, size, metadata, created_at}, ... ]}`: only the caller's notes, newest first,
without ciphertext.

### GET /notes/:id  (token)
200 `{id, filename, size, metadata, created_at, "ciphertext": "<Base64>"}`.
404 if the note does not exist **or belongs to another user** (the server does not reveal which).

### DELETE /notes/:id  (token)
204 with an empty body. 404 if it does not exist or is not the caller's. The ciphertext file is deleted too.

### GET /health
200 `{"status": "ok"}` (no token).

## Example with curl

```sh
curl -s -X POST localhost:8080/auth/register -d '{"username":"alice","password":"password123"}'
TOKEN=$(curl -s -X POST localhost:8080/auth/login -d '{"username":"alice","password":"password123"}' \
        | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
curl -s -X POST localhost:8080/notes -H "Authorization: Bearer $TOKEN" \
     -d '{"filename":"a.txt","ciphertext":"aGVsbG8=","metadata":{"alg":"AES-256-GCM"}}'
curl -s localhost:8080/notes -H "Authorization: Bearer $TOKEN"
```

## For the other modules

**Client (Phúc).** `third_party/httplib.h` also contains an HTTP client: `httplib::Client cli("127.0.0.1", 8080);`.
JSON via `nlohmann/json.hpp`. Base64 helpers: `notes::server::enc::base64_encode/decode`
in `include/notes/server/encoding.hpp` (only needs libcrypto).

**Encryption (My).** Put whatever is needed to decrypt into `metadata` (it is opaque to the server).
Recommended: AES-256-GCM, random 12-byte nonce per note, random 256-bit key per note.

**Sharing (Khang).** Add routes to the same server instead of starting a second one:
```cpp
// e.g. in src/sharing/... a function called from NoteServer::register_routes()
void register_share_routes(notes::server::NoteServer& app);
//   app.http().Post("/shares", [&app](const httplib::Request& req, httplib::Response& res) {
//       auto user = app.authenticate(req, res);   // 401 already written if nullopt
//       if (!user) return;
//       auto note = app.storage().get_note_for_owner(id, user->id);  // ownership check
//       ...
//   });
```
- Extra tables: `app.storage().with_db([](sqlite3* db) { /* CREATE TABLE IF NOT EXISTS shares ... */ });`
  Reference notes by `notes(id)` with `ON DELETE CASCADE` so deleting a note also removes its shares.
- `storage().get_note(id)` (no owner check) and `storage().read_blob(id)` serve the ciphertext to a valid share link.
- Use the server clock (`notes::server::unix_now()`) for expiry. Share tokens must be random
  (`enc::random_bytes(32)`) and are a different thing from the login JWT.

## Security design summary

| Topic | Choice |
|---|---|
| Password storage | PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte random salt per user, pepper (HMAC-SHA256 key kept outside the DB); stored as `pbkdf2-sha256$<iter>$<salt>$<hash>`; constant-time comparison; automatic re-hash when the iteration count is raised |
| Login | same error and same time cost for unknown user and wrong password |
| Session token | JWT HS256 signed with a 256-bit secret; header `alg` must be `HS256` (`none` and others rejected); signature checked before claims; `iss`, `sub`, `iat`, `exp`, `jti`; 1 hour lifetime; user must still exist |
| Authorization | every note query filters by owner; foreign notes look like missing notes (404) |
| Storage | SQLite with prepared statements only (no SQL injection); ciphertext files named by random 128-bit id, never by user input (no path traversal); data directory mode 0700, secrets 0600 |
| Input limits | body size, filename, metadata, password length, token length |
| Transport | plain HTTP bound to 127.0.0.1; TLS needed before using it over a network |
