# Secure Sharing — My

## Build and run

Uses existing OpenSSL 3, SQLite, cpp-httplib, nlohmann/json; no new dependency. From repo root:

```sh
make test
./build/sharing_test
```

From `project_02_source`, use `make test` and `./build/sharing_test` instead. The test starts the actual HTTP server on an ephemeral localhost port, creates temporary accounts/notes, and cleans them up. CLI integration is Khang's module; these APIs work independently.

## Protocol and handoff to Khang

1. Bob logs in, obtains his ID from `GET /auth/me`, and calls `generate_keypair()` on **his client**. Encode `public_key(pair)` with existing `enc::base64_encode`; send Bob's ID and public key to Alice over an authenticated out-of-band channel (e.g. verified direct exchange). Keep the pair alive locally until decryption. Never publish the private key.
2. Alice has the note ID and her ID; use `ShareContext{note_id, alice_id, bob_id}`. Call `prepare_share_payload(context, bob_public_b64, owner_keystore_path, ttl_seconds)`. It loads Phuc's AES file key locally, generates a fresh X25519 sender key, derives an HKDF-SHA256 session key, wraps the file key using the existing AES-256-GCM function, and returns a JSON request and sender public key Base64.
3. POST the returned JSON to `/shares` with Alice's JWT. Send the URL, Alice's ID, note ID and sender public key to Bob over the same authenticated channel. The URL is a path; prefix it with the application's configured origin.
4. Bob GETs the share path with Bob's JWT. Pass the response body, his still-live key pair, Alice's verified sender public key and the expected context to `decrypt_shared_note`. It returns plaintext bytes only if both layers of authentication/decryption succeed. Write bytes to a location chosen by Bob; then call `crypto::secure_zero` and destroy the key pair (`pair.reset()`). For another share, create a new recipient key pair.
5. Alice may DELETE the share path with her JWT. Only an authorized recipient can retrieve a valid share. Server rejects future download requests after expiry/revocation; local copies cannot be withdrawn.

The out-of-band check is essential: X25519 alone does not authenticate a peer. The CLI must preserve these checks, not trust unverified keys supplied by the same server. This implementation does not add a user public-key directory or private-key persistence; the receiver needs to keep the in-memory pair alive. If the client closes before receiving, arrange a new exchange.

## HTTP API

All endpoints require `Authorization: Bearer <JWT>`. Existing server error format `{"error":"..."}`.

### POST /shares (owner)

Request:
```json
{
  "note_id": "<32 lowercase hex from POST /notes>",
  "recipient_id": 2,
  "ttl_seconds": 600,
  "envelope": {
    "alg": "notes-share-x25519-hkdf-sha256-aes256gcm-v1",
    "sender_public": "<32 bytes Base64>",
    "recipient_public": "<32 bytes Base64>",
    "nonce": "<12 bytes Base64>",
    "ciphertext": "<32 bytes Base64: wrapped file key>",
    "tag": "<16 bytes Base64>"
  }
}
```
The client helper creates this JSON; do not manually construct crypto fields. TTL 1–2,592,000 seconds (30 days). Recipient must exist and differ from owner.

- 201: `{"token":"<64 lowercase hex>","url":"/shares/<token>","expires_at":<Unix seconds>}`, Location header.
- 400 invalid fields / envelope / TTL; 401 invalid JWT; 404 no matching owned note or recipient; 413 oversized body.

### GET /shares/:token (recipient)

- 200: existing note-download fields (`id, filename, size, metadata, created_at, ciphertext`) plus `owner_id, recipient_id, expires_at, envelope`.
- 401 no/invalid JWT; 404 unknown share, missing note or unrelated account; 410 expired or revoked (only disclosed to intended recipient).
- Cache-Control: no-store. No plaintext or raw AES key is returned.

### DELETE /shares/:token (owner)

- 204 revoked; 401 no/invalid JWT; 404 unknown share, unrelated account or already revoked.
- Note deletion also removes share rows via SQLite foreign-key cascade.

## Security boundaries

- OpenSSL X25519 (ECDH), HKDF-SHA256 and existing AES-GCM, with distinct file key and session key.
- HKDF info and GCM AAD both bind protocol version, note ID, owner/recipient IDs, and both public keys. Wrong key, context or ciphertext causes failure.
- Session key and ECDH shared secret are cleansed after use; sender's ephemeral key is destroyed automatically. Recipient key lives only in the client process and is destroyed after use by the caller.
- Server stores token SHA-256 digest, encrypted key envelope, authorization metadata and expiry, never a raw key. Token paths are redacted from existing server logs. SQLite uses prepared statements, owner check on creation and recipient query on access.
- Server-clock expiry is checked at access time. An in-progress response or already downloaded note cannot be recalled. Expired rows are retained; revoked envelopes are cleared. No background cleanup is implemented.
- Server still uses HTTP on localhost. TLS and a production key identity/trust system are required for network use. This is not a production security audit.
- Existing file keystore and authentication modules are owned by other members and not changed here.

## References
- OpenSSL 3 documentation: https://docs.openssl.org/3.0/man7/EVP_PKEY-X25519/
- HKDF: https://docs.openssl.org/3.0/man7/EVP_KDF-HKDF/
- Existing team API: docs/API.md; AES interface: include/notes/crypto.hpp.
