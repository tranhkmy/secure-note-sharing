// Tests for the sharing module: authenticated X25519/Ed25519 exchange, HKDF, AES-GCM key wrapping
// and the /keys + /shares HTTP routes on a real server bound to a random port.
// Build and run from project_02_source:  make test   (or: make build/sharing_test && ./build/sharing_test)
#include "notes/server.hpp"
#include "notes/server/app.hpp"
#include "notes/server/encoding.hpp"
#include "notes/server/storage.hpp"
#include "notes/sharing.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>
#include <sqlite3.h>

#include <atomic>
#include <filesystem>
#include <functional>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace notes::server;
namespace sh = notes::sharing;
using json = nlohmann::json;
namespace fs = std::filesystem;

// ---- Minimal test framework (same as server_test.cpp) -----------------------------------
namespace {
int g_failures = 0;
int g_checks = 0;
std::vector<std::pair<std::string, std::function<void()>>>& registry() {
    static std::vector<std::pair<std::string, std::function<void()>>> tests;
    return tests;
}
struct Register {
    Register(const char* name, std::function<void()> fn) { registry().emplace_back(name, std::move(fn)); }
};
}  // namespace

#define TEST(name)                                 \
    static void name();                            \
    static const Register reg_##name(#name, name); \
    static void name()

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        ++g_checks;                                                                      \
        if (!(cond)) {                                                                   \
            ++g_failures;                                                                \
            std::cerr << "  FAIL " << __FILE__ << ':' << __LINE__ << ": " #cond << '\n'; \
        }                                                                                \
    } while (0)

#define CHECK_EQ(a, b)                                                                                 \
    do {                                                                                               \
        ++g_checks;                                                                                    \
        const auto va = (a);                                                                           \
        const auto vb = (b);                                                                           \
        if (!(va == vb)) {                                                                             \
            ++g_failures;                                                                              \
            std::cerr << "  FAIL " << __FILE__ << ':' << __LINE__ << ": " #a " == " #b " (got " << va \
                      << " vs " << vb << ")\n";                                                        \
        }                                                                                              \
    } while (0)

namespace {
std::string unhex(const std::string& hex) { return *enc::hex_decode(hex); }

std::string flip_byte(std::string s, std::size_t index = 0) {
    s[index] = static_cast<char>(s[index] ^ 0x01);
    return s;
}

template <typename Fn>
bool throws_invalid_argument(Fn&& fn) {
    try {
        fn();
    } catch (const std::invalid_argument&) {
        return true;
    }
    return false;
}
}  // namespace

// =========================================================================================
// Fixed test vectors (Lab01 idea: deterministic known-answer tests)
// =========================================================================================
TEST(x25519_rfc7748_vector) {
    // RFC 7748 section 6.1
    const auto alice = sh::x25519_keypair_from_private(
        unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
    const auto bob = sh::x25519_keypair_from_private(
        unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"));
    CHECK_EQ(enc::hex_encode(alice.public_key),
             std::string("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    CHECK_EQ(enc::hex_encode(bob.public_key),
             std::string("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
    const std::string expected = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
    CHECK_EQ(enc::hex_encode(sh::x25519_shared_secret(alice.private_key, bob.public_key)), expected);
    CHECK_EQ(enc::hex_encode(sh::x25519_shared_secret(bob.private_key, alice.public_key)), expected);
}

TEST(ed25519_rfc8032_vector) {
    // RFC 8032 section 7.1, TEST 1 (empty message)
    const auto id = sh::identity_keypair_from_private(
        unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
    CHECK_EQ(enc::hex_encode(id.public_key),
             std::string("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
    const std::string sig = sh::ed25519_sign(id.private_key, "");
    CHECK_EQ(enc::hex_encode(sig), std::string("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                                               "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"));
    CHECK(sh::ed25519_verify(id.public_key, "", sig));
    CHECK(!sh::ed25519_verify(id.public_key, "x", sig));
    CHECK(!sh::ed25519_verify(id.public_key, "", flip_byte(sig, 10)));
    CHECK(!sh::ed25519_verify("short", "", sig));
}

TEST(hkdf_rfc5869_vector) {
    // RFC 5869 appendix A.1
    const std::string okm = sh::hkdf_sha256(std::string(22, '\x0b'), unhex("000102030405060708090a0b0c"),
                                            unhex("f0f1f2f3f4f5f6f7f8f9"), 42);
    CHECK_EQ(enc::hex_encode(okm), std::string("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                                               "34007208d5b887185865"));
}

// =========================================================================================
// Authenticated key exchange
// =========================================================================================
TEST(exchange_alice_and_bob_agree) {
    const auto result = sh::run_exchange("note=abc|from=alice|to=bob");
    CHECK(result.alice_session_key.has_value());
    CHECK(result.bob_session_key.has_value());
    if (result.alice_session_key && result.bob_session_key) {
        CHECK_EQ(result.alice_session_key->size(), sh::kSessionKeyBytes);
        CHECK(*result.alice_session_key == *result.bob_session_key);
    }
    // Fixed keys (derive_exchange pattern from Lab01): deterministic, and bound to the context.
    const auto ai = sh::generate_identity_keypair(), ae = sh::generate_x25519_keypair();
    const auto bi = sh::generate_identity_keypair(), be = sh::generate_x25519_keypair();
    const auto r1 = sh::derive_exchange(ai, ae, bi, be, "ctx-1");
    const auto r2 = sh::derive_exchange(ai, ae, bi, be, "ctx-1");
    const auto r3 = sh::derive_exchange(ai, ae, bi, be, "ctx-2");
    CHECK(r1.alice_session_key && r2.alice_session_key && r3.alice_session_key);
    if (r1.alice_session_key && r2.alice_session_key && r3.alice_session_key) {
        CHECK(*r1.alice_session_key == *r2.alice_session_key);
        CHECK(*r1.alice_session_key != *r3.alice_session_key);  // HKDF info separates contexts
    }
    CHECK(sh::run_exchange("x").alice_session_key != sh::run_exchange("x").alice_session_key);  // fresh keys
}

TEST(exchange_rejects_forgery_and_mitm) {
    const std::string ctx = "note=abc|from=alice|to=bob";
    const auto alice_x = sh::generate_x25519_keypair();
    const auto bob_id = sh::generate_identity_keypair();
    const auto bob_x = sh::generate_x25519_keypair();
    const auto bob_signed = sh::sign_x25519_public_key(bob_id, bob_x.public_key, ctx);
    CHECK(sh::authenticated_session_key(alice_x, bob_id.public_key, bob_signed, ctx).has_value());

    // Tampered X25519 public key, original signature.
    sh::SignedPublicKey forged_key{flip_byte(bob_signed.public_key, 5), bob_signed.signature};
    CHECK(!sh::authenticated_session_key(alice_x, bob_id.public_key, forged_key, ctx));
    // Tampered signature.
    sh::SignedPublicKey forged_sig{bob_signed.public_key, flip_byte(bob_signed.signature, 7)};
    CHECK(!sh::authenticated_session_key(alice_x, bob_id.public_key, forged_sig, ctx));
    // MITM: Mallory replaces Bob's key with her own and signs it with HER identity key.
    const auto mallory_id = sh::generate_identity_keypair();
    const auto mallory_x = sh::generate_x25519_keypair();
    const auto mallory_signed = sh::sign_x25519_public_key(mallory_id, mallory_x.public_key, ctx);
    CHECK(!sh::authenticated_session_key(alice_x, bob_id.public_key, mallory_signed, ctx));
    // Replay of a valid signature in another context.
    CHECK(!sh::authenticated_session_key(alice_x, bob_id.public_key, bob_signed, "note=other|from=alice|to=bob"));
    // Small-order point (all zero) even with a valid signature: X25519 output is rejected.
    const std::string zero_point(32, '\0');
    const auto zero_signed = sh::sign_x25519_public_key(bob_id, zero_point, ctx);
    CHECK(!sh::authenticated_session_key(alice_x, bob_id.public_key, zero_signed, ctx));
    bool threw = false;
    try {
        sh::x25519_shared_secret(alice_x.private_key, zero_point);
    } catch (const std::runtime_error&) {
        threw = true;
    }
    CHECK(threw);
    CHECK(throws_invalid_argument([&] { sh::x25519_shared_secret("short", bob_x.public_key); }));
}

// =========================================================================================
// File-key wrapping
// =========================================================================================
TEST(wrap_unwrap_round_trip_and_failures) {
    const std::string session_key = enc::random_bytes(32);
    const std::string file_key = enc::random_bytes(32);
    const std::string aad = "note=abc|from=alice|to=bob";
    const auto wrapped = sh::wrap_file_key(session_key, file_key, aad);
    CHECK_EQ(wrapped.nonce.size(), sh::kGcmNonceBytes);
    CHECK_EQ(wrapped.tag.size(), sh::kGcmTagBytes);
    CHECK_EQ(wrapped.ciphertext.size(), file_key.size());
    CHECK(wrapped.ciphertext != file_key);
    const auto opened = sh::unwrap_file_key(session_key, wrapped, aad);
    CHECK(opened && *opened == file_key);

    // JSON round trip.
    const auto parsed = sh::WrappedKey::from_json(wrapped.to_json());
    CHECK(parsed.has_value());
    if (parsed) CHECK(sh::unwrap_file_key(session_key, *parsed, aad) == file_key);
    CHECK(json::parse(wrapped.to_json())["alg"] == "AES-256-GCM");
    CHECK(!sh::WrappedKey::from_json("{\"alg\":\"AES-128-CBC\"}"));
    CHECK(!sh::WrappedKey::from_json("not json"));

    // Random nonce: wrapping twice gives different output.
    CHECK(sh::wrap_file_key(session_key, file_key, aad).nonce != wrapped.nonce);

    // Every tampering is detected by the GCM tag.
    CHECK(!sh::unwrap_file_key(enc::random_bytes(32), wrapped, aad));  // wrong key
    auto bad = wrapped;
    bad.ciphertext = flip_byte(bad.ciphertext, 3);
    CHECK(!sh::unwrap_file_key(session_key, bad, aad));  // wrong ciphertext
    bad = wrapped;
    bad.tag = flip_byte(bad.tag, 15);
    CHECK(!sh::unwrap_file_key(session_key, bad, aad));  // wrong tag
    bad = wrapped;
    bad.nonce = flip_byte(bad.nonce, 0);
    CHECK(!sh::unwrap_file_key(session_key, bad, aad));  // wrong nonce
    CHECK(!sh::unwrap_file_key(session_key, wrapped, aad + "x"));  // wrong AAD
    CHECK(!sh::unwrap_file_key(session_key, wrapped, ""));
    bad = wrapped;
    bad.tag.resize(8);
    CHECK(!sh::unwrap_file_key(session_key, bad, aad));  // truncated tag

    CHECK(throws_invalid_argument([&] { sh::wrap_file_key("short", file_key, aad); }));
    CHECK(throws_invalid_argument([&] { sh::wrap_file_key(session_key, "", aad); }));
    CHECK(throws_invalid_argument([&] { sh::wrap_file_key(session_key, std::string(65, 'k'), aad); }));
}

TEST(seal_and_open_envelope) {
    const auto alice_id = sh::generate_identity_keypair();
    const auto bob_id = sh::generate_identity_keypair();
    const auto bob_x = sh::generate_x25519_keypair();
    const auto bob_exchange = sh::sign_x25519_public_key(bob_id, bob_x.public_key, sh::kExchangeKeyContext);
    const std::string file_key = enc::random_bytes(32);
    const std::string ctx = sh::share_context("0123", "Alice", "BOB");
    CHECK_EQ(ctx, std::string("note=0123|from=alice|to=bob"));

    const std::string envelope = sh::seal_file_key(alice_id, bob_id.public_key, bob_exchange, file_key, ctx);
    CHECK(envelope.find(enc::base64_encode(file_key)) == std::string::npos);
    CHECK(sh::open_file_key(bob_x, alice_id.public_key, envelope, ctx) == file_key);

    // Wrong sender identity (MITM / impersonation), wrong context, wrong recipient key.
    CHECK(!sh::open_file_key(bob_x, sh::generate_identity_keypair().public_key, envelope, ctx));
    CHECK(!sh::open_file_key(bob_x, alice_id.public_key, envelope, sh::share_context("0123", "alice", "carol")));
    CHECK(!sh::open_file_key(sh::generate_x25519_keypair(), alice_id.public_key, envelope, ctx));
    // Swapped ephemeral key inside the envelope.
    json tampered = json::parse(envelope);
    tampered["sender_ephemeral_pubkey"] = enc::base64_encode(sh::generate_x25519_keypair().public_key);
    CHECK(!sh::open_file_key(bob_x, alice_id.public_key, tampered.dump(), ctx));
    tampered = json::parse(envelope);
    tampered["tag"] = enc::base64_encode(std::string(16, 'A'));
    CHECK(!sh::open_file_key(bob_x, alice_id.public_key, tampered.dump(), ctx));
    CHECK(!sh::open_file_key(bob_x, alice_id.public_key, "{}", ctx));

    // Sender refuses a recipient exchange key that is not signed by the recipient.
    const auto mallory_id = sh::generate_identity_keypair();
    const auto fake = sh::sign_x25519_public_key(mallory_id, bob_x.public_key, sh::kExchangeKeyContext);
    CHECK(throws_invalid_argument([&] { sh::seal_file_key(alice_id, bob_id.public_key, fake, file_key, ctx); }));
}

TEST(secure_wipe_and_fingerprint) {
    std::string secret = "top secret key material";
    sh::secure_wipe(secret);
    CHECK(secret.empty());
    const auto id = sh::generate_identity_keypair();
    const std::string fp = sh::identity_fingerprint(id.public_key);
    CHECK_EQ(fp.size(), 64u + 15u);  // 16 groups of 4 hex chars
    CHECK(fp == sh::identity_fingerprint(id.public_key));
}

// =========================================================================================
// HTTP routes
// =========================================================================================
namespace {
const std::string kJwtSecret(32, 'k');  // test-only value, never used outside this fixture

fs::path make_temp_dir() {
    const fs::path dir = fs::temp_directory_path() / ("notes-share-test-" + enc::hex_encode(enc::random_bytes(6)));
    fs::create_directories(dir);
    return dir;
}

struct ApiFixture {
    fs::path dir = make_temp_dir();
    std::unique_ptr<NoteServer> server;
    std::thread thread;
    int port = 0;

    ApiFixture() {
        ServerConfig config;
        config.data_dir = dir;
        config.jwt_secret = kJwtSecret;
        config.pepper = "test-pepper";
        config.pbkdf2_iterations = 1000;
        config.max_note_bytes = 4096;
        config.log_requests = false;
        server = std::make_unique<NoteServer>(config);
        port = server->bind_to_any_port();
        thread = std::thread([this] { server->listen_after_bind(); });
        server->wait_until_ready();
    }
    ~ApiFixture() {
        server->stop();
        thread.join();
        server.reset();
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
    ApiFixture(const ApiFixture&) = delete;
    ApiFixture& operator=(const ApiFixture&) = delete;

    httplib::Client client() const {
        httplib::Client c("127.0.0.1", port);
        c.set_connection_timeout(5, 0);
        return c;
    }
    static httplib::Headers auth(const std::string& token) {
        httplib::Headers h;
        if (!token.empty()) h.emplace("Authorization", "Bearer " + token);
        return h;
    }
    httplib::Result post(const std::string& path, const json& body, const std::string& token = "") const {
        auto c = client();
        return c.Post(path, auth(token), body.dump(), "application/json");
    }
    httplib::Result put(const std::string& path, const json& body, const std::string& token = "") const {
        auto c = client();
        return c.Put(path, auth(token), body.dump(), "application/json");
    }
    httplib::Result get(const std::string& path, const std::string& token = "") const {
        auto c = client();
        return c.Get(path, auth(token));
    }
    httplib::Result del(const std::string& path, const std::string& token = "") const {
        auto c = client();
        return c.Delete(path, auth(token));
    }
    std::string register_and_login(const std::string& user) const {
        post("/auth/register", {{"username", user}, {"password", "password123"}});
        auto res = post("/auth/login", {{"username", user}, {"password", "password123"}});
        if (!res || res->status != 200) return "";
        return json::parse(res->body)["token"].get<std::string>();
    }
    std::string upload(const std::string& token, const std::string& data) const {
        auto res = post("/notes", {{"filename", "secret.txt"}, {"ciphertext", enc::base64_encode(data)}}, token);
        if (!res || res->status != 201) return "";
        return json::parse(res->body)["id"].get<std::string>();
    }
    // Creates a share; extra fields are merged into the request body.
    httplib::Result share(const std::string& token, const std::string& note_id, const json& extra = json::object(),
                          std::int64_t ttl = 3600) const {
        json body = {{"note_id", note_id}, {"ttl_seconds", ttl}, {"wrapped_key", {{"opaque", "for-test"}}}};
        body.update(extra);
        return post("/shares", body, token);
    }
    std::string share_token(const std::string& token, const std::string& note_id,
                            const json& extra = json::object()) const {
        auto res = share(token, note_id, extra);
        if (!res || res->status != 201) return "";
        return json::parse(res->body)["share_token"].get<std::string>();
    }
    std::int64_t count_shares(const std::string& note_id) {
        std::int64_t n = -1;
        server->storage().with_db([&](sqlite3* db) {
            sqlite3_stmt* st = nullptr;
            if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM shares WHERE note_id = ?", -1, &st, nullptr) != SQLITE_OK)
                return;
            sqlite3_bind_text(st, 1, note_id.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(st) == SQLITE_ROW) n = sqlite3_column_int64(st, 0);
            sqlite3_finalize(st);
        });
        return n;
    }
    void exec_sql(const std::string& sql, std::int64_t value) {
        server->storage().with_db([&](sqlite3* db) {
            sqlite3_stmt* st = nullptr;
            if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) return;
            sqlite3_bind_int64(st, 1, value);
            sqlite3_step(st);
            sqlite3_finalize(st);
        });
    }
};

int status_of(const httplib::Result& res) { return res ? res->status : -1; }

// Registers identity + signed exchange key for the user behind `token`.
int register_keys(const ApiFixture& f, const std::string& token, const sh::KeyPair& identity,
                  const sh::KeyPair& exchange) {
    const auto signed_key = sh::sign_x25519_public_key(identity, exchange.public_key, sh::kExchangeKeyContext);
    return status_of(f.put("/keys/identity",
                           {{"identity_pubkey", enc::base64_encode(identity.public_key)},
                            {"exchange_pubkey", enc::base64_encode(signed_key.public_key)},
                            {"exchange_signature", enc::base64_encode(signed_key.signature)}},
                           token));
}
}  // namespace

TEST(api_identity_keys) {
    ApiFixture f;
    const std::string alice = f.register_and_login("alice");
    const std::string bob = f.register_and_login("bob");
    f.register_and_login("carol");
    const auto alice_id = sh::generate_identity_keypair();
    const auto alice_x = sh::generate_x25519_keypair();

    CHECK_EQ(register_keys(f, alice, alice_id, alice_x), 200);
    CHECK_EQ(register_keys(f, "", alice_id, alice_x), 401);
    auto res = f.get("/keys/alice", bob);
    CHECK_EQ(status_of(res), 200);
    if (status_of(res) == 200) {
        const json body = json::parse(res->body);
        CHECK(*enc::base64_decode(body["identity_pubkey"].get<std::string>()) == alice_id.public_key);
        CHECK(*enc::base64_decode(body["exchange_pubkey"].get<std::string>()) == alice_x.public_key);
        CHECK_EQ(body["fingerprint"].get<std::string>(), sh::identity_fingerprint(alice_id.public_key));
        CHECK(body["user_id"].is_number_integer());
    }
    CHECK_EQ(status_of(f.get("/keys/ALICE", bob)), 200);   // usernames are case-insensitive
    CHECK_EQ(status_of(f.get("/keys/carol", bob)), 404);   // user exists, no key registered
    CHECK_EQ(status_of(f.get("/keys/nobody", bob)), 404);  // unknown user
    CHECK_EQ(status_of(f.get("/keys/alice")), 401);        // JWT required

    // Invalid identity key and exchange key signed by somebody else.
    CHECK_EQ(status_of(f.put("/keys/identity", {{"identity_pubkey", "AAAA"}}, alice)), 400);
    const auto mallory = sh::generate_identity_keypair();
    const auto bad_sig = sh::sign_x25519_public_key(mallory, alice_x.public_key, sh::kExchangeKeyContext);
    CHECK_EQ(status_of(f.put("/keys/identity",
                             {{"identity_pubkey", enc::base64_encode(alice_id.public_key)},
                              {"exchange_pubkey", enc::base64_encode(alice_x.public_key)},
                              {"exchange_signature", enc::base64_encode(bad_sig.signature)}},
                             alice)),
             400);
    // Identity only (no exchange key) is accepted and replaces the previous record.
    CHECK_EQ(status_of(f.put("/keys/identity", {{"identity_pubkey", enc::base64_encode(alice_id.public_key)}}, alice)),
             200);
    CHECK(json::parse(f.get("/keys/alice", bob)->body)["exchange_pubkey"].is_null());
}

TEST(api_share_end_to_end_alice_to_bob) {
    ApiFixture f;
    const std::string alice = f.register_and_login("alice");
    const std::string bob = f.register_and_login("bob");
    const auto alice_id = sh::generate_identity_keypair(), alice_x = sh::generate_x25519_keypair();
    const auto bob_id = sh::generate_identity_keypair(), bob_x = sh::generate_x25519_keypair();
    CHECK_EQ(register_keys(f, alice, alice_id, alice_x), 200);
    CHECK_EQ(register_keys(f, bob, bob_id, bob_x), 200);

    // Alice: note ciphertext was produced by the crypto module; here it is just opaque bytes.
    const std::string file_key = enc::random_bytes(32);
    const std::string note_ct = enc::random_bytes(100);
    const std::string note_id = f.upload(alice, note_ct);
    CHECK(Storage::is_valid_note_id(note_id));

    // Alice fetches Bob's keys from the server and seals the file key for him.
    const json bob_keys = json::parse(f.get("/keys/bob", alice)->body);
    const sh::SignedPublicKey bob_exchange{*enc::base64_decode(bob_keys["exchange_pubkey"].get<std::string>()),
                                           *enc::base64_decode(bob_keys["exchange_signature"].get<std::string>())};
    const std::string bob_identity = *enc::base64_decode(bob_keys["identity_pubkey"].get<std::string>());
    const std::string ctx = sh::share_context(note_id, "alice", "bob");
    const std::string envelope = sh::seal_file_key(alice_id, bob_identity, bob_exchange, file_key, ctx);

    auto created = f.share(alice, note_id, {{"recipient", "bob"}, {"max_views", 3}, {"wrapped_key", json::parse(envelope)}});
    CHECK_EQ(status_of(created), 201);
    if (status_of(created) != 201) return;
    const json share = json::parse(created->body);
    const std::string token = share["share_token"].get<std::string>();
    CHECK_EQ(token.size(), 43u);
    CHECK_EQ(share["recipient"]["username"].get<std::string>(), std::string("bob"));
    CHECK_EQ(created->get_header_value("Location"), "/shares/" + token);

    // Only the SHA-256 of the token is stored.
    std::string stored_hash, stored_wrapped;
    f.server->storage().with_db([&](sqlite3* db) {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db, "SELECT token_hash, wrapped_key_json FROM shares", -1, &st, nullptr) != SQLITE_OK)
            return;
        if (sqlite3_step(st) == SQLITE_ROW) {
            stored_hash = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
            stored_wrapped = reinterpret_cast<const char*>(sqlite3_column_text(st, 1));
        }
        sqlite3_finalize(st);
    });
    CHECK_EQ(stored_hash, enc::hex_encode(sh::sha256(token)));
    CHECK(stored_hash.find(token) == std::string::npos);
    CHECK(stored_wrapped.find(enc::base64_encode(file_key)) == std::string::npos);  // server never sees file key

    // Bob opens the link with his JWT, gets ciphertext + envelope, verifies Alice and unwraps.
    auto opened = f.get("/shares/" + token, bob);
    CHECK_EQ(status_of(opened), 200);
    if (status_of(opened) != 200) return;
    const json body = json::parse(opened->body);
    CHECK(*enc::base64_decode(body["ciphertext"].get<std::string>()) == note_ct);
    CHECK_EQ(body["note"]["id"].get<std::string>(), note_id);
    CHECK_EQ(body["owner"]["username"].get<std::string>(), std::string("alice"));
    CHECK_EQ(body["views_left"].get<int>(), 2);
    CHECK(body["expires_at"].get<std::int64_t>() > unix_now());
    const json alice_keys = json::parse(f.get("/keys/" + body["owner"]["username"].get<std::string>(), bob)->body);
    const std::string alice_identity = *enc::base64_decode(alice_keys["identity_pubkey"].get<std::string>());
    const auto recovered = sh::open_file_key(bob_x, alice_identity, body["wrapped_key"].dump(),
                                             sh::share_context(body["note"]["id"].get<std::string>(), "alice", "bob"));
    CHECK(recovered && *recovered == file_key);
}

TEST(api_share_validation_and_ownership) {
    ApiFixture f;
    const std::string alice = f.register_and_login("alice");
    const std::string bob = f.register_and_login("bob");
    const std::string note_id = f.upload(alice, "ciphertext");
    CHECK_EQ(status_of(f.share(alice, note_id)), 201);
    CHECK_EQ(status_of(f.share("", note_id)), 401);                                   // no JWT
    CHECK_EQ(status_of(f.share(bob, note_id)), 404);                                  // not the owner
    CHECK_EQ(status_of(f.share(alice, "ffffffffffffffffffffffffffffffff")), 404);     // no such note
    CHECK_EQ(status_of(f.share(alice, note_id, json::object(), 0)), 400);             // ttl too small
    CHECK_EQ(status_of(f.share(alice, note_id, json::object(), 604801)), 400);        // ttl too large
    CHECK_EQ(status_of(f.share(alice, note_id, json::object(), 604800)), 201);        // upper bound ok
    CHECK_EQ(status_of(f.share(alice, note_id, {{"ttl_seconds", "60"}})), 400);       // wrong type
    CHECK_EQ(status_of(f.share(alice, note_id, {{"ttl_seconds", 1.5}})), 400);
    CHECK_EQ(status_of(f.share(alice, note_id, {{"max_views", 0}})), 400);
    CHECK_EQ(status_of(f.share(alice, note_id, {{"recipient", "nobody"}})), 404);
    CHECK_EQ(status_of(f.share(alice, note_id, {{"recipient", 5}})), 400);
    CHECK_EQ(status_of(f.share(alice, note_id, {{"wrapped_key", "raw-key"}})), 400);
    CHECK_EQ(status_of(f.share(alice, note_id, {{"wrapped_key", json::object()}})), 400);
    CHECK_EQ(status_of(f.share(alice, note_id, {{"wrapped_key", {{"x", std::string(9000, 'a')}}}})), 413);
    CHECK_EQ(status_of(f.post("/shares", json::array(), alice)), 400);
}

TEST(api_share_expired) {
    ApiFixture f;
    const std::string alice = f.register_and_login("alice");
    const std::string note_id = f.upload(alice, "ciphertext");
    const std::string token = f.share_token(alice, note_id);
    CHECK_EQ(status_of(f.get("/shares/" + token)), 200);
    // Move the expiry into the past instead of sleeping (server clock decides).
    f.exec_sql("UPDATE shares SET expires_at = ?", unix_now() - 1);
    auto res = f.get("/shares/" + token);
    CHECK_EQ(status_of(res), 410);
    CHECK(res && res->body.find("expired") != std::string::npos);
}

TEST(api_share_revoked) {
    ApiFixture f;
    const std::string alice = f.register_and_login("alice");
    const std::string bob = f.register_and_login("bob");
    const std::string note_id = f.upload(alice, "ciphertext");
    const std::string token = f.share_token(alice, note_id);  // public link (no recipient)
    CHECK_EQ(status_of(f.get("/shares/" + token)), 200);      // no JWT needed for a public link
    CHECK_EQ(status_of(f.del("/shares/" + token)), 401);      // revoke needs JWT
    CHECK_EQ(status_of(f.del("/shares/" + token, bob)), 404); // not the owner
    CHECK_EQ(status_of(f.get("/shares/" + token)), 200);      // still valid
    CHECK_EQ(status_of(f.del("/shares/" + token, alice)), 204);
    auto res = f.get("/shares/" + token);
    CHECK_EQ(status_of(res), 410);
    CHECK(res && res->body.find("revoked") != std::string::npos);
    CHECK_EQ(status_of(f.del("/shares/" + enc::base64url_encode(enc::random_bytes(32)), alice)), 404);
    CHECK_EQ(status_of(f.del("/shares/garbage", alice)), 404);
}

TEST(api_share_max_views) {
    ApiFixture f;
    const std::string alice = f.register_and_login("alice");
    const std::string note_id = f.upload(alice, "ciphertext");
    const std::string token = f.share_token(alice, note_id, {{"max_views", 2}});
    auto first = f.get("/shares/" + token);
    CHECK_EQ(status_of(first), 200);
    if (first) CHECK_EQ(json::parse(first->body)["views_left"].get<int>(), 1);
    auto second = f.get("/shares/" + token);
    CHECK_EQ(status_of(second), 200);
    if (second) CHECK_EQ(json::parse(second->body)["views_left"].get<int>(), 0);
    CHECK_EQ(status_of(f.get("/shares/" + token)), 410);
    // Unlimited views: views_left is null.
    const std::string unlimited = f.share_token(alice, note_id);
    CHECK(json::parse(f.get("/shares/" + unlimited)->body)["views_left"].is_null());
}

TEST(api_share_max_views_concurrent) {
    ApiFixture f;
    const std::string alice = f.register_and_login("alice");
    const std::string note_id = f.upload(alice, "ciphertext");
    const std::string token = f.share_token(alice, note_id, {{"max_views", 3}});
    std::atomic<int> ok{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i) {
        threads.emplace_back([&] {
            if (status_of(f.get("/shares/" + token)) == 200) ++ok;
        });
    }
    for (auto& t : threads) t.join();
    CHECK_EQ(ok.load(), 3);  // atomic UPDATE: never more than max_views successful reads
}

TEST(api_share_recipient_enforced) {
    ApiFixture f;
    const std::string alice = f.register_and_login("alice");
    const std::string bob = f.register_and_login("bob");
    const std::string carol = f.register_and_login("carol");
    const std::string note_id = f.upload(alice, "ciphertext");
    const std::string token = f.share_token(alice, note_id, {{"recipient", "bob"}});
    CHECK(!token.empty());
    CHECK_EQ(status_of(f.get("/shares/" + token)), 401);         // token alone is not enough
    CHECK_EQ(status_of(f.get("/shares/" + token, carol)), 403);  // wrong recipient
    CHECK_EQ(status_of(f.get("/shares/" + token, alice)), 403);  // even the owner is not the recipient
    CHECK_EQ(status_of(f.get("/shares/" + token, "bad.jwt.x")), 401);
    CHECK_EQ(status_of(f.get("/shares/" + token, bob)), 200);    // right recipient
}

TEST(api_share_deleted_with_note) {
    ApiFixture f;
    const std::string alice = f.register_and_login("alice");
    const std::string note_id = f.upload(alice, "ciphertext");
    const std::string token = f.share_token(alice, note_id);
    f.share_token(alice, note_id, {{"max_views", 1}});
    CHECK_EQ(f.count_shares(note_id), 2);
    CHECK_EQ(status_of(f.del("/notes/" + note_id, alice)), 204);
    CHECK_EQ(f.count_shares(note_id), 0);  // ON DELETE CASCADE
    CHECK_EQ(status_of(f.get("/shares/" + token)), 404);
}

TEST(api_share_bad_tokens) {
    ApiFixture f;
    CHECK_EQ(status_of(f.get("/shares/abc")), 404);
    CHECK_EQ(status_of(f.get("/shares/" + enc::base64url_encode(enc::random_bytes(32)))), 404);
    CHECK_EQ(status_of(f.get("/shares/" + std::string(43, '!'))), 404);
}

int main(int argc, char** argv) {
    const std::string filter = argc > 1 ? argv[1] : "";
    int ran = 0;
    for (const auto& [name, fn] : registry()) {
        if (!filter.empty() && name.find(filter) == std::string::npos) continue;
        const int before = g_failures;
        try {
            fn();
        } catch (const std::exception& e) {
            ++g_failures;
            std::cerr << "  FAIL exception: " << e.what() << '\n';
        }
        std::cout << (g_failures == before ? "[ OK ] " : "[FAIL] ") << name << '\n';
        ++ran;
    }
    std::cout << ran << " tests, " << g_checks << " checks, " << g_failures << " failures\n";
    return g_failures == 0 ? 0 : 1;
}
