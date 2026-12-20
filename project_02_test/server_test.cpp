// Tests for the server module: password hashing, JWT, storage and the HTTP API.
// Build and run from project_02_source:  make test   (or: make build/server_test && ./build/server_test)
#include "notes/server.hpp"
#include "notes/server/app.hpp"
#include "notes/server/encoding.hpp"
#include "notes/server/jwt.hpp"
#include "notes/server/password.hpp"
#include "notes/server/storage.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <sqlite3.h>

#include <cstdlib>
#include <filesystem>
#include <functional>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

using namespace notes::server;
using json = nlohmann::json;
namespace fs = std::filesystem;

// ---- Minimal test framework -------------------------------------------------------------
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

#define TEST(name)                                   \
    static void name();                              \
    static const Register reg_##name(#name, name);   \
    static void name()

#define CHECK(cond)                                                                       \
    do {                                                                                  \
        ++g_checks;                                                                       \
        if (!(cond)) {                                                                    \
            ++g_failures;                                                                 \
            std::cerr << "  FAIL " << __FILE__ << ':' << __LINE__ << ": " #cond << '\n';  \
        }                                                                                 \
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
const std::string kSecret(32, 'k');
constexpr std::int64_t kNow = 1700000000;

fs::path make_temp_dir() {
    const fs::path dir = fs::temp_directory_path() / ("notes-test-" + enc::hex_encode(enc::random_bytes(6)));
    fs::create_directories(dir);
    return dir;
}

// Builds a token by hand, to test tokens the server never issues.
std::string forge_token(const json& header, const json& payload, const std::string& secret) {
    const std::string input = enc::base64url_encode(header.dump()) + "." + enc::base64url_encode(payload.dump());
    if (secret.empty()) return input + ".";
    unsigned char mac[64];
    unsigned int len = 0;
    HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
         reinterpret_cast<const unsigned char*>(input.data()), input.size(), mac, &len);
    return input + "." + enc::base64url_encode(std::string(reinterpret_cast<char*>(mac), len));
}
}  // namespace

// ---- Encoding ---------------------------------------------------------------------------
TEST(base64_round_trip) {
    for (const std::string s : {"", "f", "fo", "foo", "foob", "fooba", "foobar"}) {
        CHECK_EQ(*enc::base64_decode(enc::base64_encode(s)), s);
        CHECK_EQ(*enc::base64url_decode(enc::base64url_encode(s)), s);
    }
    CHECK_EQ(enc::base64_encode("foobar"), std::string("Zm9vYmFy"));  // RFC 4648 test vector
    CHECK_EQ(enc::base64_encode("fo"), std::string("Zm8="));
    std::string binary;
    for (int i = 0; i < 256; ++i) binary += static_cast<char>(i);
    CHECK(*enc::base64_decode(enc::base64_encode(binary)) == binary);
}

TEST(base64_rejects_invalid_input) {
    CHECK(!enc::base64_decode("Zm9v!mFy"));
    CHECK(!enc::base64_decode("Zm8"));     // missing padding
    CHECK(!enc::base64_decode("Zm9=="));   // non-canonical
    CHECK(!enc::base64url_decode("ab+/"));  // standard alphabet in URL mode
}

// ---- Password hashing -------------------------------------------------------------------
TEST(password_hash_and_verify) {
    PasswordHasher hasher("pepper", 1000);
    const PasswordRecord record = hasher.hash("correct horse");
    CHECK(hasher.verify("correct horse", record));
    CHECK(!hasher.verify("correct horsE", record));
    CHECK(!hasher.verify("", record));
    CHECK_EQ(record.salt.size(), PasswordHasher::kSaltBytes);
    CHECK_EQ(record.hash.size(), PasswordHasher::kHashBytes);
}

TEST(password_salt_is_random) {
    PasswordHasher hasher("pepper", 1000);
    const auto a = hasher.hash("same password");
    const auto b = hasher.hash("same password");
    CHECK(a.salt != b.salt);
    CHECK(a.hash != b.hash);  // same password, different stored hash
}

TEST(password_pepper_matters) {
    PasswordHasher with_a("pepper-A", 1000);
    PasswordHasher with_b("pepper-B", 1000);
    const auto record = with_a.hash("secret123");
    CHECK(with_a.verify("secret123", record));
    CHECK(!with_b.verify("secret123", record));  // database alone is not enough without the pepper
}

TEST(password_record_encoding) {
    PasswordHasher hasher("p", 1000);
    const auto record = hasher.hash("pw-12345");
    const std::string text = record.encode();
    CHECK(text.rfind("pbkdf2-sha256$1000$", 0) == 0);
    CHECK(text.find("pw-12345") == std::string::npos);  // no plaintext stored
    const auto parsed = PasswordRecord::decode(text);
    CHECK(parsed.has_value());
    CHECK(hasher.verify("pw-12345", *parsed));
    CHECK(!PasswordRecord::decode("md5$1000$abc$def"));
    CHECK(!PasswordRecord::decode("pbkdf2-sha256$99999999999$AAAA$AAAA"));
    CHECK(!PasswordRecord::decode("garbage"));
}

TEST(password_rehash_when_iterations_increase) {
    PasswordHasher old_hasher("p", 1000);
    PasswordHasher new_hasher("p", 2000);
    const auto record = old_hasher.hash("pw-12345");
    CHECK(new_hasher.needs_rehash(record));
    CHECK(new_hasher.verify("pw-12345", record));  // old records still verify with their own count
    CHECK(!old_hasher.needs_rehash(record));
}

// ---- JWT ----------------------------------------------------------------------------------
TEST(jwt_issue_and_verify) {
    JwtManager jwt(kSecret, 3600);
    const std::string token = jwt.issue(42, "alice", kNow);
    const auto result = jwt.verify(token, kNow + 10);
    CHECK(result.ok());
    CHECK_EQ(result.claims.user_id, 42);
    CHECK_EQ(result.claims.username, std::string("alice"));
    CHECK_EQ(result.claims.expires_at, kNow + 3600);
    CHECK(jwt.issue(42, "alice", kNow) != token);  // unique jti
}

TEST(jwt_expired) {
    JwtManager jwt(kSecret, 60);
    const std::string token = jwt.issue(1, "bob", kNow);
    CHECK(jwt.verify(token, kNow + 59).ok());
    CHECK(jwt.verify(token, kNow + 60).error == JwtError::Expired);
    CHECK(jwt.verify(token, kNow + 100000).error == JwtError::Expired);
}

TEST(jwt_wrong_secret) {
    JwtManager a(kSecret, 3600);
    JwtManager b(std::string(32, 'x'), 3600);
    CHECK(b.verify(a.issue(1, "bob", kNow), kNow).error == JwtError::BadSignature);
}

TEST(jwt_tampered_payload) {
    JwtManager jwt(kSecret, 3600);
    const std::string token = jwt.issue(1, "bob", kNow);
    const auto dot1 = token.find('.');
    const auto dot2 = token.find('.', dot1 + 1);
    json payload = json::parse(*enc::base64url_decode(token.substr(dot1 + 1, dot2 - dot1 - 1)));
    payload["sub"] = "2";  // try to become user 2
    const std::string forged =
        token.substr(0, dot1) + "." + enc::base64url_encode(payload.dump()) + token.substr(dot2);
    CHECK(jwt.verify(forged, kNow).error == JwtError::BadSignature);
}

TEST(jwt_tampered_signature) {
    JwtManager jwt(kSecret, 3600);
    std::string token = jwt.issue(1, "bob", kNow);
    token[token.size() - 2] = token[token.size() - 2] == 'A' ? 'B' : 'A';
    CHECK(!jwt.verify(token, kNow).ok());
}

TEST(jwt_alg_none_rejected) {
    JwtManager jwt(kSecret, 3600);
    const json payload = {{"iss", "secure-note-server"}, {"sub", "1"}, {"name", "bob"}, {"iat", kNow},
                          {"exp", kNow + 3600}};
    CHECK(jwt.verify(forge_token({{"alg", "none"}, {"typ", "JWT"}}, payload, ""), kNow).error ==
          JwtError::BadAlgorithm);
    CHECK(jwt.verify(forge_token({{"alg", "HS512"}}, payload, kSecret), kNow).error == JwtError::BadAlgorithm);
    // Correctly signed HS256 token with valid claims is accepted (sanity check of forge_token).
    CHECK(jwt.verify(forge_token({{"alg", "HS256"}, {"typ", "JWT"}}, payload, kSecret), kNow).ok());
}

TEST(jwt_bad_claims) {
    JwtManager jwt(kSecret, 3600);
    const json header = {{"alg", "HS256"}, {"typ", "JWT"}};
    json p = {{"iss", "other"}, {"sub", "1"}, {"name", "bob"}, {"iat", kNow}, {"exp", kNow + 10}};
    CHECK(jwt.verify(forge_token(header, p, kSecret), kNow).error == JwtError::BadClaims);  // wrong issuer
    p["iss"] = "secure-note-server";
    p["sub"] = "abc";
    CHECK(jwt.verify(forge_token(header, p, kSecret), kNow).error == JwtError::BadClaims);
    p["sub"] = "1";
    p.erase("exp");
    CHECK(jwt.verify(forge_token(header, p, kSecret), kNow).error == JwtError::BadClaims);
}

TEST(jwt_malformed) {
    JwtManager jwt(kSecret, 3600);
    for (const char* t : {"", "abc", "a.b", "a.b.c.d", "!!.??.##"}) CHECK(jwt.verify(t, kNow).error == JwtError::Malformed);
}

TEST(jwt_short_secret_refused) {
    bool threw = false;
    try {
        JwtManager jwt("too-short", 3600);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);
}

// ---- Storage ------------------------------------------------------------------------------
TEST(storage_users_and_notes) {
    const fs::path dir = make_temp_dir();
    {
        Storage storage(dir);
        const auto alice = storage.create_user("alice", "hash-a", kNow);
        CHECK(alice.has_value());
        CHECK(!storage.create_user("alice", "x", kNow).has_value());
        CHECK(!storage.create_user("ALICE", "x", kNow).has_value());  // case-insensitive
        const auto bob = storage.create_user("bob", "hash-b", kNow);
        CHECK(bob.has_value());

        const auto note = storage.create_note(*alice, "a.txt", "{}", std::string("\x00\x01\x02", 3), kNow);
        CHECK(Storage::is_valid_note_id(note.id));
        CHECK(fs::exists(dir / "blobs" / (note.id + ".bin")));
        CHECK_EQ(storage.list_notes(*alice).size(), 1u);
        CHECK_EQ(storage.list_notes(*bob).size(), 0u);
        CHECK(storage.get_note_for_owner(note.id, *alice).has_value());
        CHECK(!storage.get_note_for_owner(note.id, *bob).has_value());
        CHECK(*storage.read_blob(note.id) == std::string("\x00\x01\x02", 3));
        CHECK(!storage.delete_note(note.id, *bob));
        CHECK(storage.delete_note(note.id, *alice));
        CHECK(!fs::exists(dir / "blobs" / (note.id + ".bin")));
        CHECK(!storage.get_note("../../etc/passwd").has_value());
    }
    {
        Storage reopened(dir);  // data survives a restart
        CHECK(reopened.find_user_by_username("bob").has_value());
    }
    fs::remove_all(dir);
}

// ---- HTTP API -----------------------------------------------------------------------------
namespace {
struct ApiFixture {
    fs::path dir = make_temp_dir();
    std::unique_ptr<NoteServer> server;
    std::thread thread;
    int port = 0;

    explicit ApiFixture(std::int64_t ttl = 3600) {
        ServerConfig config;
        config.data_dir = dir;
        config.jwt_secret = kSecret;
        config.pepper = "test-pepper";
        config.pbkdf2_iterations = 1000;  // fast tests; production default is 600000
        config.token_ttl_seconds = ttl;
        config.max_note_bytes = 1024;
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
        fs::remove_all(dir);
    }
    httplib::Client client() const {
        httplib::Client c("127.0.0.1", port);
        c.set_connection_timeout(5, 0);
        return c;
    }
    httplib::Result post(const std::string& path, const json& body, const std::string& token = "") const {
        auto c = client();
        httplib::Headers h;
        if (!token.empty()) h.emplace("Authorization", "Bearer " + token);
        return c.Post(path, h, body.dump(), "application/json");
    }
    httplib::Result get(const std::string& path, const std::string& token = "") const {
        auto c = client();
        httplib::Headers h;
        if (!token.empty()) h.emplace("Authorization", "Bearer " + token);
        return c.Get(path, h);
    }
    httplib::Result del(const std::string& path, const std::string& token = "") const {
        auto c = client();
        httplib::Headers h;
        if (!token.empty()) h.emplace("Authorization", "Bearer " + token);
        return c.Delete(path, h);
    }
    std::string register_and_login(const std::string& user, const std::string& pass = "password123") const {
        post("/auth/register", {{"username", user}, {"password", pass}});
        auto res = post("/auth/login", {{"username", user}, {"password", pass}});
        if (!res || res->status != 200) return "";
        return json::parse(res->body)["token"].get<std::string>();
    }
    json upload(const std::string& token, const std::string& filename, const std::string& data) const {
        auto res = post("/notes",
                        {{"filename", filename},
                         {"ciphertext", enc::base64_encode(data)},
                         {"metadata", {{"alg", "AES-256-GCM"}, {"nonce", "AAAA"}}}},
                        token);
        if (!res || res->status != 201) return json();
        return json::parse(res->body);
    }
};

int status_of(const httplib::Result& res) { return res ? res->status : -1; }
}  // namespace

TEST(api_register) {
    ApiFixture f;
    auto res = f.post("/auth/register", {{"username", "alice"}, {"password", "password123"}});
    CHECK_EQ(status_of(res), 201);
    CHECK_EQ(json::parse(res->body)["username"].get<std::string>(), std::string("alice"));
    CHECK(res->body.find("password") == std::string::npos);  // never echo password or hash
    CHECK_EQ(status_of(f.post("/auth/register", {{"username", "alice"}, {"password", "password123"}})), 409);
    CHECK_EQ(status_of(f.post("/auth/register", {{"username", "Alice"}, {"password", "password123"}})), 409);
    CHECK_EQ(status_of(f.post("/auth/register", {{"username", "bob"}, {"password", "short"}})), 400);
    CHECK_EQ(status_of(f.post("/auth/register", {{"username", "b"}, {"password", "password123"}})), 400);
    CHECK_EQ(status_of(f.post("/auth/register", {{"username", "bad name"}, {"password", "password123"}})), 400);
    CHECK_EQ(status_of(f.post("/auth/register", {{"username", "bob"}})), 400);
    CHECK_EQ(status_of(f.post("/auth/register", {{"username", 5}, {"password", "password123"}})), 400);
    auto c = f.client();
    CHECK_EQ(status_of(c.Post("/auth/register", "not json", "application/json")), 400);
}

TEST(api_password_stored_hashed) {
    ApiFixture f;
    f.post("/auth/register", {{"username", "alice"}, {"password", "password123"}});
    const auto user = f.server->storage().find_user_by_username("alice");
    CHECK(user.has_value());
    CHECK(user->password_hash.find("password123") == std::string::npos);
    CHECK(user->password_hash.rfind("pbkdf2-sha256$", 0) == 0);
}

TEST(api_login) {
    ApiFixture f;
    f.post("/auth/register", {{"username", "alice"}, {"password", "password123"}});
    auto ok = f.post("/auth/login", {{"username", "alice"}, {"password", "password123"}});
    CHECK_EQ(status_of(ok), 200);
    const json body = json::parse(ok->body);
    CHECK(body["token"].is_string());
    CHECK_EQ(body["token_type"].get<std::string>(), std::string("Bearer"));
    CHECK_EQ(body["expires_in"].get<int>(), 3600);
    CHECK_EQ(ok->get_header_value("Cache-Control"), std::string("no-store"));

    auto wrong_pw = f.post("/auth/login", {{"username", "alice"}, {"password", "password124"}});
    auto no_user = f.post("/auth/login", {{"username", "nobody"}, {"password", "password123"}});
    CHECK_EQ(status_of(wrong_pw), 401);
    CHECK_EQ(status_of(no_user), 401);
    CHECK_EQ(wrong_pw->body, no_user->body);  // same message: no username enumeration
    CHECK_EQ(status_of(f.post("/auth/login", {{"username", "alice"}})), 400);
}

TEST(api_requires_token) {
    ApiFixture f;
    CHECK_EQ(status_of(f.get("/notes")), 401);
    CHECK_EQ(status_of(f.get("/notes", "not-a-token")), 401);
    CHECK_EQ(status_of(f.get("/auth/me")), 401);
    CHECK_EQ(status_of(f.post("/notes", {{"filename", "a"}, {"ciphertext", "AAAA"}})), 401);
    CHECK_EQ(status_of(f.del("/notes/00000000000000000000000000000000")), 401);
    // Token signed with another secret
    JwtManager other(std::string(32, 'z'), 3600);
    CHECK_EQ(status_of(f.get("/notes", other.issue(1, "alice", unix_now()))), 401);
    const std::string token = f.register_and_login("alice");
    auto me = f.get("/auth/me", token);
    CHECK_EQ(status_of(me), 200);
    CHECK_EQ(json::parse(me->body)["username"].get<std::string>(), std::string("alice"));
}

TEST(api_expired_token) {
    ApiFixture f;
    f.post("/auth/register", {{"username", "alice"}, {"password", "password123"}});
    JwtManager same_secret(kSecret, 60);
    const std::string old_token = same_secret.issue(1, "alice", unix_now() - 3600);
    auto res = f.get("/notes", old_token);
    CHECK_EQ(status_of(res), 401);
    CHECK(res->body.find("expired") != std::string::npos);
}

TEST(api_upload_list_download_delete) {
    ApiFixture f;
    const std::string token = f.register_and_login("alice");
    const std::string data("\x01\x02secret-ciphertext\xff", 20);
    const json created = f.upload(token, "report.pdf", data);
    CHECK(created.is_object());
    const std::string id = created.value("id", "");
    CHECK(Storage::is_valid_note_id(id));
    CHECK_EQ(created["size"].get<int>(), 20);

    auto list = f.get("/notes", token);
    CHECK_EQ(status_of(list), 200);
    const json notes = json::parse(list->body)["notes"];
    CHECK_EQ(notes.size(), 1u);
    CHECK_EQ(notes[0]["filename"].get<std::string>(), std::string("report.pdf"));
    CHECK(!notes[0].contains("ciphertext"));  // list returns metadata only

    auto dl = f.get("/notes/" + id, token);
    CHECK_EQ(status_of(dl), 200);
    const json note = json::parse(dl->body);
    CHECK(*enc::base64_decode(note["ciphertext"].get<std::string>()) == data);
    CHECK_EQ(note["metadata"]["alg"].get<std::string>(), std::string("AES-256-GCM"));

    CHECK_EQ(status_of(f.del("/notes/" + id, token)), 204);
    CHECK_EQ(status_of(f.get("/notes/" + id, token)), 404);
    CHECK_EQ(status_of(f.del("/notes/" + id, token)), 404);
    CHECK_EQ(json::parse(f.get("/notes", token)->body)["notes"].size(), 0u);
}

TEST(api_ownership_enforced) {
    ApiFixture f;
    const std::string alice = f.register_and_login("alice");
    const std::string bob = f.register_and_login("bob");
    const std::string id = f.upload(alice, "alice.txt", "alice-data").value("id", "");
    CHECK(!id.empty());
    CHECK_EQ(json::parse(f.get("/notes", bob)->body)["notes"].size(), 0u);  // bob sees nothing
    CHECK_EQ(status_of(f.get("/notes/" + id, bob)), 404);                  // cannot download
    CHECK_EQ(status_of(f.del("/notes/" + id, bob)), 404);                  // cannot delete
    CHECK_EQ(status_of(f.get("/notes/" + id, alice)), 200);                // still there for alice
}

TEST(api_upload_validation) {
    ApiFixture f;
    const std::string token = f.register_and_login("alice");
    CHECK_EQ(status_of(f.post("/notes", {{"filename", "a.txt"}}, token)), 400);
    CHECK_EQ(status_of(f.post("/notes", {{"filename", "a.txt"}, {"ciphertext", "***"}}, token)), 400);
    CHECK_EQ(status_of(f.post("/notes", {{"filename", "a.txt"}, {"ciphertext", ""}}, token)), 400);
    CHECK_EQ(status_of(f.post("/notes", {{"filename", "../x"}, {"ciphertext", "AAAA"}}, token)), 400);
    CHECK_EQ(status_of(f.post("/notes", {{"filename", ""}, {"ciphertext", "AAAA"}}, token)), 400);
    CHECK_EQ(status_of(f.post("/notes", {{"filename", "a"}, {"ciphertext", "AAAA"}, {"metadata", 1}}, token)), 400);
    // max_note_bytes is 1024 in the fixture
    CHECK_EQ(status_of(f.post("/notes", {{"filename", "big"}, {"ciphertext", enc::base64_encode(std::string(1025, 'x'))}},
                              token)),
             413);
    CHECK_EQ(status_of(f.post("/notes", {{"filename", "ok"}, {"ciphertext", enc::base64_encode(std::string(1024, 'x'))}},
                              token)),
             201);
}

TEST(api_bad_ids_and_routes) {
    ApiFixture f;
    const std::string token = f.register_and_login("alice");
    CHECK_EQ(status_of(f.get("/notes/not-an-id", token)), 404);
    CHECK_EQ(status_of(f.get("/notes/..%2F..%2Fnotes.db", token)), 404);
    CHECK_EQ(status_of(f.get("/notes/ffffffffffffffffffffffffffffffff", token)), 404);
    auto res = f.get("/no-such-route");
    CHECK_EQ(status_of(res), 404);
    CHECK(json::parse(res->body).contains("error"));
}

TEST(api_token_for_deleted_user_rejected) {
    ApiFixture f;
    const std::string token = f.register_and_login("alice");
    f.server->storage().with_db([](sqlite3* db) { sqlite3_exec(db, "DELETE FROM users", nullptr, nullptr, nullptr); });
    CHECK_EQ(status_of(f.get("/notes", token)), 401);
}

TEST(api_data_persists_across_restart) {
    const fs::path dir = make_temp_dir();
    ServerConfig config;
    config.data_dir = dir;
    config.jwt_secret = kSecret;
    config.pepper = "p";
    config.pbkdf2_iterations = 1000;
    config.log_requests = false;
    {
        NoteServer s(config);
        CHECK(s.storage().create_user("alice", PasswordHasher("p", 1000).hash("password123").encode(), kNow));
    }
    {
        NoteServer s(config);
        const int port = s.bind_to_any_port();
        std::thread t([&s] { s.listen_after_bind(); });
        s.wait_until_ready();
        httplib::Client c("127.0.0.1", port);
        CHECK_EQ(status_of(c.Post("/auth/login", json{{"username", "alice"}, {"password", "password123"}}.dump(),
                                  "application/json")),
                 200);
        s.stop();
        t.join();
    }
    fs::remove_all(dir);
}

TEST(load_secret_generates_and_reuses) {
    const fs::path dir = make_temp_dir();
    const std::string a = load_secret(dir, "NOTES_TEST_UNSET_VARIABLE", "jwt_secret");
    const std::string b = load_secret(dir, "NOTES_TEST_UNSET_VARIABLE", "jwt_secret");
    CHECK_EQ(a.size(), 64u);
    CHECK_EQ(a, b);
    const auto perms = fs::status(dir / "secrets" / "jwt_secret").permissions();
    CHECK((perms & (fs::perms::group_all | fs::perms::others_all)) == fs::perms::none);
    fs::remove_all(dir);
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
