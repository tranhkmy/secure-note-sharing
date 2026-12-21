#include "notes/sharing.hpp"
#include "notes/crypto.hpp"
#include "notes/server/app.hpp"
#include "notes/server/encoding.hpp"

#include <nlohmann/json.hpp>
#include <sqlite3.h>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <thread>

using namespace notes::sharing;
namespace crypto = notes::crypto;
namespace server = notes::server;
namespace enc = server::enc;
namespace fs = std::filesystem;
using json = nlohmann::json;
int checks = 0;
#define CHECK(x) do { if (!(x)) throw std::runtime_error(std::string(#x) + " line " + std::to_string(__LINE__)); ++checks; } while (0)

std::string b64(const Bytes& data) {
    return enc::base64_encode(std::string_view(reinterpret_cast<const char*>(data.data()), data.size()));
}
int status(const httplib::Result& r) { return r ? r->status : -1; }

struct Fixture {
    fs::path dir = fs::temp_directory_path() / ("sharing-test-" + enc::hex_encode(enc::random_bytes(8)));
    server::ServerConfig config;
    std::unique_ptr<server::NoteServer> app;
    std::thread thread;
    int port = -1;
    Fixture() {
        config.data_dir = dir;
        config.jwt_secret = std::string(32, 's');
        config.pepper = "test-pepper";
        config.pbkdf2_iterations = 1000;
        config.log_requests = false;
        start();
    }
    void start() {
        app = std::make_unique<server::NoteServer>(config);
        port = app->bind_to_any_port();
        if (port <= 0) throw std::runtime_error("cannot bind test server");
        thread = std::thread([this] { app->listen_after_bind(); });
        app->wait_until_ready();
    }
    void stop() {
        if (thread.joinable()) { app->stop(); thread.join(); }
        app.reset();
    }
    ~Fixture() { stop(); std::error_code ec; fs::remove_all(dir, ec); }
    httplib::Headers headers(const std::string& token) {
        if (token.empty()) return {};
        return {{"Authorization", "Bearer " + token}};
    }
    httplib::Result post(const std::string& path, const json& body, const std::string& token = "") {
        httplib::Client c("127.0.0.1", port);
        return c.Post(path, headers(token), body.dump(), "application/json");
    }
    httplib::Result get(const std::string& path, const std::string& token = "") {
        httplib::Client c("127.0.0.1", port);
        return c.Get(path, headers(token));
    }
    httplib::Result del(const std::string& path, const std::string& token = "") {
        httplib::Client c("127.0.0.1", port);
        return c.Delete(path, headers(token));
    }
    std::pair<std::int64_t,std::string> account(const std::string& name) {
        const json credentials{{"username", name}, {"password", "password123"}};
        auto r = post("/auth/register", credentials);
        CHECK(status(r) == 201);
        const auto id = json::parse(r->body).at("id").get<std::int64_t>();
        r = post("/auth/login", credentials);
        CHECK(status(r) == 200);
        return {id, json::parse(r->body).at("token").get<std::string>()};
    }
};

void key_tests() {
    auto alice = generate_keypair();
    auto bob = generate_keypair();
    auto eve = generate_keypair();
    CHECK(alice && bob && eve);
    auto ap = public_key(alice), bp = public_key(bob);
    CHECK(ap && bp && *ap != *bp);
    auto a = derive_session_key(alice, *bp, {1,2,3});
    auto b = derive_session_key(bob, *ap, {1,2,3});
    CHECK(a && b && *a == *b && a->size() == 32);
    auto other = derive_session_key(bob, *ap, {4,5,6});
    CHECK(other && *other != *a);
    CHECK(!derive_session_key(alice, Bytes(32, 0), {1}));
    CHECK(!derive_session_key(alice, Bytes(31), {1}));
    crypto::secure_zero(*a); crypto::secure_zero(*b); crypto::secure_zero(*other);
    CHECK(a->empty() && b->empty());

    auto file_key = crypto::generate_key();
    ShareContext ctx{std::string(32, 'a'), 1, 2};
    auto e = wrap_file_key(file_key, *bp, ctx);
    CHECK(e && e->ciphertext != file_key);
    auto e2 = wrap_file_key(file_key, *bp, ctx);
    CHECK(e2 && e2->sender_public != e->sender_public);
    auto parsed = parse_envelope(envelope_json(*e));
    CHECK(parsed && parsed->ciphertext == e->ciphertext);
    auto recovered = unwrap_file_key(*parsed, bob, e->sender_public, ctx);
    CHECK(recovered && *recovered == file_key);
    CHECK(!unwrap_file_key(*e, eve, e->sender_public, ctx));
    CHECK(!unwrap_file_key(*e, bob, *ap, ctx));
    auto bad = *e; bad.tag[0] ^= 1;
    CHECK(!unwrap_file_key(bad, bob, e->sender_public, ctx));
    bad = *e; bad.ciphertext[0] ^= 1;
    CHECK(!unwrap_file_key(bad, bob, e->sender_public, ctx));
    bad = *e; bad.nonce[0] ^= 1;
    CHECK(!unwrap_file_key(bad, bob, e->sender_public, ctx));
    auto other_ctx = ctx; other_ctx.note_id[0] = 'b';
    CHECK(!unwrap_file_key(*e, bob, e->sender_public, other_ctx));
    other_ctx = ctx; other_ctx.owner_id = 3;
    CHECK(!unwrap_file_key(*e, bob, e->sender_public, other_ctx));
    CHECK(!wrap_file_key(Bytes(31), *bp, ctx));
    CHECK(!parse_envelope("{}"));
    auto malformed = json::parse(envelope_json(*e)); malformed["tag"] = "not/base64!";
    CHECK(!parse_envelope(malformed.dump()));
    crypto::secure_zero(file_key); crypto::secure_zero(*recovered);
    std::cout << "[PASS] X25519, HKDF, AES key wrapping, peer/context/tamper rejection\n";
}

void api_tests() {
    Fixture f;
    const auto alice = f.account("alice");
    const auto bob = f.account("bob");
    const auto eve = f.account("eve");
    auto recipient = generate_keypair();
    auto bp = public_key(recipient);
    CHECK(bp);
    const Bytes content{0, 1, 2, 255, 'n', 'o', 't', 'e'};
    const auto input = (f.dir / "input.bin").string();
    const auto keystore = (f.dir / "keys.json").string();
    CHECK(crypto::write_file_bytes(input, content));
    auto upload = crypto::prepare_upload_payload(input, "note.bin");
    CHECK(upload);
    auto r = f.post("/notes", json::parse(upload->json_body), alice.second);
    CHECK(status(r) == 201);
    const auto id = json::parse(r->body).at("id").get<std::string>();
    CHECK(crypto::save_key_local(keystore, id, upload->key));
    crypto::secure_zero(upload->key);
    ShareContext ctx{id, alice.first, bob.first};
    auto payload = prepare_share_payload(ctx, b64(*bp), keystore, 60);
    CHECK(payload);
    auto body = json::parse(payload->json_body);
    CHECK(status(f.post("/shares", body)) == 401);
    CHECK(status(f.post("/shares", body, eve.second)) == 404);
    auto bad = body; bad["ttl_seconds"] = 0;
    CHECK(status(f.post("/shares", bad, alice.second)) == 400);
    bad["ttl_seconds"] = max_ttl_seconds + 1;
    CHECK(status(f.post("/shares", bad, alice.second)) == 400);
    bad = body; bad["recipient_id"] = 999999;
    CHECK(status(f.post("/shares", bad, alice.second)) == 404);
    bad = body; bad["envelope"]["tag"] = "bad";
    CHECK(status(f.post("/shares", bad, alice.second)) == 400);
    r = f.post("/shares", body, alice.second);
    CHECK(status(r) == 201);
    auto info = json::parse(r->body);
    const auto url = info.at("url").get<std::string>();
    CHECK(url.size() == 72 && r->get_header_value("Location") == url);
    CHECK(status(f.get(url)) == 401);
    CHECK(status(f.get(url, eve.second)) == 404);
    CHECK(status(f.get(url, alice.second)) == 404);
    CHECK(status(f.get("/notes/" + id, bob.second)) == 404);
    r = f.get(url, bob.second);
    CHECK(status(r) == 200 && r->get_header_value("Cache-Control") == "no-store");
    auto clear = decrypt_shared_note(r->body, recipient, payload->sender_public_b64, ctx);
    CHECK(clear && *clear == content);
    crypto::secure_zero(*clear);
    auto corrupt = json::parse(r->body);
    corrupt["metadata"]["tag"] = "AAAAAAAAAAAAAAAAAAAAAA==";
    CHECK(!decrypt_shared_note(corrupt.dump(), recipient, payload->sender_public_b64, ctx));
    std::cout << "[PASS] authenticated upload -> share URL -> recipient decrypts original bytes\n";
    // SQLite persists shares across restart.
    f.stop(); f.start();
    CHECK(status(f.get(url, bob.second)) == 200);
    CHECK(status(f.del(url, bob.second)) == 404);
    CHECK(status(f.del(url, alice.second)) == 204);
    CHECK(status(f.get(url, bob.second)) == 410);
    CHECK(status(f.get(url, eve.second)) == 404);
    CHECK(status(f.del(url, alice.second)) == 404);
    std::cout << "[PASS] persisted share, owner-only revoke, wrong recipient denied\n";

    bad = body; bad["ttl_seconds"] = 1;
    r = f.post("/shares", bad, alice.second);
    CHECK(status(r) == 201);
    const auto short_url = json::parse(r->body).at("url").get<std::string>();
    CHECK(short_url != url);
    std::this_thread::sleep_for(std::chrono::milliseconds(1200));
    CHECK(status(f.get(short_url, bob.second)) == 410);
    r = f.post("/shares", body, alice.second);
    CHECK(status(r) == 201);
    const auto active_url = json::parse(r->body).at("url").get<std::string>();
    CHECK(status(f.del("/notes/" + id, alice.second)) == 204);
    CHECK(status(f.get(active_url, bob.second)) == 404);
    CHECK(status(f.get("/shares/" + std::string(64, '0'), bob.second)) == 404);
    std::cout << "[PASS] expiration, deletion cascade, unknown tokens\n";
}

int main() {
    try {
        key_tests();
        api_tests();
        std::cout << "ALL SHARING TESTS PASSED (" << checks << " checks)\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
