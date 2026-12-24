// End-to-end integration tests driving a real NoteServer on a random port via ClientSession.
// Covers all 4 modules together (server + crypto + sharing + client):
//   - CLI flag parsing & unreachable server resilience
//   - Registration, login, duplicate/wrong-password errors, per-user session & keystore isolation
//   - Text & binary note upload -> list -> download (byte-for-byte AES-256-GCM) -> delete
//   - E2EE note sharing Alice -> Bob (X25519 + HKDF-SHA256 + AES-256-GCM envelope)
//   - Security rejections: unauthorized third user Charlie (404), forged sender public key / MITM,
//     wrong expected context, non-owner revoke denied (404), owner revoke (204 -> 410),
//     TTL expiry (410), and source note deletion cascade (404)
//   - Expired JWT auto-cleanup
#include "notes/client.hpp"
#include "notes/crypto.hpp"
#include "notes/server.hpp"
#include "notes/server/app.hpp"
#include "notes/server/encoding.hpp"
#include "notes/sharing.hpp"

#include <chrono>
#include <filesystem>
#include <functional>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace notes::client;
namespace srv = notes::server;
namespace fs = std::filesystem;

// ---- Minimal test runner (same style as server_test.cpp) --------------------------------
namespace {
int g_failures = 0;
int g_checks = 0;

std::vector<std::pair<std::string, std::function<void()>>>& registry() {
    static std::vector<std::pair<std::string, std::function<void()>>> tests;
    return tests;
}

struct Register {
    Register(const char* name, std::function<void()> fn) {
        registry().emplace_back(name, std::move(fn));
    }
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

fs::path make_temp_dir(const char* prefix) {
    const fs::path dir =
        fs::temp_directory_path() /
        (std::string(prefix) + srv::enc::hex_encode(srv::enc::random_bytes(6)));
    fs::create_directories(dir);
    return dir;
}

struct IntegrationEnv {
    fs::path root = make_temp_dir("notes-int-");
    std::unique_ptr<srv::NoteServer> server;
    std::thread server_thread;
    int port = 0;

    explicit IntegrationEnv(std::int64_t token_ttl = 3600, std::size_t max_note_bytes = 64 * 1024) {
        srv::ServerConfig cfg;
        cfg.data_dir = root / "server_data";
        cfg.jwt_secret = srv::enc::hex_encode(srv::enc::random_bytes(32));
        cfg.pepper = srv::enc::hex_encode(srv::enc::random_bytes(16));
        cfg.pbkdf2_iterations = 1000;  // fast test iterations
        cfg.token_ttl_seconds = token_ttl;
        cfg.max_note_bytes = max_note_bytes;
        cfg.log_requests = false;

        server = std::make_unique<srv::NoteServer>(cfg);
        port = server->bind_to_any_port();
        server_thread = std::thread([this] { server->listen_after_bind(); });
        server->wait_until_ready();
    }

    ~IntegrationEnv() {
        if (server) {
            server->stop();
        }
        if (server_thread.joinable()) {
            server_thread.join();
        }
        server.reset();
        std::error_code ec;
        fs::remove_all(root, ec);
    }

    ClientConfig client_cfg(const std::string& folder_name = "clients") const {
        ClientConfig cfg;
        cfg.host = "127.0.0.1";
        cfg.port = port;
        cfg.data_dir = root / folder_name;
        cfg.timeout_seconds = 5;
        return cfg;
    }
};

}  // namespace

// ---- CLI argument parser ----------------------------------------------------------------
TEST(cli_parse_args_validation) {
    ClientConfig cfg;
    int code = 0;
    const char* ok_argv[] = {"client", "--host", "localhost", "--port", "9090", "--dir", "/tmp/c"};
    CHECK(parse_args(7, const_cast<char**>(ok_argv), cfg, code));
    CHECK_EQ(code, 0);
    CHECK_EQ(cfg.host, std::string("localhost"));
    CHECK_EQ(cfg.port, 9090);
    CHECK_EQ(cfg.data_dir.string(), std::string("/tmp/c"));

    const char* bad_port[] = {"client", "--port", "70000"};
    CHECK(!parse_args(3, const_cast<char**>(bad_port), cfg, code));
    CHECK_EQ(code, 2);

    const char* unknown[] = {"client", "--bogus"};
    CHECK(!parse_args(2, const_cast<char**>(unknown), cfg, code));
    CHECK_EQ(code, 2);
}

// ---- Auth, duplicate usernames, wrong passwords, session persistence --------------------
TEST(auth_register_login_and_session_resume) {
    IntegrationEnv env;
    // Shared client_data root proves Alice and Bob get isolated subdirectories (<dir>/alice, <dir>/bob).
    ClientSession alice(env.client_cfg("shared_client_dir"));
    ClientSession bob(env.client_cfg("shared_client_dir"));

    CHECK(alice.check_health().ok);
    CHECK(!alice.is_authenticated());

    CHECK_EQ(alice.register_user("alice", "AlicePass123!").http_status, 201);
    // Duplicate username (case-insensitive) -> 409
    CHECK_EQ(alice.register_user("ALICE", "AlicePass123!").http_status, 409);
    // Short password -> 400
    CHECK_EQ(alice.register_user("bob", "short").http_status, 400);
    CHECK_EQ(bob.register_user("bob", "BobSecret456!").http_status, 201);

    // Wrong password -> 401
    const ApiResult bad_pw = alice.login("alice", "WrongPass999!");
    CHECK(!bad_pw.ok);
    CHECK_EQ(bad_pw.http_status, 401);
    CHECK(!alice.is_authenticated());

    // Valid logins
    CHECK(alice.login("alice", "AlicePass123!").ok);
    CHECK(bob.login("bob", "BobSecret456!").ok);
    CHECK(alice.is_authenticated());
    CHECK(bob.is_authenticated());
    CHECK(alice.user_dir() != bob.user_dir());
    CHECK(fs::exists(alice.session_path()));
    CHECK(fs::exists(bob.session_path()));

    UserInfo me_alice;
    CHECK(alice.whoami(me_alice).ok);
    CHECK_EQ(me_alice.username, std::string("alice"));

    // A fresh ClientSession pointed at Bob's data dir resumes Bob's active session via GET /auth/me.
    {
        ClientSession resumed(env.client_cfg("shared_client_dir"));
        CHECK(resumed.resume_saved_session().ok);
        CHECK_EQ(resumed.current_username(), std::string("bob"));
    }

    // Logout wipes RAM and removes session.json from disk.
    alice.logout();
    CHECK(!alice.is_authenticated());
    CHECK(!fs::exists(env.root / "shared_client_dir" / "alice" / "session.json"));
}

// ---- Upload -> List -> Download (text + binary byte-exact) -> Delete --------------------
TEST(notes_e2ee_upload_list_download_delete_and_ownership) {
    IntegrationEnv env;
    ClientSession alice(env.client_cfg("alice_dir"));
    ClientSession bob(env.client_cfg("bob_dir"));

    CHECK(alice.register_user("alice", "AlicePass123!").ok);
    CHECK(alice.login("alice", "AlicePass123!").ok);
    CHECK(bob.register_user("bob", "BobSecret456!").ok);
    CHECK(bob.login("bob", "BobSecret456!").ok);

    // 1. Text file
    const fs::path work = env.root / "files";
    fs::create_directories(work);
    const fs::path text_in = work / "plan.txt";
    const std::string text_content = "Ke hoach mat ma hoc Lab02 - AES-256-GCM & E2EE!\nLine 2.";
    CHECK(notes::crypto::write_file_bytes(
        text_in.string(), std::vector<uint8_t>(text_content.begin(), text_content.end())));

    NoteSummary text_meta;
    CHECK(alice.upload_note(text_in, text_meta).ok);
    CHECK_EQ(text_meta.filename, std::string("plan.txt"));
    CHECK_EQ(text_meta.id.size(), 32u);
    CHECK(fs::exists(alice.keystore_path()));

    // 2. Arbitrary binary file (all 256 byte values 0x00..0xFF repeated)
    std::vector<uint8_t> bin_data(1024);
    for (std::size_t i = 0; i < bin_data.size(); ++i) {
        bin_data[i] = static_cast<uint8_t>(i & 0xFFu);
    }
    const fs::path bin_in = work / "payload.bin";
    CHECK(notes::crypto::write_file_bytes(bin_in.string(), bin_data));

    NoteSummary bin_meta;
    CHECK(alice.upload_note(bin_in, bin_meta, "custom_name.bin").ok);
    CHECK_EQ(bin_meta.filename, std::string("custom_name.bin"));

    // Server blob on disk must NOT equal plaintext (server only stores ciphertext).
    const auto raw_server_blob = env.server->storage().read_blob(text_meta.id);
    CHECK(raw_server_blob.has_value());
    if (raw_server_blob) {
        CHECK(*raw_server_blob != text_content);
    }

    // 3. List notes: Alice sees 2, Bob sees 0.
    std::vector<NoteSummary> alice_notes;
    CHECK(alice.list_notes(alice_notes).ok);
    CHECK_EQ(alice_notes.size(), 2u);

    std::vector<NoteSummary> bob_notes;
    CHECK(bob.list_notes(bob_notes).ok);
    CHECK_EQ(bob_notes.size(), 0u);

    // 4. Download & decrypt byte-for-byte
    const fs::path text_out = work / "out" / "plan_decrypted.txt";
    CHECK(alice.download_note(text_meta.id, text_out).ok);
    const auto dec_text = notes::crypto::read_file_bytes(text_out.string());
    CHECK(dec_text.has_value());
    if (dec_text) {
        CHECK_EQ(std::string(dec_text->begin(), dec_text->end()), text_content);
    }

    const fs::path bin_out = work / "out" / "payload_decrypted.bin";
    CHECK(alice.download_note(bin_meta.id, bin_out).ok);
    const auto dec_bin = notes::crypto::read_file_bytes(bin_out.string());
    CHECK(dec_bin.has_value());
    if (dec_bin) {
        CHECK(*dec_bin == bin_data);
    }

    // 5. Ownership enforced: Bob cannot download or delete Alice's note (404).
    CHECK_EQ(bob.download_note(text_meta.id, work / "bob_steal.txt").http_status, 404);
    CHECK_EQ(bob.delete_note(text_meta.id).http_status, 404);

    // 6. Delete note: Alice deletes text_meta -> removed from server AND local keystore.
    CHECK_EQ(alice.delete_note(text_meta.id).http_status, 204);
    CHECK(!notes::crypto::load_key_local(alice.keystore_path().string(), text_meta.id).has_value());
    CHECK_EQ(alice.download_note(text_meta.id, work / "after_del.txt").http_status, 404);
    CHECK_EQ(alice.delete_note(text_meta.id).http_status, 404);
}

// ---- E2EE Sharing: Alice -> Bob + Charlie denied + MITM/tamper + Revoke + Expiry + Cascade
TEST(sharing_e2ee_alice_to_bob_and_security_controls) {
    IntegrationEnv env;
    ClientSession alice(env.client_cfg("alice_dir"));
    ClientSession bob(env.client_cfg("bob_dir"));
    ClientSession charlie(env.client_cfg("charlie_dir"));

    CHECK(alice.register_user("alice", "AlicePass123!").ok);
    CHECK(alice.login("alice", "AlicePass123!").ok);
    CHECK(bob.register_user("bob", "BobSecret456!").ok);
    CHECK(bob.login("bob", "BobSecret456!").ok);
    CHECK(charlie.register_user("charlie", "CharliePass789!").ok);
    CHECK(charlie.login("charlie", "CharliePass789!").ok);

    // Alice uploads a binary note (contains NUL and high bytes).
    const fs::path work = env.root / "share_files";
    fs::create_directories(work);
    std::vector<uint8_t> secret_bytes(513);
    for (std::size_t i = 0; i < secret_bytes.size(); ++i) {
        secret_bytes[i] = static_cast<uint8_t>((i * 37u + 11u) & 0xFFu);
    }
    const fs::path src_file = work / "blueprint.bin";
    CHECK(notes::crypto::write_file_bytes(src_file.string(), secret_bytes));

    NoteSummary note;
    CHECK(alice.upload_note(src_file, note).ok);

    // Step 1: Bob generates his one-time in-memory X25519 receive keypair.
    std::string bob_pub_b64;
    CHECK(bob.prepare_receive_key(bob_pub_b64).ok);
    CHECK(bob.has_receive_key());
    CHECK(!bob_pub_b64.empty());

    // Local validation checks on create_share
    ShareCreated bad_share;
    CHECK(!alice.create_share(note.id, alice.current_user_id(), bob_pub_b64, 300, bad_share).ok);
    CHECK(!alice.create_share(note.id, bob.current_user_id(), bob_pub_b64, 0, bad_share).ok);
    CHECK(!alice
               .create_share(note.id, bob.current_user_id(), bob_pub_b64,
                             notes::sharing::max_ttl_seconds + 1, bad_share)
               .ok);

    // Step 2 & 3: Alice creates an E2EE share for Bob (TTL = 600s).
    ShareCreated created;
    const ApiResult create_res =
        alice.create_share(note.id, bob.current_user_id(), bob_pub_b64, 600, created);
    CHECK(create_res.ok);
    CHECK_EQ(create_res.http_status, 201);
    CHECK_EQ(created.token.size(), 64u);
    CHECK_EQ(created.url, "/shares/" + created.token);
    CHECK_EQ(created.owner_id, alice.current_user_id());
    CHECK_EQ(created.recipient_id, bob.current_user_id());
    CHECK(!created.sender_public_b64.empty());

    // Third user Charlie trying to open Bob's share -> 404 (server hides existence from non-recipients).
    std::string charlie_pub;
    CHECK(charlie.prepare_receive_key(charlie_pub).ok);
    ShareOpened charlie_opened;
    const ApiResult charlie_try = charlie.open_share(
        created.url, note.id, alice.current_user_id(), created.sender_public_b64,
        work / "charlie_out.bin", charlie_opened);
    CHECK(!charlie_try.ok);
    CHECK_EQ(charlie_try.http_status, 404);
    CHECK(!fs::exists(work / "charlie_out.bin"));

    // MITM / out-of-band mismatch: if Bob is given a forged sender public key, decryption is refused
    // and Bob's receive key remains alive until a valid open or explicit reset.
    ShareOpened forged_opened;
    const ApiResult forged_try = bob.open_share(
        created.url, note.id, alice.current_user_id(), charlie_pub, work / "forged_out.bin",
        forged_opened);
    CHECK(!forged_try.ok);
    CHECK(bob.has_receive_key());
    CHECK(!fs::exists(work / "forged_out.bin"));

    // Step 4: Bob opens the share with the verified sender public key & context -> byte-exact match!
    const fs::path bob_out = work / "bob_received.bin";
    ShareOpened opened;
    const ApiResult open_res = bob.open_share(
        "http://127.0.0.1:" + std::to_string(env.port) + created.url, note.id,
        alice.current_user_id(), created.sender_public_b64, bob_out, opened);
    CHECK(open_res.ok);
    CHECK_EQ(open_res.http_status, 200);
    CHECK_EQ(opened.note_id, note.id);
    CHECK_EQ(opened.filename, std::string("blueprint.bin"));
    CHECK_EQ(opened.owner_id, alice.current_user_id());
    // Receive keypair was automatically destroyed after one successful open.
    CHECK(!bob.has_receive_key());

    const auto bob_bytes = notes::crypto::read_file_bytes(bob_out.string());
    CHECK(bob_bytes.has_value());
    if (bob_bytes) {
        CHECK(*bob_bytes == secret_bytes);
    }

    // Step 5 (Revoke): Bob cannot revoke Alice's share (404); Alice revokes (204).
    CHECK_EQ(bob.revoke_share(created.url).http_status, 404);
    CHECK_EQ(alice.revoke_share(created.token).http_status, 204);
    // Re-revoking an already revoked share -> 404
    CHECK_EQ(alice.revoke_share(created.token).http_status, 404);

    // After revocation, Bob (even with a fresh key) gets 410 Gone from the server.
    std::string bob_pub2;
    CHECK(bob.prepare_receive_key(bob_pub2).ok);
    const ApiResult after_revoke = bob.open_share(
        created.url, note.id, alice.current_user_id(), created.sender_public_b64,
        work / "after_revoke.bin", opened);
    CHECK(!after_revoke.ok);
    CHECK_EQ(after_revoke.http_status, 410);

    // Expiry test: Alice creates a 1-second TTL share, waits >1s -> Bob receives 410 Gone.
    ShareCreated short_share;
    CHECK(alice.create_share(note.id, bob.current_user_id(), bob_pub2, 1, short_share).ok);
    std::this_thread::sleep_for(std::chrono::milliseconds(1300));
    const ApiResult expired_open = bob.open_share(
        short_share.url, note.id, alice.current_user_id(), short_share.sender_public_b64,
        work / "expired.bin", opened);
    CHECK(!expired_open.ok);
    CHECK_EQ(expired_open.http_status, 410);

    // Cascade deletion test: Alice creates a valid share, then deletes the underlying note -> 404.
    ShareCreated cascade_share;
    CHECK(alice.create_share(note.id, bob.current_user_id(), bob_pub2, 600, cascade_share).ok);
    CHECK_EQ(alice.delete_note(note.id).http_status, 204);
    CHECK_EQ(alice.download_note(note.id, work / "deleted_dl.bin").http_status, 404);
    const ApiResult cascade_open = bob.open_share(
        cascade_share.url, note.id, alice.current_user_id(), cascade_share.sender_public_b64,
        work / "cascade.bin", opened);
    CHECK(!cascade_open.ok);
    CHECK_EQ(cascade_open.http_status, 404);
}

// ---- Expired JWT handling ---------------------------------------------------------------
TEST(expired_jwt_clears_session_cleanly) {
    IntegrationEnv env(/*token_ttl=*/1);
    ClientSession alice(env.client_cfg());
    CHECK(alice.register_user("alice", "AlicePass123!").ok);
    CHECK(alice.login("alice", "AlicePass123!").ok);
    CHECK(alice.is_authenticated());

    std::this_thread::sleep_for(std::chrono::milliseconds(1500));

    std::vector<NoteSummary> notes;
    const ApiResult r = alice.list_notes(notes);
    CHECK(!r.ok);
    CHECK_EQ(r.http_status, 401);
    // Stale token is automatically cleared so the UI drops back to the login menu.
    CHECK(!alice.is_authenticated());
}

// ---- Offline / unreachable server resilience --------------------------------------------
TEST(unreachable_server_returns_error_without_crash) {
    const fs::path tmp = make_temp_dir("notes-offline-");
    int closed_port = 0;
    {
        IntegrationEnv temp_env;
        closed_port = temp_env.port;
    }  // server stopped here

    ClientConfig cfg;
    cfg.host = "127.0.0.1";
    cfg.port = closed_port;
    cfg.data_dir = tmp;
    cfg.timeout_seconds = 1;

    ClientSession offline(cfg);
    const ApiResult h = offline.check_health();
    CHECK(!h.ok);
    CHECK_EQ(h.http_status, 0);
    CHECK(!h.error.empty());

    const ApiResult l = offline.login("alice", "AlicePass123!");
    CHECK(!l.ok);
    CHECK_EQ(l.http_status, 0);

    std::error_code ec;
    fs::remove_all(tmp, ec);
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
