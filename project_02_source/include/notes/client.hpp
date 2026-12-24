#pragma once
// Client module: session management, HTTP communication, local per-user storage
// and full E2EE integration with notes::crypto (Phuc) and notes::sharing (My).
//
// ClientSession is completely free of std::cin / std::cout so automated tests
// (integration_test.cpp) and the interactive CLI menu (src/client/main.cpp)
// drive the exact same code paths.
#include "notes/sharing.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace notes::client {

// Kept for smoke_test compatibility.
const char* status() noexcept;

struct ClientConfig {
    std::string host = "127.0.0.1";
    int port = 8080;
    std::filesystem::path data_dir = "client_data";
    int timeout_seconds = 30;
};

// Parses CLI flags (--host, --port, --dir, --version, --help).
// Returns false when the program should exit immediately with exit_code.
bool parse_args(int argc, char** argv, ClientConfig& config, int& exit_code);

// Outcome of any client operation: either ok == true, or a clear error description
// plus http_status (0 when the failure happened locally or over the network).
struct ApiResult {
    bool ok = false;
    int http_status = 0;
    std::string error;

    static ApiResult success(int status = 200) { return ApiResult{true, status, {}}; }
    static ApiResult failure(int status, std::string message) {
        return ApiResult{false, status, std::move(message)};
    }
};

struct UserInfo {
    std::int64_t id = 0;
    std::string username;
};

struct NoteSummary {
    std::string id;
    std::string filename;
    std::int64_t size = 0;
    std::int64_t created_at = 0;
};

// Output returned to the sender (Alice) after POST /shares succeeds.
// Alice sends {url (or token), owner_id, note_id, sender_public_b64} to Bob
// over an authenticated out-of-band channel (docs/SHARING.md).
struct ShareCreated {
    std::string token;
    std::string url;
    std::string note_id;
    std::int64_t owner_id = 0;
    std::int64_t recipient_id = 0;
    std::int64_t expires_at = 0;
    std::string sender_public_b64;
};

// Metadata of a shared note opened and decrypted by the recipient (Bob).
struct ShareOpened {
    std::string note_id;
    std::string filename;
    std::int64_t owner_id = 0;
    std::int64_t recipient_id = 0;
    std::int64_t size = 0;
    std::int64_t expires_at = 0;
};

// Stateful client session for a single local user profile under config.data_dir/<username>/.
// Holds the active JWT and any pending in-memory X25519 receive keypair (never written to disk),
// and persists session.json + keystore.json inside the per-user directory with mode 0600 on POSIX.
class ClientSession {
public:
    explicit ClientSession(ClientConfig config);
    ~ClientSession();

    ClientSession(const ClientSession&) = delete;
    ClientSession& operator=(const ClientSession&) = delete;

    const ClientConfig& config() const noexcept { return config_; }
    bool is_authenticated() const noexcept { return !jwt_token_.empty() && !username_.empty(); }
    const std::string& current_username() const noexcept { return username_; }
    std::int64_t current_user_id() const noexcept { return user_id_; }

    // Per-user local file paths (empty when no user is active).
    std::filesystem::path user_dir() const;
    std::filesystem::path keystore_path() const;
    std::filesystem::path session_path() const;

    // Attempts to reload the most recently active user's saved session from disk
    // and validates it against GET /auth/me. Clears stale tokens automatically.
    ApiResult resume_saved_session();

    // ---- Health & Authentication --------------------------------------------------------
    ApiResult check_health() const;
    ApiResult register_user(const std::string& username, const std::string& password);
    ApiResult login(const std::string& username, const std::string& password);
    ApiResult whoami(UserInfo& out);
    void logout();

    // ---- Personal Notes (integrated with notes::crypto) ---------------------------------
    // Encrypts local file_path with a fresh 256-bit AES-GCM key (AAD = remote_filename),
    // uploads ciphertext to POST /notes, stores the key in <dir>/<user>/keystore.json
    // and wipes the raw key from RAM. If remote_filename is empty, file_path's basename is used.
    ApiResult upload_note(const std::filesystem::path& file_path, NoteSummary& out,
                          const std::string& remote_filename = "");
    ApiResult list_notes(std::vector<NoteSummary>& out);
    // Downloads GET /notes/:id and decrypts into output_path using the local keystore.
    ApiResult download_note(const std::string& note_id, const std::filesystem::path& output_path);
    // Deletes DELETE /notes/:id on the server and removes its key from the local keystore.
    ApiResult delete_note(const std::string& note_id);

    // ---- E2EE Sharing (integrated with notes::sharing — docs/SHARING.md) ----------------
    // Step 1 (Recipient / Bob): generates a fresh in-memory X25519 receive keypair for one
    // incoming share (never persisted to disk) and outputs {user_id, Base64 public key}
    // so Bob can send them to Alice over an authenticated out-of-band channel.
    ApiResult prepare_receive_key(std::string& public_key_b64_out);
    bool has_receive_key() const noexcept { return static_cast<bool>(receive_keypair_); }
    std::optional<std::string> current_receive_public_b64() const;

    // Step 2 & 3 (Owner / Alice): wraps the note's local AES file key for recipient_public_b64
    // using notes::sharing::prepare_share_payload and sends POST /shares.
    ApiResult create_share(const std::string& note_id, std::int64_t recipient_id,
                           const std::string& recipient_public_b64, std::int64_t ttl_seconds,
                           ShareCreated& out);

    // Step 4 (Recipient / Bob): fetches GET /shares/:token with Bob's JWT, verifies the
    // expected ShareContext + Alice's out-of-band sender_public_b64 and decrypts via
    // notes::sharing::decrypt_shared_note, writes plaintext to output_path, wipes plaintext
    // from RAM and destroys the one-time in-memory receive keypair when consume_receive_key is true.
    ApiResult open_share(const std::string& token_or_url, const std::string& expected_note_id,
                         std::int64_t expected_owner_id,
                         const std::string& expected_sender_public_b64,
                         const std::filesystem::path& output_path, ShareOpened& out,
                         bool consume_receive_key = true);

    // Step 5 (Owner / Alice): calls DELETE /shares/:token to revoke future access.
    ApiResult revoke_share(const std::string& token_or_url);

private:
    std::filesystem::path last_session_marker() const;
    bool save_session_to_disk() const;
    void remove_session_from_disk() const;
    void clear_memory_session() noexcept;
    ApiResult handle_unauthorized(const std::string& server_error);

    ClientConfig config_;
    std::int64_t user_id_ = 0;
    std::string username_;
    std::string jwt_token_;
    notes::sharing::KeyPair receive_keypair_{nullptr, &EVP_PKEY_free};
};

}  // namespace notes::client
