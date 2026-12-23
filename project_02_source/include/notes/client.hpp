#pragma once
// Client module: session management, HTTP communication, local per-user storage
// and integration with notes::crypto (and notes::sharing once merged into main).
//
// ClientSession is completely free of std::cin / std::cout so automated tests
// (integration_test.cpp) and the interactive CLI menu (src/client/main.cpp) can
// drive the exact same code paths.
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace notes::client {

// Kept for smoke_test compatibility.
const char* status() noexcept;

// Whether end-to-end sharing is active in this build (false while notes::sharing
// on main is still a starter placeholder; flips to true once sharing is merged).
bool is_sharing_supported() noexcept;

struct ClientConfig {
    std::string host = "127.0.0.1";
    int port = 8080;
    std::filesystem::path data_dir = "client_data";
    int timeout_seconds = 10;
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

struct ShareCreated {
    std::string share_token;
    std::string share_path;
    std::string note_id;
    std::string recipient;  // empty for public links
    std::int64_t expires_at = 0;
    std::optional<std::int64_t> max_views;
};

struct ShareOpened {
    std::string note_id;
    std::string filename;
    std::string owner_username;
    std::int64_t size = 0;
    std::int64_t expires_at = 0;
    std::optional<std::int64_t> views_left;
};

// Stateful client session for a single local user profile under config.data_dir/<username>/.
// Holds the active JWT in memory (wiped on logout or destruction) and persists session
// and keystore files inside the per-user directory with owner-only permissions (0600 on POSIX).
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
    std::filesystem::path identity_path() const;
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

    // ---- Identity Keys & E2EE Sharing (pending notes::sharing merge on main) ------------
    // Ensures <dir>/<user>/identity.json exists and publishes public keys via PUT /keys/identity.
    ApiResult ensure_identity_keys(std::string& fingerprint_out);
    ApiResult my_fingerprint(std::string& fingerprint_out);
    ApiResult peer_fingerprint(const std::string& peer_username, std::string& fingerprint_out);

    ApiResult create_share(const std::string& note_id, const std::string& recipient_username,
                           std::int64_t ttl_seconds, std::optional<std::int64_t> max_views,
                           ShareCreated& out);
    // Fetches GET /shares/:token, unwraps the file key, verifies AES-256-GCM (AAD = note.filename)
    // via notes::crypto::decrypt_aes_gcm, writes plaintext to output_path and wipes the file key.
    ApiResult open_share(const std::string& token_or_path, const std::filesystem::path& output_path,
                         ShareOpened& out);
    ApiResult revoke_share(const std::string& token_or_path);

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
};

}  // namespace notes::client
