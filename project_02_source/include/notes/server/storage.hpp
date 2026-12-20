#pragma once
// Persistent storage: SQLite database for users and note metadata, one file per encrypted note.
//
// Layout under data_dir:
//   notes.db           users, notes (and later the sharing tables)
//   blobs/<id>.bin     ciphertext uploaded by the client, never decrypted by the server
#include <cstdint>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

struct sqlite3;

namespace notes::server {

struct User {
    std::int64_t id = 0;
    std::string username;
    std::string password_hash;  // PasswordRecord::encode()
    std::int64_t created_at = 0;
};

struct NoteMeta {
    std::string id;  // 32 hex characters (128 random bits)
    std::int64_t owner_id = 0;
    std::string filename;
    std::int64_t size = 0;         // ciphertext bytes
    std::string metadata_json;     // opaque client metadata (nonce, wrapped key, algorithm...)
    std::int64_t created_at = 0;
};

class Storage {
public:
    explicit Storage(const std::filesystem::path& data_dir);
    ~Storage();
    Storage(const Storage&) = delete;
    Storage& operator=(const Storage&) = delete;

    // Users. Usernames are unique case-insensitively. Returns nullopt if the name is taken.
    std::optional<std::int64_t> create_user(const std::string& username, const std::string& password_hash,
                                            std::int64_t now);
    std::optional<User> find_user_by_username(const std::string& username);
    std::optional<User> find_user_by_id(std::int64_t id);
    bool update_password_hash(std::int64_t user_id, const std::string& password_hash);

    // Notes. The ciphertext is written to disk before the row is inserted.
    NoteMeta create_note(std::int64_t owner_id, const std::string& filename, const std::string& metadata_json,
                         const std::string& ciphertext, std::int64_t now);
    std::vector<NoteMeta> list_notes(std::int64_t owner_id);
    // No ownership check: for modules (sharing) that enforce their own rules.
    std::optional<NoteMeta> get_note(const std::string& note_id);
    // Returns nullopt when the note does not exist or belongs to someone else.
    std::optional<NoteMeta> get_note_for_owner(const std::string& note_id, std::int64_t owner_id);
    std::optional<std::string> read_blob(const std::string& note_id);
    // Deletes row and blob only if owned by owner_id.
    bool delete_note(const std::string& note_id, std::int64_t owner_id);

    // Run code with exclusive access to the database, e.g. to create the sharing tables.
    void with_db(const std::function<void(sqlite3*)>& fn);

    static bool is_valid_note_id(const std::string& note_id);

private:
    std::filesystem::path blob_path(const std::string& note_id) const;
    void migrate();

    std::filesystem::path data_dir_;
    std::filesystem::path blob_dir_;
    sqlite3* db_ = nullptr;
    std::mutex mutex_;
};

}  // namespace notes::server
