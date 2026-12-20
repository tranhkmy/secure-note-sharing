#include "notes/server/storage.hpp"

#include "notes/server/encoding.hpp"

#include <sqlite3.h>

#include <fstream>
#include <sstream>
#include <stdexcept>
#include <system_error>

namespace notes::server {
namespace fs = std::filesystem;

namespace {

[[noreturn]] void fail(sqlite3* db, const std::string& what) {
    throw std::runtime_error(what + ": " + (db ? sqlite3_errmsg(db) : "no database"));
}

// RAII wrapper for prepared statements. All SQL uses bound parameters (no string concatenation),
// which prevents SQL injection.
class Statement {
public:
    Statement(sqlite3* db, const char* sql) : db_(db) {
        if (sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr) != SQLITE_OK) fail(db, "prepare");
    }
    ~Statement() { sqlite3_finalize(stmt_); }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    Statement& bind(int index, std::int64_t value) {
        check(sqlite3_bind_int64(stmt_, index, value));
        return *this;
    }
    Statement& bind(int index, const std::string& value) {
        check(sqlite3_bind_text(stmt_, index, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT));
        return *this;
    }
    // Returns true while a row is available.
    bool step() {
        const int rc = sqlite3_step(stmt_);
        if (rc == SQLITE_ROW) return true;
        if (rc == SQLITE_DONE) return false;
        fail(db_, "step");
    }
    int step_raw() { return sqlite3_step(stmt_); }
    std::int64_t int64(int col) const { return sqlite3_column_int64(stmt_, col); }
    std::string text(int col) const {
        const auto* p = reinterpret_cast<const char*>(sqlite3_column_text(stmt_, col));
        return p ? std::string(p, static_cast<std::size_t>(sqlite3_column_bytes(stmt_, col))) : std::string();
    }

private:
    void check(int rc) {
        if (rc != SQLITE_OK) fail(db_, "bind");
    }
    sqlite3* db_;
    sqlite3_stmt* stmt_ = nullptr;
};

void exec(sqlite3* db, const char* sql) {
    char* err = nullptr;
    if (sqlite3_exec(db, sql, nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err ? err : "unknown";
        sqlite3_free(err);
        throw std::runtime_error(std::string("sqlite exec: ") + msg);
    }
}

User read_user(const Statement& st) {
    return User{st.int64(0), st.text(1), st.text(2), st.int64(3)};
}

NoteMeta read_note(const Statement& st) {
    return NoteMeta{st.text(0), st.int64(1), st.text(2), st.int64(3), st.text(4), st.int64(5)};
}

constexpr const char* kNoteColumns = "id, owner_id, filename, size, metadata, created_at";

void make_private_dir(const fs::path& dir) {
    fs::create_directories(dir);
    std::error_code ec;
    fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace, ec);  // best effort (0700)
}

}  // namespace

Storage::Storage(const fs::path& data_dir) : data_dir_(data_dir), blob_dir_(data_dir / "blobs") {
    make_private_dir(data_dir_);
    make_private_dir(blob_dir_);
    const std::string db_path = (data_dir_ / "notes.db").string();
    if (sqlite3_open_v2(db_path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                        nullptr) != SQLITE_OK) {
        std::string msg = db_ ? sqlite3_errmsg(db_) : "out of memory";
        sqlite3_close(db_);
        db_ = nullptr;
        throw std::runtime_error("cannot open database: " + msg);
    }
    sqlite3_busy_timeout(db_, 5000);
    exec(db_, "PRAGMA foreign_keys = ON;");
    exec(db_, "PRAGMA journal_mode = WAL;");
    migrate();
}

Storage::~Storage() {
    if (db_) sqlite3_close(db_);
}

void Storage::migrate() {
    exec(db_,
         "CREATE TABLE IF NOT EXISTS users ("
         "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
         "  username TEXT NOT NULL UNIQUE COLLATE NOCASE,"
         "  password_hash TEXT NOT NULL,"
         "  created_at INTEGER NOT NULL"
         ");"
         "CREATE TABLE IF NOT EXISTS notes ("
         "  id TEXT PRIMARY KEY,"
         "  owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
         "  filename TEXT NOT NULL,"
         "  size INTEGER NOT NULL,"
         "  metadata TEXT NOT NULL DEFAULT '{}',"
         "  created_at INTEGER NOT NULL"
         ");"
         "CREATE INDEX IF NOT EXISTS idx_notes_owner ON notes(owner_id);");
}

bool Storage::is_valid_note_id(const std::string& note_id) {
    if (note_id.size() != 32) return false;
    for (char c : note_id) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

fs::path Storage::blob_path(const std::string& note_id) const {
    // note_id is validated as 32 lowercase hex characters, so it cannot escape blob_dir_.
    if (!is_valid_note_id(note_id)) throw std::invalid_argument("invalid note id");
    return blob_dir_ / (note_id + ".bin");
}

std::optional<std::int64_t> Storage::create_user(const std::string& username, const std::string& password_hash,
                                                 std::int64_t now) {
    std::lock_guard<std::mutex> lock(mutex_);
    Statement st(db_, "INSERT INTO users(username, password_hash, created_at) VALUES(?, ?, ?)");
    st.bind(1, username).bind(2, password_hash).bind(3, now);
    const int rc = st.step_raw();
    if (rc == SQLITE_CONSTRAINT) return std::nullopt;  // username taken
    if (rc != SQLITE_DONE) fail(db_, "insert user");
    return sqlite3_last_insert_rowid(db_);
}

std::optional<User> Storage::find_user_by_username(const std::string& username) {
    std::lock_guard<std::mutex> lock(mutex_);
    Statement st(db_, "SELECT id, username, password_hash, created_at FROM users WHERE username = ?");
    st.bind(1, username);
    if (!st.step()) return std::nullopt;
    return read_user(st);
}

std::optional<User> Storage::find_user_by_id(std::int64_t id) {
    std::lock_guard<std::mutex> lock(mutex_);
    Statement st(db_, "SELECT id, username, password_hash, created_at FROM users WHERE id = ?");
    st.bind(1, id);
    if (!st.step()) return std::nullopt;
    return read_user(st);
}

bool Storage::update_password_hash(std::int64_t user_id, const std::string& password_hash) {
    std::lock_guard<std::mutex> lock(mutex_);
    Statement st(db_, "UPDATE users SET password_hash = ? WHERE id = ?");
    st.bind(1, password_hash).bind(2, user_id);
    st.step();
    return sqlite3_changes(db_) == 1;
}

NoteMeta Storage::create_note(std::int64_t owner_id, const std::string& filename, const std::string& metadata_json,
                              const std::string& ciphertext, std::int64_t now) {
    NoteMeta note{enc::hex_encode(enc::random_bytes(16)), owner_id, filename,
                  static_cast<std::int64_t>(ciphertext.size()), metadata_json, now};
    const fs::path final_path = blob_path(note.id);
    const fs::path tmp_path = final_path.string() + ".tmp";
    {
        std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
        out.write(ciphertext.data(), static_cast<std::streamsize>(ciphertext.size()));
        if (!out) {
            std::error_code ec;
            fs::remove(tmp_path, ec);
            throw std::runtime_error("cannot write blob");
        }
    }
    std::lock_guard<std::mutex> lock(mutex_);
    try {
        fs::rename(tmp_path, final_path);  // atomic: readers never see a half-written file
        Statement st(db_, "INSERT INTO notes(id, owner_id, filename, size, metadata, created_at) VALUES(?,?,?,?,?,?)");
        st.bind(1, note.id).bind(2, owner_id).bind(3, filename).bind(4, note.size).bind(5, metadata_json).bind(6, now);
        if (st.step_raw() != SQLITE_DONE) fail(db_, "insert note");
    } catch (...) {
        std::error_code ec;
        fs::remove(tmp_path, ec);
        fs::remove(final_path, ec);
        throw;
    }
    return note;
}

std::vector<NoteMeta> Storage::list_notes(std::int64_t owner_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string sql =
        std::string("SELECT ") + kNoteColumns + " FROM notes WHERE owner_id = ? ORDER BY created_at DESC, id";
    Statement st(db_, sql.c_str());
    st.bind(1, owner_id);
    std::vector<NoteMeta> notes;
    while (st.step()) notes.push_back(read_note(st));
    return notes;
}

std::optional<NoteMeta> Storage::get_note(const std::string& note_id) {
    if (!is_valid_note_id(note_id)) return std::nullopt;
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string sql = std::string("SELECT ") + kNoteColumns + " FROM notes WHERE id = ?";
    Statement st(db_, sql.c_str());
    st.bind(1, note_id);
    if (!st.step()) return std::nullopt;
    return read_note(st);
}

std::optional<NoteMeta> Storage::get_note_for_owner(const std::string& note_id, std::int64_t owner_id) {
    auto note = get_note(note_id);
    if (!note || note->owner_id != owner_id) return std::nullopt;
    return note;
}

std::optional<std::string> Storage::read_blob(const std::string& note_id) {
    if (!is_valid_note_id(note_id)) return std::nullopt;
    std::ifstream in(blob_path(note_id), std::ios::binary);
    if (!in) return std::nullopt;
    std::ostringstream buffer;
    buffer << in.rdbuf();
    return buffer.str();
}

bool Storage::delete_note(const std::string& note_id, std::int64_t owner_id) {
    if (!is_valid_note_id(note_id)) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    Statement st(db_, "DELETE FROM notes WHERE id = ? AND owner_id = ?");
    st.bind(1, note_id).bind(2, owner_id);
    st.step();
    if (sqlite3_changes(db_) != 1) return false;
    std::error_code ec;
    fs::remove(blob_path(note_id), ec);
    return true;
}

void Storage::with_db(const std::function<void(sqlite3*)>& fn) {
    std::lock_guard<std::mutex> lock(mutex_);
    fn(db_);
}

}  // namespace notes::server
