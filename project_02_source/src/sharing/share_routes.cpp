#include "notes/sharing.hpp"
#include "notes/server/app.hpp"
#include "notes/server/encoding.hpp"
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <sqlite3.h>

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace notes::sharing {
namespace {
using json = nlohmann::json;
namespace enc = notes::server::enc;
using server::send_error;
using server::send_json;

class Statement {
public:
    Statement(sqlite3* db, const char* sql) : db_(db) {
        check(sqlite3_prepare_v2(db, sql, -1, &s_, nullptr));
    }
    ~Statement() { sqlite3_finalize(s_); }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    void bind(int i, const std::string& v) {
        check(sqlite3_bind_text(s_, i, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT));
    }
    void bind(int i, std::int64_t v) { check(sqlite3_bind_int64(s_, i, v)); }
    bool row() {
        const int rc = sqlite3_step(s_);
        if (rc == SQLITE_ROW) return true;
        if (rc == SQLITE_DONE) return false;
        throw std::runtime_error(sqlite3_errmsg(db_));
    }
    std::int64_t integer(int i) const { return sqlite3_column_int64(s_, i); }
    std::string text(int i) const {
        const auto* p = reinterpret_cast<const char*>(sqlite3_column_text(s_, i));
        return p ? std::string(p, static_cast<std::size_t>(sqlite3_column_bytes(s_, i))) : "";
    }
private:
    void check(int rc) { if (rc != SQLITE_OK) throw std::runtime_error(sqlite3_errmsg(db_)); }
    sqlite3* db_;
    sqlite3_stmt* s_ = nullptr;
};

bool token_valid(const std::string& token) {
    return token.size() == 64 && std::all_of(token.begin(), token.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

std::string token_digest(const std::string& token) {
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (EVP_Digest(token.data(), token.size(), hash, &len, EVP_sha256(), nullptr) != 1 || len != 32)
        throw std::runtime_error("cannot hash share token");
    return enc::hex_encode(std::string(reinterpret_cast<char*>(hash), len));
}

std::optional<std::int64_t> positive_integer(const json& value) {
    if (!value.is_number_integer()) return std::nullopt;
    if (value.is_number_unsigned() && value.get<std::uint64_t>() >
        static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) return std::nullopt;
    const auto n = value.get<std::int64_t>();
    return n > 0 ? std::optional<std::int64_t>(n) : std::nullopt;
}

void migrate(server::Storage& storage) {
    storage.with_db([](sqlite3* db) {
        const char* sql =
            "CREATE TABLE IF NOT EXISTS shares ("
            "token_hash TEXT PRIMARY KEY, "
            "note_id TEXT NOT NULL REFERENCES notes(id) ON DELETE CASCADE, "
            "owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, "
            "recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, "
            "envelope TEXT NOT NULL, "
            "expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);"
            "CREATE INDEX IF NOT EXISTS idx_shares_note ON shares(note_id);";
        if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error(sqlite3_errmsg(db));
    });
}

void create_share(server::NoteServer& app, const httplib::Request& q, httplib::Response& r) {
    const auto user = app.authenticate(q, r);
    if (!user) return;
    if (q.body.size() > 8192) return send_error(r, 413, "share payload too large");
    const auto j = json::parse(q.body, nullptr, false);
    if (!j.is_object() || !j.contains("note_id") || !j.at("note_id").is_string() ||
        !j.contains("recipient_id") || !j.contains("ttl_seconds") || !j.contains("envelope"))
        return send_error(r, 400, "note_id, recipient_id, ttl_seconds and envelope required");
    const auto id = j.at("note_id").get<std::string>();
    const auto recipient = positive_integer(j.at("recipient_id"));
    const auto ttl = positive_integer(j.at("ttl_seconds"));
    const auto env = parse_envelope(j.at("envelope").dump());
    if (!server::Storage::is_valid_note_id(id) || !recipient || *recipient == user->id ||
        !ttl || *ttl > max_ttl_seconds || !env)
        return send_error(r, 400, "invalid note, recipient, ttl or envelope");
    // Check ownership and recipient existence in the same statement that inserts.
    const auto token = enc::hex_encode(enc::random_bytes(32));
    const auto expires = server::unix_now() + *ttl;
    bool inserted = false;
    app.storage().with_db([&](sqlite3* db) {
        Statement s(db, "INSERT INTO shares(token_hash,note_id,owner_id,recipient_id,envelope,expires_at) "
                        "SELECT ?,n.id,n.owner_id,u.id,?,? FROM notes n CROSS JOIN users u "
                        "WHERE n.id=? AND n.owner_id=? AND u.id=?");
        s.bind(1, token_digest(token)); s.bind(2, envelope_json(*env)); s.bind(3, expires);
        s.bind(4, id); s.bind(5, user->id); s.bind(6, *recipient);
        s.row();
        inserted = sqlite3_changes(db) == 1;
    });
    if (!inserted) return send_error(r, 404, "note or recipient not found");
    const std::string url = "/shares/" + token;
    r.set_header("Location", url);
    send_json(r, 201, json{{"token", token}, {"url", url}, {"expires_at", expires}}.dump());
}

struct Record {
    std::string id, envelope;
    std::int64_t owner, recipient, expires;
    bool revoked;
};

void access_share(server::NoteServer& app, const httplib::Request& q, httplib::Response& r) {
    const auto user = app.authenticate(q, r);
    if (!user) return;
    const auto token = q.path_params.at("token");
    if (!token_valid(token)) return send_error(r, 404, "share not found");
    std::optional<Record> record;
    app.storage().with_db([&](sqlite3* db) {
        Statement s(db, "SELECT note_id,envelope,owner_id,recipient_id,expires_at,revoked "
                        "FROM shares WHERE token_hash=? AND recipient_id=?");
        s.bind(1, token_digest(token)); s.bind(2, user->id);
        if (s.row()) record = Record{s.text(0), s.text(1), s.integer(2), s.integer(3),
                                     s.integer(4), s.integer(5) != 0};
    });
    if (!record) return send_error(r, 404, "share not found");
    if (record->revoked || server::unix_now() >= record->expires)
        return send_error(r, 410, "share expired or revoked");
    const auto note = app.storage().get_note_for_owner(record->id, record->owner);
    const auto blob = note ? app.storage().read_blob(note->id) : std::nullopt;
    if (!note || !blob) return send_error(r, 404, "shared note not found");
    if (server::unix_now() >= record->expires) return send_error(r, 410, "share expired");
    send_json(r, 200, json{{"id", note->id}, {"filename", note->filename}, {"size", note->size},
                 {"metadata", json::parse(note->metadata_json)}, {"created_at", note->created_at},
                 {"owner_id", record->owner}, {"recipient_id", record->recipient},
                 {"expires_at", record->expires}, {"envelope", json::parse(record->envelope)},
                 {"ciphertext", enc::base64_encode(*blob)}}.dump());
}

void revoke_share(server::NoteServer& app, const httplib::Request& q, httplib::Response& r) {
    const auto user = app.authenticate(q, r);
    if (!user) return;
    const auto token = q.path_params.at("token");
    if (!token_valid(token)) return send_error(r, 404, "share not found");
    bool changed = false;
    app.storage().with_db([&](sqlite3* db) {
        // Keep only the tombstone needed to distinguish 410 from unknown token.
        Statement s(db, "UPDATE shares SET revoked=1,envelope='' WHERE token_hash=? AND owner_id=? AND revoked=0");
        s.bind(1, token_digest(token)); s.bind(2, user->id);
        s.row();
        changed = sqlite3_changes(db) == 1;
    });
    if (!changed) return send_error(r, 404, "share not found");
    r.status = 204;
    r.set_header("Cache-Control", "no-store");
}
}

void register_share_routes(server::NoteServer& app) {
    migrate(app.storage());
    app.http().Post("/shares", [&app](const auto& q, auto& r){ create_share(app, q, r); });
    app.http().Get("/shares/:token", [&app](const auto& q, auto& r){ access_share(app, q, r); });
    app.http().Delete("/shares/:token", [&app](const auto& q, auto& r){ revoke_share(app, q, r); });
}
}
