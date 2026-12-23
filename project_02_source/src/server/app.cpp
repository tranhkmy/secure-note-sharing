#include "notes/server/app.hpp"

#include "notes/server/encoding.hpp"
#include "notes/sharing.hpp"

#include <nlohmann/json.hpp>

#include <chrono>
#include <iostream>
#include <regex>

namespace notes::server {
namespace {
using json = nlohmann::json;

constexpr std::size_t kMinPassword = 8;
constexpr std::size_t kMaxPassword = 128;  // bounds the work done by PBKDF2/HMAC per request
constexpr std::size_t kMaxFilename = 255;
constexpr std::size_t kMaxMetadata = 64 * 1024;

bool valid_username(const std::string& name) {
    static const std::regex pattern("^[A-Za-z0-9_.-]{3,32}$");
    return std::regex_match(name, pattern);
}

bool valid_filename(const std::string& name) {
    if (name.empty() || name.size() > kMaxFilename) return false;
    for (unsigned char c : name) {
        if (c < 0x20 || c == 0x7f || c == '/' || c == '\\') return false;
    }
    return name != "." && name != "..";
}

// Parses the request body as a JSON object; writes a 400 response on failure.
std::optional<json> parse_body(const httplib::Request& req, httplib::Response& res) {
    json body = json::parse(req.body, nullptr, false);
    if (body.is_discarded() || !body.is_object()) {
        send_error(res, 400, "request body must be a JSON object");
        return std::nullopt;
    }
    return body;
}

std::optional<std::string> string_field(const json& body, const char* key) {
    const auto it = body.find(key);
    if (it == body.end() || !it->is_string()) return std::nullopt;
    return it->get<std::string>();
}

json note_to_json(const NoteMeta& note) {
    json metadata = json::parse(note.metadata_json, nullptr, false);
    if (metadata.is_discarded()) metadata = json::object();
    return {{"id", note.id},
            {"filename", note.filename},
            {"size", note.size},
            {"metadata", metadata},
            {"created_at", note.created_at}};
}

}  // namespace

std::int64_t unix_now() {
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

void send_json(httplib::Response& res, int status, const std::string& json_body) {
    res.status = status;
    res.set_header("Cache-Control", "no-store");
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_content(json_body, "application/json");
}

void send_error(httplib::Response& res, int status, const std::string& message) {
    send_json(res, status, json{{"error", message}}.dump());
}

NoteServer::NoteServer(const ServerConfig& config)
    : config_(config),
      storage_(std::make_unique<Storage>(config.data_dir)),
      hasher_(config.pepper, config.pbkdf2_iterations),
      jwt_(config.jwt_secret, config.token_ttl_seconds) {
    // Base64 grows data by 4/3; leave room for the JSON envelope and metadata.
    http_.set_payload_max_length(config_.max_note_bytes / 3 * 4 + 4 + kMaxMetadata + 4096);
    http_.set_read_timeout(30, 0);
    http_.set_write_timeout(30, 0);

    http_.set_error_handler([](const httplib::Request&, httplib::Response& res) {
        if (!res.body.empty()) return httplib::Server::HandlerResponse::Unhandled;
        const char* msg = res.status == 404   ? "not found"
                          : res.status == 405 ? "method not allowed"
                          : res.status == 413 ? "payload too large"
                                              : "request error";
        send_error(res, res.status, msg);
        return httplib::Server::HandlerResponse::Handled;
    });
    http_.set_exception_handler([](const httplib::Request& req, httplib::Response& res, std::exception_ptr ep) {
        try {
            if (ep) std::rethrow_exception(ep);
        } catch (const std::exception& e) {
            std::cerr << "[error] " << req.method << " " << (req.path.rfind("/shares/", 0) == 0 ? "/shares/[redacted]" : req.path) << ": " << e.what() << '\n';
        } catch (...) {
            std::cerr << "[error] " << req.method << " " << (req.path.rfind("/shares/", 0) == 0 ? "/shares/[redacted]" : req.path) << ": unknown exception\n";
        }
        send_error(res, 500, "internal server error");  // no internal details leak to the client
    });
    if (config_.log_requests) {
        // Logs method, path and status only: never bodies or Authorization headers.
        http_.set_logger([](const httplib::Request& req, const httplib::Response& res) {
            std::cout << "[http] " << req.method << " " << (req.path.rfind("/shares/", 0) == 0 ? "/shares/[redacted]" : req.path) << " -> " << res.status << std::endl;
        });
    }
    register_routes();
    sharing::register_share_routes(*this);
}

void NoteServer::register_routes() {
    http_.Get("/health", [](const httplib::Request&, httplib::Response& res) {
        send_json(res, 200, R"({"status":"ok"})");
    });
    http_.Post("/auth/register", [this](const httplib::Request& q, httplib::Response& r) { handle_register(q, r); });
    http_.Post("/auth/login", [this](const httplib::Request& q, httplib::Response& r) { handle_login(q, r); });
    http_.Get("/auth/me", [this](const httplib::Request& q, httplib::Response& r) { handle_me(q, r); });
    http_.Post("/notes", [this](const httplib::Request& q, httplib::Response& r) { handle_upload(q, r); });
    http_.Get("/notes", [this](const httplib::Request& q, httplib::Response& r) { handle_list(q, r); });
    http_.Get("/notes/:id", [this](const httplib::Request& q, httplib::Response& r) { handle_download(q, r); });
    http_.Delete("/notes/:id", [this](const httplib::Request& q, httplib::Response& r) { handle_delete(q, r); });
}

bool NoteServer::listen() { return http_.listen(config_.host, config_.port); }
int NoteServer::bind_to_any_port() { return http_.bind_to_any_port(config_.host); }
bool NoteServer::listen_after_bind() { return http_.listen_after_bind(); }
void NoteServer::wait_until_ready() const { http_.wait_until_ready(); }
void NoteServer::stop() { http_.stop(); }

std::optional<AuthUser> NoteServer::authenticate(const httplib::Request& req, httplib::Response& res) {
    auto reject = [&res](const std::string& message) {
        res.set_header("WWW-Authenticate", "Bearer");
        send_error(res, 401, message);
        return std::nullopt;
    };
    const std::string header = req.get_header_value("Authorization");
    static const std::string prefix = "Bearer ";
    if (header.size() <= prefix.size() || header.compare(0, prefix.size(), prefix) != 0) {
        return reject("missing bearer token");
    }
    const JwtResult result = jwt_.verify(std::string_view(header).substr(prefix.size()), unix_now());
    if (!result.ok()) return reject(to_string(result.error));
    // The account must still exist (a token outlives nothing that was deleted).
    const auto user = storage_->find_user_by_id(result.claims.user_id);
    if (!user) return reject("unknown user");
    return AuthUser{user->id, user->username};
}

void NoteServer::handle_register(const httplib::Request& req, httplib::Response& res) {
    const auto body = parse_body(req, res);
    if (!body) return;
    const auto username = string_field(*body, "username");
    const auto password = string_field(*body, "password");
    if (!username || !password) return send_error(res, 400, "username and password are required");
    if (!valid_username(*username)) {
        return send_error(res, 400, "username must be 3-32 characters: letters, digits, '_', '.', '-'");
    }
    if (password->size() < kMinPassword || password->size() > kMaxPassword) {
        return send_error(res, 400, "password must be 8-128 bytes");
    }
    const std::string record = hasher_.hash(*password).encode();
    const auto id = storage_->create_user(*username, record, unix_now());
    if (!id) return send_error(res, 409, "username already exists");
    send_json(res, 201, json{{"id", *id}, {"username", *username}}.dump());
}

void NoteServer::handle_login(const httplib::Request& req, httplib::Response& res) {
    const auto body = parse_body(req, res);
    if (!body) return;
    const auto username = string_field(*body, "username");
    const auto password = string_field(*body, "password");
    if (!username || !password) return send_error(res, 400, "username and password are required");
    if (password->size() > kMaxPassword) return send_error(res, 401, "invalid username or password");

    const auto user = storage_->find_user_by_username(*username);
    const auto record = user ? PasswordRecord::decode(user->password_hash) : std::nullopt;
    if (!user || !record) {
        hasher_.dummy_verify(*password);  // same cost as a real check: no username enumeration by timing
        return send_error(res, 401, "invalid username or password");
    }
    if (!hasher_.verify(*password, *record)) return send_error(res, 401, "invalid username or password");
    if (hasher_.needs_rehash(*record)) storage_->update_password_hash(user->id, hasher_.hash(*password).encode());

    const std::int64_t now = unix_now();
    send_json(res, 200,
              json{{"token", jwt_.issue(user->id, user->username, now)},
                   {"token_type", "Bearer"},
                   {"expires_in", jwt_.ttl_seconds()},
                   {"user", {{"id", user->id}, {"username", user->username}}}}
                  .dump());
}

void NoteServer::handle_me(const httplib::Request& req, httplib::Response& res) {
    const auto user = authenticate(req, res);
    if (!user) return;
    send_json(res, 200, json{{"id", user->id}, {"username", user->username}}.dump());
}

void NoteServer::handle_upload(const httplib::Request& req, httplib::Response& res) {
    const auto user = authenticate(req, res);
    if (!user) return;
    const auto body = parse_body(req, res);
    if (!body) return;

    const auto filename = string_field(*body, "filename");
    if (!filename || !valid_filename(*filename)) {
        return send_error(res, 400, "filename must be 1-255 bytes without control characters or slashes");
    }
    const auto ciphertext_b64 = string_field(*body, "ciphertext");
    if (!ciphertext_b64) return send_error(res, 400, "ciphertext (base64) is required");
    const auto ciphertext = enc::base64_decode(*ciphertext_b64);
    if (!ciphertext) return send_error(res, 400, "ciphertext is not valid base64");
    if (ciphertext->empty()) return send_error(res, 400, "ciphertext is empty");
    if (ciphertext->size() > config_.max_note_bytes) return send_error(res, 413, "note too large");

    std::string metadata = "{}";
    if (const auto it = body->find("metadata"); it != body->end()) {
        if (!it->is_object()) return send_error(res, 400, "metadata must be a JSON object");
        metadata = it->dump();
        if (metadata.size() > kMaxMetadata) return send_error(res, 413, "metadata too large");
    }

    const NoteMeta note = storage_->create_note(user->id, *filename, metadata, *ciphertext, unix_now());
    res.set_header("Location", "/notes/" + note.id);
    send_json(res, 201, note_to_json(note).dump());
}

void NoteServer::handle_list(const httplib::Request& req, httplib::Response& res) {
    const auto user = authenticate(req, res);
    if (!user) return;
    json notes = json::array();
    for (const auto& note : storage_->list_notes(user->id)) notes.push_back(note_to_json(note));
    send_json(res, 200, json{{"notes", notes}}.dump());
}

void NoteServer::handle_download(const httplib::Request& req, httplib::Response& res) {
    const auto user = authenticate(req, res);
    if (!user) return;
    // 404 for both "does not exist" and "not yours", so other users' note ids cannot be probed.
    const auto note = storage_->get_note_for_owner(req.path_params.at("id"), user->id);
    if (!note) return send_error(res, 404, "note not found");
    const auto blob = storage_->read_blob(note->id);
    if (!blob) return send_error(res, 500, "note content missing");
    json out = note_to_json(*note);
    out["ciphertext"] = enc::base64_encode(*blob);
    send_json(res, 200, out.dump());
}

void NoteServer::handle_delete(const httplib::Request& req, httplib::Response& res) {
    const auto user = authenticate(req, res);
    if (!user) return;
    if (!storage_->delete_note(req.path_params.at("id"), user->id)) return send_error(res, 404, "note not found");
    res.status = 204;
}

}  // namespace notes::server
