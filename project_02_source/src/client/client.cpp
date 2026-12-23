#include "notes/client.hpp"

#include "notes/crypto.hpp"
#include "notes/server/encoding.hpp"
#include "notes/sharing.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>
#include <openssl/crypto.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <system_error>

namespace notes::client {
namespace {
namespace fs = std::filesystem;
using json = nlohmann::json;

// Overwrites secret string bytes in memory so credentials/tokens do not linger in RAM.
void wipe_string(std::string& s) noexcept {
    if (!s.empty()) {
        OPENSSL_cleanse(s.data(), s.size());
        s.clear();
    }
}

// Normalizes username to lower-case ASCII and checks safe directory characters
// so a server-supplied or user-supplied username can never traverse outside data_dir.
std::optional<std::string> safe_username_dir(const std::string& username) {
    if (username.size() < 3 || username.size() > 32) return std::nullopt;
    std::string out;
    out.reserve(username.size());
    for (unsigned char c : username) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
        if (!ok) return std::nullopt;
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    if (out == "." || out == ".." || out == "...") return std::nullopt;
    return out;
}

void ensure_private_dir(const fs::path& dir) {
    std::error_code ec;
    fs::create_directories(dir, ec);
    fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace, ec);
}

void set_private_file_perms(const fs::path& file) {
    std::error_code ec;
    fs::permissions(file, fs::perms::owner_read | fs::perms::owner_write,
                    fs::perm_options::replace, ec);
}

bool write_private_text(const fs::path& path, const std::string& content) {
    ensure_private_dir(path.parent_path());
    const fs::path tmp = path.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) return false;
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        if (!out.good()) {
            out.close();
            std::error_code ec;
            fs::remove(tmp, ec);
            return false;
        }
    }
    set_private_file_perms(tmp);
    std::error_code ec;
    fs::rename(tmp, path, ec);
    if (ec) {
        // Windows rename fails if destination already exists; remove and retry.
        fs::remove(path, ec);
        ec.clear();
        fs::rename(tmp, path, ec);
        if (ec) {
            fs::remove(tmp, ec);
            return false;
        }
    }
    set_private_file_perms(path);
    return true;
}

std::optional<std::string> read_text_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) return std::nullopt;
    std::ostringstream ss;
    ss << in.rdbuf();
    if (in.bad()) return std::nullopt;
    return ss.str();
}

httplib::Client make_http_client(const ClientConfig& cfg) {
    httplib::Client cli(cfg.host, cfg.port);
    cli.set_connection_timeout(cfg.timeout_seconds, 0);
    cli.set_read_timeout(cfg.timeout_seconds, 0);
    cli.set_write_timeout(cfg.timeout_seconds, 0);
    return cli;
}

httplib::Headers bearer_headers(const std::string& jwt) {
    httplib::Headers headers;
    if (!jwt.empty()) {
        headers.emplace("Authorization", "Bearer " + jwt);
    }
    return headers;
}

std::string extract_server_error(const httplib::Response& res) {
    const json parsed = json::parse(res.body, nullptr, false);
    if (!parsed.is_discarded() && parsed.is_object()) {
        const auto it = parsed.find("error");
        if (it != parsed.end() && it->is_string()) {
            return it->get<std::string>();
        }
    }
    return "HTTP " + std::to_string(res.status);
}

std::string network_error_message(const ClientConfig& cfg, httplib::Error err) {
    std::ostringstream os;
    os << "cannot connect to server " << cfg.host << ':' << cfg.port << " ("
       << httplib::to_string(err) << ")";
    return os.str();
}

// Accepts either a raw 43-char token or a path/URL ending with /shares/<token>.
std::string extract_share_token(const std::string& token_or_path) {
    std::string trimmed = token_or_path;
    while (!trimmed.empty() && std::isspace(static_cast<unsigned char>(trimmed.back()))) {
        trimmed.pop_back();
    }
    std::size_t start = 0;
    while (start < trimmed.size() && std::isspace(static_cast<unsigned char>(trimmed[start]))) {
        ++start;
    }
    trimmed.erase(0, start);
    const auto slash = trimmed.rfind('/');
    if (slash != std::string::npos && slash + 1 < trimmed.size()) {
        return trimmed.substr(slash + 1);
    }
    return trimmed;
}

std::optional<NoteSummary> parse_note_summary(const json& obj) {
    if (!obj.is_object()) return std::nullopt;
    if (!obj.contains("id") || !obj["id"].is_string() ||
        !obj.contains("filename") || !obj["filename"].is_string() ||
        !obj.contains("size") || !obj["size"].is_number_integer() ||
        !obj.contains("created_at") || !obj["created_at"].is_number_integer()) {
        return std::nullopt;
    }
    return NoteSummary{
        obj["id"].get<std::string>(),
        obj["filename"].get<std::string>(),
        obj["size"].get<std::int64_t>(),
        obj["created_at"].get<std::int64_t>(),
    };
}

// Helper ready for E2EE shared-note decryption once notes::sharing is merged:
// matches src/crypto/crypto.cpp format (metadata.{alg, nonce, tag} in Base64, AAD = filename).
[[maybe_unused]] bool decrypt_shared_note_payload(const json& note_obj,
                                                  const std::string& ciphertext_b64,
                                                  std::vector<uint8_t>& file_key,
                                                  const fs::path& output_path,
                                                  std::string& error_out) {
    if (!note_obj.is_object() || !note_obj.contains("filename") ||
        !note_obj["filename"].is_string() || !note_obj.contains("metadata") ||
        !note_obj["metadata"].is_object()) {
        notes::crypto::secure_zero(file_key);
        error_out = "malformed shared note metadata";
        return false;
    }
    const std::string filename = note_obj["filename"].get<std::string>();
    const json& meta = note_obj["metadata"];
    if (!meta.contains("nonce") || !meta["nonce"].is_string() ||
        !meta.contains("tag") || !meta["tag"].is_string()) {
        notes::crypto::secure_zero(file_key);
        error_out = "missing AES-GCM nonce or tag in shared note metadata";
        return false;
    }

    const auto ct = notes::server::enc::base64_decode(ciphertext_b64);
    const auto nonce = notes::server::enc::base64_decode(meta["nonce"].get<std::string>());
    const auto tag = notes::server::enc::base64_decode(meta["tag"].get<std::string>());
    if (!ct || !nonce || !tag) {
        notes::crypto::secure_zero(file_key);
        error_out = "invalid Base64 in shared note payload";
        return false;
    }

    notes::crypto::EncryptedNote encrypted{
        std::vector<uint8_t>(ct->begin(), ct->end()),
        std::vector<uint8_t>(nonce->begin(), nonce->end()),
        std::vector<uint8_t>(tag->begin(), tag->end()),
        meta.value("alg", std::string("AES-256-GCM")),
    };
    const std::vector<uint8_t> aad(filename.begin(), filename.end());
    auto plaintext = notes::crypto::decrypt_aes_gcm(encrypted, file_key, aad);
    notes::crypto::secure_zero(file_key);
    if (!plaintext) {
        error_out = "AES-256-GCM authentication failed while decrypting shared note";
        return false;
    }

    if (output_path.has_parent_path()) {
        std::error_code ec;
        fs::create_directories(output_path.parent_path(), ec);
    }
    const bool written = notes::crypto::write_file_bytes(output_path.string(), *plaintext);
    notes::crypto::secure_zero(*plaintext);
    if (!written) {
        error_out = "cannot write decrypted output file: " + output_path.string();
        return false;
    }
    return true;
}

void print_usage(std::ostream& os) {
    os << "Usage: client [--host HOST] [--port PORT] [--dir DIR] [--version] [--help]\n"
          "  --host HOST   server address (default 127.0.0.1)\n"
          "  --port PORT   server TCP port (default 8080)\n"
          "  --dir DIR     local client data directory (default ./client_data)\n"
          "  --version     print client status and exit\n"
          "  --help        show this help message and exit\n";
}

ApiResult sharing_pending_result() {
    return ApiResult::failure(
        501,
        "sharing module is not merged on main yet (notes::sharing starter active)");
}

}  // namespace

const char* status() noexcept {
    return "client: auth + encrypted notes CLI ready (sharing pending merge)";
}

bool is_sharing_supported() noexcept {
    const char* s = notes::sharing::status();
    if (s == nullptr) return false;
    return std::string_view(s).find("not implemented") == std::string_view::npos;
}

bool parse_args(int argc, char** argv, ClientConfig& config, int& exit_code) {
    exit_code = 0;
    auto fail = [&exit_code](const std::string& msg) {
        std::cerr << "error: " << msg << '\n';
        print_usage(std::cerr);
        exit_code = 2;
        return false;
    };

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_usage(std::cout);
            return false;
        }
        if (arg == "--version") {
            std::cout << status() << '\n';
            return false;
        }
        if (arg != "--host" && arg != "--port" && arg != "--dir") {
            return fail("unknown option: " + arg);
        }
        if (i + 1 >= argc) {
            return fail(arg + " requires a value");
        }
        const std::string val = argv[++i];
        if (arg == "--host") {
            if (val.empty()) return fail("host must not be empty");
            config.host = val;
        } else if (arg == "--dir") {
            if (val.empty()) return fail("directory must not be empty");
            config.data_dir = val;
        } else {
            char* end = nullptr;
            const long port = std::strtol(val.c_str(), &end, 10);
            if (val.empty() || *end != '\0' || port < 1 || port > 65535) {
                return fail("invalid port: " + val);
            }
            config.port = static_cast<int>(port);
        }
    }
    return true;
}

// =========================================================================================
// ClientSession lifecycle & paths
// =========================================================================================
ClientSession::ClientSession(ClientConfig config) : config_(std::move(config)) {}

ClientSession::~ClientSession() {
    clear_memory_session();
}

void ClientSession::clear_memory_session() noexcept {
    wipe_string(jwt_token_);
    username_.clear();
    user_id_ = 0;
}

fs::path ClientSession::user_dir() const {
    const auto safe = safe_username_dir(username_);
    if (!safe) return {};
    return config_.data_dir / *safe;
}

fs::path ClientSession::keystore_path() const {
    const fs::path dir = user_dir();
    return dir.empty() ? fs::path{} : (dir / "keystore.json");
}

fs::path ClientSession::identity_path() const {
    const fs::path dir = user_dir();
    return dir.empty() ? fs::path{} : (dir / "identity.json");
}

fs::path ClientSession::session_path() const {
    const fs::path dir = user_dir();
    return dir.empty() ? fs::path{} : (dir / "session.json");
}

fs::path ClientSession::last_session_marker() const {
    return config_.data_dir / "active_user.txt";
}

bool ClientSession::save_session_to_disk() const {
    if (!is_authenticated()) return false;
    const fs::path path = session_path();
    if (path.empty()) return false;
    const json data = {
        {"user_id", user_id_},
        {"username", username_},
        {"token", jwt_token_},
    };
    if (!write_private_text(path, data.dump(2) + "\n")) return false;
    const auto safe = safe_username_dir(username_);
    if (safe) {
        write_private_text(last_session_marker(), *safe + "\n");
    }
    return true;
}

void ClientSession::remove_session_from_disk() const {
    std::error_code ec;
    const fs::path path = session_path();
    if (!path.empty() && fs::exists(path, ec)) {
        // Overwrite token file before unlinking so disk blocks do not hold a live JWT.
        write_private_text(path, "{}");
        fs::remove(path, ec);
    }
    fs::remove(last_session_marker(), ec);
}

ApiResult ClientSession::handle_unauthorized(const std::string& server_error) {
    // If the server rejects our token (expired or user deleted), drop the stale token cleanly.
    if (server_error.find("expired") != std::string::npos ||
        server_error.find("unknown user") != std::string::npos ||
        server_error.find("invalid signature") != std::string::npos) {
        remove_session_from_disk();
        clear_memory_session();
        return ApiResult::failure(401, "session expired or invalid (" + server_error + "); please log in again");
    }
    return ApiResult::failure(401, server_error);
}

ApiResult ClientSession::resume_saved_session() {
    const auto marker = read_text_file(last_session_marker());
    if (!marker) return ApiResult::failure(0, "no saved session");
    std::string active_user = *marker;
    while (!active_user.empty() &&
           std::isspace(static_cast<unsigned char>(active_user.back()))) {
        active_user.pop_back();
    }
    const auto safe = safe_username_dir(active_user);
    if (!safe) return ApiResult::failure(0, "no valid saved session");

    const fs::path sess_file = config_.data_dir / *safe / "session.json";
    auto raw = read_text_file(sess_file);
    if (!raw) return ApiResult::failure(0, "saved session file missing");

    const json parsed = json::parse(*raw, nullptr, false);
    wipe_string(*raw);
    if (parsed.is_discarded() || !parsed.is_object() ||
        !parsed.contains("token") || !parsed["token"].is_string() ||
        !parsed.contains("username") || !parsed["username"].is_string()) {
        return ApiResult::failure(0, "corrupted saved session");
    }

    username_ = parsed["username"].get<std::string>();
    user_id_ = parsed.value("user_id", std::int64_t{0});
    jwt_token_ = parsed["token"].get<std::string>();

    // Verify with GET /auth/me so an expired token is caught immediately on startup.
    UserInfo verified;
    ApiResult check = whoami(verified);
    if (!check.ok) {
        if (check.http_status == 401) {
            remove_session_from_disk();
            clear_memory_session();
        }
        return check;
    }
    return ApiResult::success(200);
}

// =========================================================================================
// Health & Authentication
// =========================================================================================
ApiResult ClientSession::check_health() const {
    auto cli = make_http_client(config_);
    auto res = cli.Get("/health");
    if (!res) return ApiResult::failure(0, network_error_message(config_, res.error()));
    if (res->status != 200) return ApiResult::failure(res->status, extract_server_error(*res));
    return ApiResult::success(200);
}

ApiResult ClientSession::register_user(const std::string& username, const std::string& password) {
    if (username.empty() || password.empty()) {
        return ApiResult::failure(0, "username and password must not be empty");
    }
    auto cli = make_http_client(config_);
    json req_body = {{"username", username}, {"password", password}};
    std::string dumped = req_body.dump();
    auto res = cli.Post("/auth/register", dumped, "application/json");
    wipe_string(dumped);

    if (!res) return ApiResult::failure(0, network_error_message(config_, res.error()));
    if (res->status != 201) return ApiResult::failure(res->status, extract_server_error(*res));
    return ApiResult::success(201);
}

ApiResult ClientSession::login(const std::string& username, const std::string& password) {
    if (username.empty() || password.empty()) {
        return ApiResult::failure(0, "username and password must not be empty");
    }
    auto cli = make_http_client(config_);
    json req_body = {{"username", username}, {"password", password}};
    std::string dumped = req_body.dump();
    auto res = cli.Post("/auth/login", dumped, "application/json");
    wipe_string(dumped);

    if (!res) return ApiResult::failure(0, network_error_message(config_, res.error()));
    if (res->status != 200) return ApiResult::failure(res->status, extract_server_error(*res));

    const json body = json::parse(res->body, nullptr, false);
    if (body.is_discarded() || !body.is_object() ||
        !body.contains("token") || !body["token"].is_string() ||
        !body.contains("user") || !body["user"].is_object()) {
        return ApiResult::failure(res->status, "malformed login response from server");
    }

    const json& user_obj = body["user"];
    if (!user_obj.contains("id") || !user_obj["id"].is_number_integer() ||
        !user_obj.contains("username") || !user_obj["username"].is_string()) {
        return ApiResult::failure(res->status, "malformed user info in login response");
    }

    const std::string canonical_user = user_obj["username"].get<std::string>();
    if (!safe_username_dir(canonical_user)) {
        return ApiResult::failure(0, "unsafe username returned by server");
    }

    clear_memory_session();
    user_id_ = user_obj["id"].get<std::int64_t>();
    username_ = canonical_user;
    jwt_token_ = body["token"].get<std::string>();

    ensure_private_dir(user_dir());
    if (!save_session_to_disk()) {
        return ApiResult::failure(0, "logged in, but could not persist local session file");
    }

    // When notes::sharing is available, publish/refresh our Ed25519 + X25519 keys automatically.
    if (is_sharing_supported()) {
        std::string fp;
        ensure_identity_keys(fp);
    }
    return ApiResult::success(200);
}

ApiResult ClientSession::whoami(UserInfo& out) {
    if (!is_authenticated()) return ApiResult::failure(401, "not logged in");
    auto cli = make_http_client(config_);
    auto res = cli.Get("/auth/me", bearer_headers(jwt_token_));
    if (!res) return ApiResult::failure(0, network_error_message(config_, res.error()));
    if (res->status == 401) return handle_unauthorized(extract_server_error(*res));
    if (res->status != 200) return ApiResult::failure(res->status, extract_server_error(*res));

    const json body = json::parse(res->body, nullptr, false);
    if (body.is_discarded() || !body.is_object() ||
        !body.contains("id") || !body["id"].is_number_integer() ||
        !body.contains("username") || !body["username"].is_string()) {
        return ApiResult::failure(res->status, "malformed /auth/me response");
    }
    out.id = body["id"].get<std::int64_t>();
    out.username = body["username"].get<std::string>();
    user_id_ = out.id;
    username_ = out.username;
    return ApiResult::success(200);
}

void ClientSession::logout() {
    remove_session_from_disk();
    clear_memory_session();
}

// =========================================================================================
// Personal Notes (integrated with notes::crypto)
// =========================================================================================
ApiResult ClientSession::upload_note(const fs::path& file_path, NoteSummary& out,
                                     const std::string& remote_filename) {
    if (!is_authenticated()) return ApiResult::failure(401, "not logged in");

    std::error_code ec;
    if (!fs::exists(file_path, ec) || !fs::is_regular_file(file_path, ec)) {
        return ApiResult::failure(0, "input file does not exist or is not a regular file: " +
                                         file_path.string());
    }
    if (fs::file_size(file_path, ec) == 0 && !ec) {
        // Server rejects empty ciphertext; catch early with a clear explanation.
        return ApiResult::failure(0, "input file is empty (server requires non-empty notes)");
    }

    const std::string filename =
        remote_filename.empty() ? file_path.filename().string() : remote_filename;
    if (filename.empty()) {
        return ApiResult::failure(0, "cannot determine filename for upload");
    }

    auto payload = notes::crypto::prepare_upload_payload(file_path.string(), filename);
    if (!payload) {
        return ApiResult::failure(0, "failed to read or encrypt local file");
    }

    auto cli = make_http_client(config_);
    auto res = cli.Post("/notes", bearer_headers(jwt_token_), payload->json_body,
                        "application/json");
    if (!res) {
        notes::crypto::secure_zero(payload->key);
        return ApiResult::failure(0, network_error_message(config_, res.error()));
    }
    if (res->status == 401) {
        notes::crypto::secure_zero(payload->key);
        return handle_unauthorized(extract_server_error(*res));
    }
    if (res->status != 201) {
        notes::crypto::secure_zero(payload->key);
        return ApiResult::failure(res->status, extract_server_error(*res));
    }

    const json body = json::parse(res->body, nullptr, false);
    const auto summary = parse_note_summary(body);
    if (!summary) {
        notes::crypto::secure_zero(payload->key);
        return ApiResult::failure(res->status, "malformed upload response from server");
    }

    ensure_private_dir(user_dir());
    const fs::path ks = keystore_path();
    const bool saved = notes::crypto::save_key_local(ks.string(), summary->id, payload->key);
    notes::crypto::secure_zero(payload->key);
    if (!saved) {
        return ApiResult::failure(0, "note uploaded (" + summary->id +
                                         "), but failed to save key in local keystore");
    }
    set_private_file_perms(ks);
    out = *summary;
    return ApiResult::success(201);
}

ApiResult ClientSession::list_notes(std::vector<NoteSummary>& out) {
    out.clear();
    if (!is_authenticated()) return ApiResult::failure(401, "not logged in");

    auto cli = make_http_client(config_);
    auto res = cli.Get("/notes", bearer_headers(jwt_token_));
    if (!res) return ApiResult::failure(0, network_error_message(config_, res.error()));
    if (res->status == 401) return handle_unauthorized(extract_server_error(*res));
    if (res->status != 200) return ApiResult::failure(res->status, extract_server_error(*res));

    const json body = json::parse(res->body, nullptr, false);
    if (body.is_discarded() || !body.is_object() ||
        !body.contains("notes") || !body["notes"].is_array()) {
        return ApiResult::failure(res->status, "malformed /notes response");
    }

    for (const auto& item : body["notes"]) {
        const auto summary = parse_note_summary(item);
        if (!summary) return ApiResult::failure(res->status, "malformed note entry in list");
        out.push_back(*summary);
    }
    return ApiResult::success(200);
}

ApiResult ClientSession::download_note(const std::string& note_id, const fs::path& output_path) {
    if (!is_authenticated()) return ApiResult::failure(401, "not logged in");
    if (note_id.empty()) return ApiResult::failure(0, "note_id must not be empty");
    if (output_path.empty()) return ApiResult::failure(0, "output_path must not be empty");

    auto cli = make_http_client(config_);
    auto res = cli.Get("/notes/" + note_id, bearer_headers(jwt_token_));
    if (!res) return ApiResult::failure(0, network_error_message(config_, res.error()));
    if (res->status == 401) return handle_unauthorized(extract_server_error(*res));
    if (res->status != 200) return ApiResult::failure(res->status, extract_server_error(*res));

    const fs::path ks = keystore_path();
    if (!notes::crypto::load_key_local(ks.string(), note_id).has_value()) {
        return ApiResult::failure(0, "local decryption key not found for note " + note_id);
    }

    if (output_path.has_parent_path()) {
        std::error_code ec;
        fs::create_directories(output_path.parent_path(), ec);
    }
    if (!notes::crypto::decrypt_downloaded_note(res->body, ks.string(), output_path.string())) {
        return ApiResult::failure(
            0, "AES-256-GCM decryption/authentication failed or output path is not writable");
    }
    return ApiResult::success(200);
}

ApiResult ClientSession::delete_note(const std::string& note_id) {
    if (!is_authenticated()) return ApiResult::failure(401, "not logged in");
    if (note_id.empty()) return ApiResult::failure(0, "note_id must not be empty");

    auto cli = make_http_client(config_);
    auto res = cli.Delete("/notes/" + note_id, bearer_headers(jwt_token_));
    if (!res) return ApiResult::failure(0, network_error_message(config_, res.error()));
    if (res->status == 401) return handle_unauthorized(extract_server_error(*res));
    if (res->status != 204) return ApiResult::failure(res->status, extract_server_error(*res));

    const fs::path ks = keystore_path();
    if (!ks.empty()) {
        notes::crypto::delete_key_local(ks.string(), note_id);
    }
    return ApiResult::success(204);
}

// =========================================================================================
// Identity Keys & E2EE Sharing (stubs until notes::sharing is merged onto main)
// =========================================================================================
ApiResult ClientSession::ensure_identity_keys(std::string& fingerprint_out) {
    fingerprint_out.clear();
    if (!is_authenticated()) return ApiResult::failure(401, "not logged in");
    return sharing_pending_result();
}

ApiResult ClientSession::my_fingerprint(std::string& fingerprint_out) {
    fingerprint_out.clear();
    if (!is_authenticated()) return ApiResult::failure(401, "not logged in");
    return sharing_pending_result();
}

ApiResult ClientSession::peer_fingerprint(const std::string& peer_username,
                                          std::string& fingerprint_out) {
    fingerprint_out.clear();
    if (!is_authenticated()) return ApiResult::failure(401, "not logged in");
    if (peer_username.empty()) return ApiResult::failure(0, "username must not be empty");
    return sharing_pending_result();
}

ApiResult ClientSession::create_share(const std::string& note_id,
                                      const std::string& recipient_username,
                                      std::int64_t ttl_seconds,
                                      std::optional<std::int64_t> max_views,
                                      ShareCreated& out) {
    out = ShareCreated{};
    if (!is_authenticated()) return ApiResult::failure(401, "not logged in");
    if (note_id.empty()) return ApiResult::failure(0, "note_id must not be empty");
    if (ttl_seconds < 1 || ttl_seconds > 604800) {
        return ApiResult::failure(0, "ttl_seconds must be between 1 and 604800");
    }
    if (max_views.has_value() && *max_views < 1) {
        return ApiResult::failure(0, "max_views must be a positive integer");
    }
    (void)recipient_username;
    return sharing_pending_result();
}

ApiResult ClientSession::open_share(const std::string& token_or_path,
                                    const fs::path& output_path,
                                    ShareOpened& out) {
    out = ShareOpened{};
    const std::string token = extract_share_token(token_or_path);
    if (token.empty()) return ApiResult::failure(0, "share token must not be empty");
    if (output_path.empty()) return ApiResult::failure(0, "output_path must not be empty");
    return sharing_pending_result();
}

ApiResult ClientSession::revoke_share(const std::string& token_or_path) {
    if (!is_authenticated()) return ApiResult::failure(401, "not logged in");
    const std::string token = extract_share_token(token_or_path);
    if (token.empty()) return ApiResult::failure(0, "share token must not be empty");
    return sharing_pending_result();
}

}  // namespace notes::client
