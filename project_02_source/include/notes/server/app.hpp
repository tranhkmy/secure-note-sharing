#pragma once
// HTTP application: routes for authentication and note management.
#include "notes/server.hpp"
#include "notes/server/jwt.hpp"
#include "notes/server/password.hpp"
#include "notes/server/storage.hpp"

#include <httplib.h>

#include <memory>
#include <optional>

namespace notes::server {

struct AuthUser {
    std::int64_t id = 0;
    std::string username;
};

class NoteServer {
public:
    explicit NoteServer(const ServerConfig& config);

    // Blocking: listen on config.host:config.port.
    bool listen();
    // For tests: bind to a free port and return it, then call listen_after_bind() on a thread.
    int bind_to_any_port();
    bool listen_after_bind();
    void wait_until_ready() const;
    void stop();

    // Checks "Authorization: Bearer <jwt>". On failure writes a 401 JSON response and returns nullopt.
    // Other modules (sharing) use this to protect their routes.
    std::optional<AuthUser> authenticate(const httplib::Request& req, httplib::Response& res);

    httplib::Server& http() { return http_; }
    Storage& storage() { return *storage_; }

private:
    void register_routes();
    void handle_register(const httplib::Request& req, httplib::Response& res);
    void handle_login(const httplib::Request& req, httplib::Response& res);
    void handle_me(const httplib::Request& req, httplib::Response& res);
    void handle_upload(const httplib::Request& req, httplib::Response& res);
    void handle_list(const httplib::Request& req, httplib::Response& res);
    void handle_download(const httplib::Request& req, httplib::Response& res);
    void handle_delete(const httplib::Request& req, httplib::Response& res);

    ServerConfig config_;
    std::unique_ptr<Storage> storage_;
    PasswordHasher hasher_;
    JwtManager jwt_;
    httplib::Server http_;
};

// Helpers shared with other route modules.
void send_json(httplib::Response& res, int status, const std::string& json_body);
void send_error(httplib::Response& res, int status, const std::string& message);
std::int64_t unix_now();

}  // namespace notes::server
