#pragma once
// Public entry point of the server module.
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>

namespace notes::server {

const char* status() noexcept;

struct ServerConfig {
    std::string host = "127.0.0.1";  // localhost only by default
    int port = 8080;
    std::filesystem::path data_dir = "data";
    std::string jwt_secret;  // >= 32 bytes; see load_secret()
    std::string pepper;      // password pepper; see load_secret()
    std::int64_t token_ttl_seconds = 3600;
    std::uint32_t pbkdf2_iterations = 600000;
    std::size_t max_note_bytes = 10 * 1024 * 1024;  // ciphertext limit per note
    bool log_requests = true;
};

// Returns the secret from environment variable env_name if set; otherwise reads
// data_dir/secrets/<file_name>, creating it with 32 random bytes (hex, mode 0600) if missing.
std::string load_secret(const std::filesystem::path& data_dir, const char* env_name, const char* file_name);

// Parses command line options; returns false and prints usage on error or --help.
bool parse_args(int argc, char** argv, ServerConfig& config, int& exit_code);

// Loads secrets, starts the HTTP server and blocks until it stops.
int run(ServerConfig config);

}  // namespace notes::server
