#include "notes/server.hpp"

#include "notes/server/app.hpp"
#include "notes/server/encoding.hpp"

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <system_error>

namespace notes::server {
namespace fs = std::filesystem;

const char* status() noexcept { return "server: auth + notes API ready"; }

std::string load_secret(const fs::path& data_dir, const char* env_name, const char* file_name) {
    if (const char* env = std::getenv(env_name); env != nullptr && *env != '\0') return env;

    const fs::path dir = data_dir / "secrets";
    const fs::path path = dir / file_name;
    std::error_code ec;
    if (fs::exists(path, ec)) {
        std::ifstream in(path);
        std::string value;
        std::getline(in, value);
        if (!value.empty()) return value;
    }
    fs::create_directories(dir);
    fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace, ec);
    const std::string value = enc::hex_encode(enc::random_bytes(32));  // 64 hex chars = 256 bits
    {
        std::ofstream out(path, std::ios::trunc);
        out << value << '\n';
        if (!out) throw std::runtime_error("cannot write secret file " + path.string());
    }
    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
    std::cerr << "[warn] " << env_name << " not set; generated " << path.string()
              << " (keep it private, never commit it)\n";
    return value;
}

namespace {
void usage(std::ostream& os) {
    os << "Usage: server [--host HOST] [--port PORT] [--data DIR] [--quiet]\n"
          "  --host HOST   address to listen on (default 127.0.0.1)\n"
          "  --port PORT   TCP port (default 8080)\n"
          "  --data DIR    data directory (default ./data)\n"
          "  --quiet       do not log requests\n"
          "  --version     print version and exit\n"
          "Environment: JWT_SECRET, NOTES_PEPPER (generated under DIR/secrets if unset)\n";
}
}  // namespace

bool parse_args(int argc, char** argv, ServerConfig& config, int& exit_code) {
    exit_code = 0;
    auto error = [&exit_code](const std::string& message) {
        std::cerr << message << '\n';
        usage(std::cerr);
        exit_code = 2;
        return false;
    };
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        const bool has_value = i + 1 < argc;
        if (arg == "--help" || arg == "-h") {
            usage(std::cout);
            return false;
        }
        if (arg == "--version") {
            std::cout << status() << '\n';
            return false;
        }
        if (arg == "--quiet") {
            config.log_requests = false;
            continue;
        }
        if (arg != "--host" && arg != "--port" && arg != "--data") return error("unknown option: " + arg);
        if (!has_value) return error(arg + " needs a value");
        const std::string value = argv[++i];
        if (arg == "--host") {
            config.host = value;
        } else if (arg == "--data") {
            config.data_dir = value;
        } else {
            char* end = nullptr;
            const long port = std::strtol(value.c_str(), &end, 10);
            if (value.empty() || *end != '\0' || port < 1 || port > 65535) return error("invalid port: " + value);
            config.port = static_cast<int>(port);
        }
    }
    return true;
}

int run(ServerConfig config) {
    try {
        if (config.jwt_secret.empty()) config.jwt_secret = load_secret(config.data_dir, "JWT_SECRET", "jwt_secret");
        if (config.pepper.empty()) config.pepper = load_secret(config.data_dir, "NOTES_PEPPER", "pepper");
        NoteServer server(config);
        if (config.host != "127.0.0.1" && config.host != "localhost" && config.host != "::1") {
            std::cerr << "[warn] listening on " << config.host
                      << " without TLS: tokens and passwords travel in clear text\n";
        }
        std::cout << "Secure note server listening on http://" << config.host << ':' << config.port
                  << " (data: " << config.data_dir.string() << ")" << std::endl;
        if (!server.listen()) {
            std::cerr << "cannot listen on " << config.host << ':' << config.port << " (port in use?)\n";
            return 1;
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "fatal: " << e.what() << '\n';
        return 1;
    }
}

}  // namespace notes::server
