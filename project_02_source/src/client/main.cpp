#include "notes/client.hpp"

#include <openssl/crypto.h>

#include <cctype>
#include <cstdlib>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace {
using namespace notes::client;

std::string trim(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
    std::size_t i = 0;
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    s.erase(0, i);
    return s;
}

bool read_line(const char* prompt, std::string& out, bool trim_input = true) {
    std::cout << prompt << std::flush;
    if (!std::getline(std::cin, out)) return false;
    if (trim_input) out = trim(std::move(out));
    return true;
}

std::optional<std::int64_t> parse_positive_int(const std::string& text) {
    if (text.empty()) return std::nullopt;
    char* end = nullptr;
    const long long val = std::strtoll(text.c_str(), &end, 10);
    if (*end != '\0' || val <= 0) return std::nullopt;
    return static_cast<std::int64_t>(val);
}

std::string format_unix_time(std::int64_t ts) {
    if (ts <= 0) return "-";
    const std::time_t raw = static_cast<std::time_t>(ts);
    std::tm tm_buf{};
#if defined(_WIN32)
    if (localtime_s(&tm_buf, &raw) != 0) return std::to_string(ts);
#else
    if (localtime_r(&raw, &tm_buf) == nullptr) return std::to_string(ts);
#endif
    char buf[32] = {0};
    if (std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm_buf) == 0) {
        return std::to_string(ts);
    }
    return std::string(buf);
}

void print_result_error(const ApiResult& r) {
    std::cout << "[ERROR";
    if (r.http_status > 0) std::cout << " HTTP " << r.http_status;
    std::cout << "] " << r.error << '\n';
}

void wipe_str(std::string& s) {
    if (!s.empty()) {
        OPENSSL_cleanse(s.data(), s.size());
        s.clear();
    }
}

void action_health(const ClientSession& session) {
    const ApiResult r = session.check_health();
    if (r.ok) {
        std::cout << "[OK] Server " << session.config().host << ':' << session.config().port
                  << " is healthy (HTTP 200).\n";
    } else {
        print_result_error(r);
    }
}

void action_register(ClientSession& session) {
    std::string username;
    std::string password;
    if (!read_line("Username (3-32 chars): ", username)) return;
    if (!read_line("Password (8-128 bytes): ", password, false)) return;
    while (!password.empty() && (password.back() == '\r' || password.back() == '\n')) {
        password.pop_back();
    }

    const ApiResult r = session.register_user(username, password);
    wipe_str(password);
    if (r.ok) {
        std::cout << "[OK] Registered user '" << username << "'. You can now log in.\n";
    } else {
        print_result_error(r);
    }
}

void action_login(ClientSession& session) {
    std::string username;
    std::string password;
    if (!read_line("Username: ", username)) return;
    if (!read_line("Password: ", password, false)) return;
    while (!password.empty() && (password.back() == '\r' || password.back() == '\n')) {
        password.pop_back();
    }

    const ApiResult r = session.login(username, password);
    wipe_str(password);
    if (r.ok) {
        std::cout << "[OK] Logged in as '" << session.current_username() << "' (id="
                  << session.current_user_id() << ").\n"
                  << "     Local profile: " << session.user_dir().string() << '\n';
    } else {
        print_result_error(r);
    }
}

void action_whoami(ClientSession& session) {
    UserInfo info;
    const ApiResult r = session.whoami(info);
    if (r.ok) {
        std::cout << "[OK] Active session: user='" << info.username << "', id=" << info.id << '\n'
                  << "     Profile dir : " << session.user_dir().string() << '\n'
                  << "     Keystore    : " << session.keystore_path().string() << '\n'
                  << "     Sharing E2EE: "
                  << (is_sharing_supported() ? "enabled" : "pending sharing module merge")
                  << '\n';
    } else {
        print_result_error(r);
    }
}

void action_fingerprint(ClientSession& session) {
    std::string target;
    if (!read_line("Leave blank for your own key, or enter peer username: ", target)) return;
    std::string fp;
    const ApiResult r =
        target.empty() ? session.my_fingerprint(fp) : session.peer_fingerprint(target, fp);
    if (r.ok) {
        std::cout << "[OK] Ed25519 fingerprint ("
                  << (target.empty() ? session.current_username() : target) << "):\n     " << fp
                  << '\n';
    } else {
        print_result_error(r);
    }
}

void action_upload(ClientSession& session) {
    std::string path;
    std::string remote_name;
    if (!read_line("Local file path to encrypt & upload: ", path)) return;
    if (!read_line("Remote filename (press Enter to keep basename): ", remote_name)) return;

    NoteSummary summary;
    const ApiResult r = session.upload_note(path, summary, remote_name);
    if (r.ok) {
        std::cout << "[OK] Uploaded encrypted note!\n"
                  << "     Note ID  : " << summary.id << '\n'
                  << "     Filename : " << summary.filename << '\n'
                  << "     Size     : " << summary.size << " ciphertext bytes\n";
    } else {
        print_result_error(r);
    }
}

void action_list(ClientSession& session) {
    std::vector<NoteSummary> notes;
    const ApiResult r = session.list_notes(notes);
    if (!r.ok) {
        print_result_error(r);
        return;
    }
    if (notes.empty()) {
        std::cout << "(No notes stored for '" << session.current_username() << "')\n";
        return;
    }
    std::cout << std::left << std::setw(34) << "NOTE ID" << std::setw(26) << "FILENAME"
              << std::setw(12) << "BYTES"
              << "CREATED AT\n"
              << std::string(92, '-') << '\n';
    for (const auto& n : notes) {
        std::string fname = n.filename;
        if (fname.size() > 24) fname = fname.substr(0, 21) + "...";
        std::cout << std::left << std::setw(34) << n.id << std::setw(26) << fname << std::setw(12)
                  << n.size << format_unix_time(n.created_at) << '\n';
    }
}

void action_download(ClientSession& session) {
    std::string note_id;
    std::string out_path;
    if (!read_line("Note ID (32 hex): ", note_id)) return;
    if (!read_line("Output file path: ", out_path)) return;

    const ApiResult r = session.download_note(note_id, out_path);
    if (r.ok) {
        std::cout << "[OK] Downloaded and decrypted note to '" << out_path << "'.\n";
    } else {
        print_result_error(r);
    }
}

void action_delete(ClientSession& session) {
    std::string note_id;
    if (!read_line("Note ID to delete: ", note_id)) return;

    const ApiResult r = session.delete_note(note_id);
    if (r.ok) {
        std::cout << "[OK] Deleted note '" << note_id
                  << "' on server and removed local AES key.\n";
    } else {
        print_result_error(r);
    }
}

void action_create_share(ClientSession& session) {
    std::string note_id;
    std::string recipient;
    std::string ttl_str;
    std::string max_views_str;
    if (!read_line("Note ID to share: ", note_id)) return;
    if (!read_line("Recipient username: ", recipient)) return;
    if (!read_line("TTL in seconds (1..604800, default 3600): ", ttl_str)) return;
    if (!read_line("Max views (blank = unlimited): ", max_views_str)) return;

    std::int64_t ttl = 3600;
    if (!ttl_str.empty()) {
        const auto parsed_ttl = parse_positive_int(ttl_str);
        if (!parsed_ttl) {
            std::cout << "[ERROR] TTL must be a positive integer.\n";
            return;
        }
        ttl = *parsed_ttl;
    }
    std::optional<std::int64_t> max_views;
    if (!max_views_str.empty()) {
        max_views = parse_positive_int(max_views_str);
        if (!max_views) {
            std::cout << "[ERROR] Max views must be a positive integer.\n";
            return;
        }
    }

    ShareCreated created;
    const ApiResult r = session.create_share(note_id, recipient, ttl, max_views, created);
    if (r.ok) {
        std::cout << "[OK] Share created!\n"
                  << "     Token      : " << created.share_token << '\n'
                  << "     Path       : " << created.share_path << '\n'
                  << "     Expires at : " << format_unix_time(created.expires_at) << '\n';
    } else {
        print_result_error(r);
    }
}

void action_open_share(ClientSession& session) {
    std::string token;
    std::string out_path;
    if (!read_line("Share token or /shares/<token>: ", token)) return;
    if (!read_line("Output file path for decrypted note: ", out_path)) return;

    ShareOpened opened;
    const ApiResult r = session.open_share(token, out_path, opened);
    if (r.ok) {
        std::cout << "[OK] Shared note verified & decrypted to '" << out_path << "'.\n"
                  << "     From       : " << opened.owner_username << '\n'
                  << "     Filename   : " << opened.filename << '\n';
        if (opened.views_left.has_value()) {
            std::cout << "     Views left : " << *opened.views_left << '\n';
        }
    } else {
        print_result_error(r);
    }
}

void action_revoke_share(ClientSession& session) {
    std::string token;
    if (!read_line("Share token or /shares/<token> to revoke: ", token)) return;
    const ApiResult r = session.revoke_share(token);
    if (r.ok) {
        std::cout << "[OK] Share revoked.\n";
    } else {
        print_result_error(r);
    }
}

int run_interactive(ClientSession& session) {
    // Non-interactive stdin (e.g., `make test` running `./build/client` with EOF or empty pipe):
    // exit cleanly when stdin immediately hits EOF without printing infinite menus.
    if (std::cin.peek() == std::char_traits<char>::eof()) {
        std::cout << status() << '\n';
        return 0;
    }

    const ApiResult resumed = session.resume_saved_session();
    if (resumed.ok) {
        std::cout << "[INFO] Resumed saved session as '" << session.current_username() << "'.\n";
    }

    while (true) {
        std::cout << "\n========================================\n"
                  << " Secure Note Sharing Client (" << session.config().host << ':'
                  << session.config().port << ")\n";
        if (!session.is_authenticated()) {
            std::cout << " Status: Not logged in\n"
                      << "========================================\n"
                      << "  1. Register\n"
                      << "  2. Login\n"
                      << "  3. Check server health\n"
                      << "  0. Exit\n";
            std::string choice;
            if (!read_line("Select [0-3]: ", choice)) {
                std::cout << '\n';
                break;
            }
            if (choice == "1") {
                action_register(session);
            } else if (choice == "2") {
                action_login(session);
            } else if (choice == "3") {
                action_health(session);
            } else if (choice == "0") {
                break;
            } else {
                std::cout << "[WARN] Invalid option '" << choice << "'. Choose 0..3.\n";
            }
        } else {
            std::cout << " Logged in as: " << session.current_username() << " (id="
                      << session.current_user_id() << ")\n"
                      << "========================================\n"
                      << "  1. Whoami / Session info\n"
                      << "  2. Key fingerprint (mine / peer)\n"
                      << "  3. Upload encrypted note\n"
                      << "  4. List my notes\n"
                      << "  5. Download & decrypt note\n"
                      << "  6. Delete note\n"
                      << "  7. Share note (E2EE)\n"
                      << "  8. Open shared note link\n"
                      << "  9. Revoke share link\n"
                      << " 10. Logout\n"
                      << "  0. Exit\n";
            std::string choice;
            if (!read_line("Select [0-10]: ", choice)) {
                std::cout << '\n';
                break;
            }
            if (choice == "1") {
                action_whoami(session);
            } else if (choice == "2") {
                action_fingerprint(session);
            } else if (choice == "3") {
                action_upload(session);
            } else if (choice == "4") {
                action_list(session);
            } else if (choice == "5") {
                action_download(session);
            } else if (choice == "6") {
                action_delete(session);
            } else if (choice == "7") {
                action_create_share(session);
            } else if (choice == "8") {
                action_open_share(session);
            } else if (choice == "9") {
                action_revoke_share(session);
            } else if (choice == "10") {
                session.logout();
                std::cout << "[OK] Logged out and cleared local session token.\n";
            } else if (choice == "0") {
                break;
            } else {
                std::cout << "[WARN] Invalid option '" << choice << "'. Choose 0..10.\n";
            }
        }
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    notes::client::ClientConfig config;
    int exit_code = 0;
    if (!notes::client::parse_args(argc, argv, config, exit_code)) {
        return exit_code;
    }
    try {
        notes::client::ClientSession session(std::move(config));
        return run_interactive(session);
    } catch (const std::exception& e) {
        std::cerr << "fatal client error: " << e.what() << '\n';
        return 1;
    }
}
