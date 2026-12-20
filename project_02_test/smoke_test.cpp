#include "notes/server.hpp"
#include "notes/client.hpp"
#include "notes/crypto.hpp"
#include "notes/sharing.hpp"
#include <iostream>
#include <string_view>
int main() {
    for (const char* status : {notes::server::status(), notes::client::status(),
                               notes::crypto::status(), notes::sharing::status()}) {
        if (status == nullptr || std::string_view(status).empty()) {
            std::cerr << "Module smoke test failed\n";
            return 1;
        }
    }
    std::cout << "PASS: starter modules compiled and linked (not functionality tests)\n";
}
