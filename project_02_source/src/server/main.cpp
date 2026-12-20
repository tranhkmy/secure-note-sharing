#include "notes/server.hpp"
#include <iostream>

int main() {
    std::cout << notes::server::status() << '\n';
    return 0;
}
