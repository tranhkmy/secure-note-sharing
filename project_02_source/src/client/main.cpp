#include "notes/client.hpp"
#include <iostream>

int main() {
    std::cout << notes::client::status() << '\n';
    return 0;
}
