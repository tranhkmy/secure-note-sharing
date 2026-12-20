#include "notes/server.hpp"

int main(int argc, char** argv) {
    notes::server::ServerConfig config;
    int exit_code = 0;
    if (!notes::server::parse_args(argc, argv, config, exit_code)) return exit_code;
    return notes::server::run(config);
}
