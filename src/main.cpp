// SPDX-License-Identifier: AGPL-3.0-or-later
#include "bfsp_crypto.hpp"
#include "bfsp_http_server.hpp"
#include <cstdlib>
#include <cstring>
#include <iostream>

int main(int argc, char** argv) {
    if (argc > 1 && std::strcmp(argv[1], "--keygen") == 0) {
        const auto kp = bfsp::Crypto::generate_ed25519_keypair();
        std::cout << "Ed25519 Public Key:  " << kp.public_key_hex << "\n"
                  << "Ed25519 Private Key: " << kp.private_key_hex << "\n";
        return 0;
    }

    uint16_t port = 8080;
    if (argc > 1) {
        port = static_cast<uint16_t>(std::atoi(argv[1]));
    }

    std::string db_path = "data/feed.bdb";
    if (argc > 2) {
        db_path = argv[2];
    }

    bfsp::HttpServer server(port, db_path, "web");
    if (!server.run()) {
        std::cerr << "Failed to bind HTTP server on port " << port << "\n";
        return 1;
    }
    return 0;
}
