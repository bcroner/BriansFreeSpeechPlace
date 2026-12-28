// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace bfsp {

struct Ed25519Keypair {
    std::string public_key_hex;   // 32-byte raw Ed25519 public key (64 hex chars)
    std::string private_key_hex;  // 32-byte raw Ed25519 seed (64 hex chars)
};

class Crypto {
public:
    static Ed25519Keypair generate_ed25519_keypair();

    static std::string canonical_post_message(const std::string& author_pubkey_hex,
                                              const std::string& reply_to_id,
                                              const std::string& content);

    static std::string sign_ed25519(const std::string& private_key_hex,
                                    const std::string& message);

    static bool verify_ed25519(const std::string& public_key_hex,
                               const std::string& message,
                               const std::string& signature_hex);

    static std::string to_hex(const uint8_t* data, std::size_t len);
    static bool from_hex(const std::string& hex, std::vector<uint8_t>& out);
};

} // namespace bfsp
