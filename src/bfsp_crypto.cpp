// SPDX-License-Identifier: AGPL-3.0-or-later
#include "bfsp_crypto.hpp"
#include <openssl/evp.h>
#include <cstdio>

namespace bfsp {

std::string Crypto::to_hex(const uint8_t* data, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0x0Fu]);
        out.push_back(kHex[data[i] & 0x0Fu]);
    }
    return out;
}

bool Crypto::from_hex(const std::string& hex, std::vector<uint8_t>& out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);

    auto decode_nibble = [](char c, uint8_t& val) -> bool {
        if (c >= '0' && c <= '9') { val = static_cast<uint8_t>(c - '0'); return true; }
        if (c >= 'a' && c <= 'f') { val = static_cast<uint8_t>(c - 'a' + 10); return true; }
        if (c >= 'A' && c <= 'F') { val = static_cast<uint8_t>(c - 'A' + 10); return true; }
        return false;
    };

    for (std::size_t i = 0; i < hex.size(); i += 2) {
        uint8_t hi = 0, lo = 0;
        if (!decode_nibble(hex[i], hi) || !decode_nibble(hex[i + 1], lo)) {
            return false;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::string Crypto::canonical_post_message(const std::string& author_pubkey_hex,
                                           const std::string& reply_to_id,
                                           const std::string& content) {
    return author_pubkey_hex + "\n" + reply_to_id + "\n" + content;
}

Ed25519Keypair Crypto::generate_ed25519_keypair() {
    Ed25519Keypair kp{};
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    if (!pctx) return kp;

    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen_init(pctx) == 1 && EVP_PKEY_keygen(pctx, &pkey) == 1 && pkey) {
        uint8_t pub[32]{};
        uint8_t priv[32]{};
        size_t pub_len = sizeof(pub);
        size_t priv_len = sizeof(priv);
        if (EVP_PKEY_get_raw_public_key(pkey, pub, &pub_len) == 1 &&
            EVP_PKEY_get_raw_private_key(pkey, priv, &priv_len) == 1) {
            kp.public_key_hex = to_hex(pub, pub_len);
            kp.private_key_hex = to_hex(priv, priv_len);
        }
        EVP_PKEY_free(pkey);
    }
    EVP_PKEY_CTX_free(pctx);
    return kp;
}

std::string Crypto::sign_ed25519(const std::string& private_key_hex,
                                 const std::string& message) {
    std::vector<uint8_t> priv;
    if (!from_hex(private_key_hex, priv) || priv.size() != 32) return "";

    EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, priv.data(), priv.size());
    if (!pkey) return "";

    std::string sig_hex;
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    if (mdctx) {
        if (EVP_DigestSignInit(mdctx, nullptr, nullptr, nullptr, pkey) == 1) {
            uint8_t sig[64]{};
            size_t sig_len = sizeof(sig);
            if (EVP_DigestSign(mdctx, sig, &sig_len,
                               reinterpret_cast<const uint8_t*>(message.data()),
                               message.size()) == 1) {
                sig_hex = to_hex(sig, sig_len);
            }
        }
        EVP_MD_CTX_free(mdctx);
    }
    EVP_PKEY_free(pkey);
    return sig_hex;
}

bool Crypto::verify_ed25519(const std::string& public_key_hex,
                            const std::string& message,
                            const std::string& signature_hex) {
    std::vector<uint8_t> pub;
    std::vector<uint8_t> sig;
    if (!from_hex(public_key_hex, pub) || pub.size() != 32) return false;
    if (!from_hex(signature_hex, sig) || sig.size() != 64) return false;

    EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub.data(), pub.size());
    if (!pkey) return false;

    bool ok = false;
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    if (mdctx) {
        if (EVP_DigestVerifyInit(mdctx, nullptr, nullptr, nullptr, pkey) == 1) {
            ok = (EVP_DigestVerify(mdctx, sig.data(), sig.size(),
                                   reinterpret_cast<const uint8_t*>(message.data()),
                                   message.size()) == 1);
        }
        EVP_MD_CTX_free(mdctx);
    }
    EVP_PKEY_free(pkey);
    return ok;
}

} // namespace bfsp
