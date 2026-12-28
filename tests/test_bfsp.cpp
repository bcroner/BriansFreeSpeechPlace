// SPDX-License-Identifier: AGPL-3.0-or-later
#include "bfsp_bdb_storage.hpp"
#include "bfsp_crypto.hpp"
#include "bfsp_post.hpp"
#include <cassert>
#include <filesystem>
#include <iostream>

int main() {
    // 1. Ed25519 keygen, sign, and verify
    const auto kp = bfsp::Crypto::generate_ed25519_keypair();
    assert(kp.public_key_hex.size() == 64);
    assert(kp.private_key_hex.size() == 64);

    const std::string content = "Free speech secured with Ed25519 and IGDC compression.";
    const std::string msg = bfsp::Crypto::canonical_post_message(kp.public_key_hex, "", content);
    const std::string sig = bfsp::Crypto::sign_ed25519(kp.private_key_hex, msg);
    assert(sig.size() == 128);
    assert(bfsp::Crypto::verify_ed25519(kp.public_key_hex, msg, sig));

    // Tampered content must fail signature verification
    const std::string tampered = bfsp::Crypto::canonical_post_message(kp.public_key_hex, "", content + "!");
    assert(!bfsp::Crypto::verify_ed25519(kp.public_key_hex, tampered, sig));

    // 2. .bdb + IGDC lossless round-trip
    bfsp::FeedStore out_store;
    assert(out_store.append_post({"post_0001", kp.public_key_hex, 1798472100, "", content, sig}));

    const std::filesystem::path tmp_bdb = std::filesystem::temp_directory_path() / "bfsp_ctest_feed.bdb";
    std::filesystem::remove(tmp_bdb);

    bfsp::BdbStorageStats save_stats{};
    assert(bfsp::BdbStorage::save_feed(tmp_bdb, out_store.fetch_recent(10), &save_stats));
    assert(save_stats.post_count == 1);
    assert(save_stats.raw_bytes > 0);

    bfsp::FeedStore in_store;
    bfsp::BdbStorageStats load_stats{};
    assert(bfsp::BdbStorage::load_feed(tmp_bdb, in_store, &load_stats));
    assert(load_stats.checksum_crc32 == save_stats.checksum_crc32);

    const auto loaded = in_store.fetch_recent(10);
    assert(loaded.size() == 1);
    assert(loaded[0].post_id == "post_0001");
    assert(loaded[0].content == content);
    assert(loaded[0].signature == sig);

    std::filesystem::remove(tmp_bdb);
    std::cout << "All BriansFreeSpeechPlace CTest checks passed!\n";
    return 0;
}
