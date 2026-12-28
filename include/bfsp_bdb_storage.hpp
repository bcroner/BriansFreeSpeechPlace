// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "bfsp_post.hpp"
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace bfsp {

struct BdbStorageStats {
    std::size_t post_count = 0;
    std::size_t raw_bytes = 0;
    std::size_t compressed_bytes = 0;
    uint32_t checksum_crc32 = 0;
};

class BdbStorage {
public:
    static constexpr char kMagic[8] = {'B', 'R', 'I', 'A', 'N', 'D', 'B', '\0'};
    static constexpr uint16_t kFormatVersion = 1;
    static constexpr uint16_t kCodecIgdcDyadicRle = 1;

    static bool save_feed(const std::filesystem::path& bdb_path,
                          const std::vector<Post>& posts,
                          BdbStorageStats* out_stats = nullptr);

    static bool load_feed(const std::filesystem::path& bdb_path,
                          FeedStore& out_store,
                          BdbStorageStats* out_stats = nullptr);

    static std::vector<uint8_t> igdc_compress(const std::vector<uint8_t>& raw);
    static bool igdc_decompress(const std::vector<uint8_t>& packed,
                                std::size_t expected_raw_size,
                                std::vector<uint8_t>& out_raw);

private:
    static uint32_t compute_crc32(const uint8_t* data, std::size_t len);
};

} // namespace bfsp
