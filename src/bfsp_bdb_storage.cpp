// SPDX-License-Identifier: AGPL-3.0-or-later
#include "bfsp_bdb_storage.hpp"
#include <algorithm>
#include <cstring>
#include <fstream>

namespace bfsp {

namespace {

#pragma pack(push, 1)
struct BdbContainerHeader {
    char magic[8];
    uint16_t version;
    uint16_t codec_id;
    uint32_t record_count;
    uint64_t raw_size;
    uint64_t payload_size;
    uint32_t payload_crc32;
};
#pragma pack(pop)

void write_u32_le(std::vector<uint8_t>& buf, uint32_t val) {
    buf.push_back(static_cast<uint8_t>(val & 0xFFu));
    buf.push_back(static_cast<uint8_t>((val >> 8) & 0xFFu));
    buf.push_back(static_cast<uint8_t>((val >> 16) & 0xFFu));
    buf.push_back(static_cast<uint8_t>((val >> 24) & 0xFFu));
}

void write_i64_le(std::vector<uint8_t>& buf, int64_t sval) {
    uint64_t val = static_cast<uint64_t>(sval);
    for (int i = 0; i < 8; ++i) {
        buf.push_back(static_cast<uint8_t>((val >> (i * 8)) & 0xFFu));
    }
}

void write_str(std::vector<uint8_t>& buf, const std::string& str) {
    write_u32_le(buf, static_cast<uint32_t>(str.size()));
    buf.insert(buf.end(), str.begin(), str.end());
}

bool read_u32_le(const std::vector<uint8_t>& buf, std::size_t& offset, uint32_t& out) {
    if (offset + 4 > buf.size()) return false;
    out = static_cast<uint32_t>(buf[offset]) |
          (static_cast<uint32_t>(buf[offset + 1]) << 8) |
          (static_cast<uint32_t>(buf[offset + 2]) << 16) |
          (static_cast<uint32_t>(buf[offset + 3]) << 24);
    offset += 4;
    return true;
}

bool read_i64_le(const std::vector<uint8_t>& buf, std::size_t& offset, int64_t& out) {
    if (offset + 8 > buf.size()) return false;
    uint64_t val = 0;
    for (int i = 0; i < 8; ++i) {
        val |= (static_cast<uint64_t>(buf[offset + i]) << (i * 8));
    }
    out = static_cast<int64_t>(val);
    offset += 8;
    return true;
}

bool read_str(const std::vector<uint8_t>& buf, std::size_t& offset, std::string& out) {
    uint32_t len = 0;
    if (!read_u32_le(buf, offset, len)) return false;
    if (offset + len > buf.size()) return false;
    out.assign(reinterpret_cast<const char*>(buf.data() + offset), len);
    offset += len;
    return true;
}

class BitWriter {
public:
    void write_bit(uint32_t bit) {
        current_byte_ |= static_cast<uint8_t>((bit & 1u) << bit_pos_);
        if (++bit_pos_ == 8) {
            bytes_.push_back(current_byte_);
            current_byte_ = 0;
            bit_pos_ = 0;
        }
    }

    void write_elias_gamma(uint32_t value) {
        int bits = 0;
        uint32_t temp = value;
        while (temp > 1) {
            temp >>= 1;
            ++bits;
        }
        for (int i = 0; i < bits; ++i) write_bit(0);
        for (int i = bits; i >= 0; --i) write_bit((value >> i) & 1u);
    }

    void write_byte(uint8_t b) {
        for (int i = 0; i < 8; ++i) write_bit((b >> i) & 1u);
    }

    std::vector<uint8_t> finish() {
        if (bit_pos_ > 0) bytes_.push_back(current_byte_);
        return std::move(bytes_);
    }

private:
    std::vector<uint8_t> bytes_;
    uint8_t current_byte_ = 0;
    int bit_pos_ = 0;
};

class BitReader {
public:
    explicit BitReader(const std::vector<uint8_t>& data) : data_(data) {}

    bool read_bit(uint32_t& bit) {
        if (byte_idx_ >= data_.size()) return false;
        bit = (data_[byte_idx_] >> bit_pos_) & 1u;
        if (++bit_pos_ == 8) {
            bit_pos_ = 0;
            ++byte_idx_;
        }
        return true;
    }

    bool read_elias_gamma(uint32_t& value) {
        int zeros = 0;
        uint32_t bit = 0;
        while (true) {
            if (!read_bit(bit)) return false;
            if (bit == 1) break;
            if (++zeros > 30) return false;
        }
        uint32_t result = 1;
        for (int i = 0; i < zeros; ++i) {
            if (!read_bit(bit)) return false;
            result = (result << 1) | bit;
        }
        value = result;
        return true;
    }

    bool read_byte(uint8_t& out) {
        uint8_t val = 0;
        for (int i = 0; i < 8; ++i) {
            uint32_t bit = 0;
            if (!read_bit(bit)) return false;
            val |= static_cast<uint8_t>(bit << i);
        }
        out = val;
        return true;
    }

private:
    const std::vector<uint8_t>& data_;
    std::size_t byte_idx_ = 0;
    int bit_pos_ = 0;
};

void apply_dyadic_block_transform(std::vector<uint8_t>& data) {
    for (std::size_t block = 2; block <= 32; block <<= 1) {
        const std::size_t half = block >> 1;
        for (std::size_t i = 0; i + block <= data.size(); i += block) {
            uint32_t left_energy = 0;
            uint32_t right_energy = 0;
            for (std::size_t k = 0; k < half; ++k) {
                left_energy += data[i + k];
                right_energy += data[i + half + k];
            }
            if ((left_energy ^ right_energy) & 1u) {
                for (std::size_t k = 0; k < half; ++k) {
                    std::swap(data[i + k], data[i + half + k]);
                }
            }
        }
    }
}

} // namespace

uint32_t BdbStorage::compute_crc32(const uint8_t* data, std::size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (std::size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc >> 1) ^ (0xEDB88320u & (-(crc & 1u)));
        }
    }
    return ~crc;
}

std::vector<uint8_t> BdbStorage::igdc_compress(const std::vector<uint8_t>& raw) {
    if (raw.empty()) return {};

    std::vector<uint8_t> transformed = raw;
    apply_dyadic_block_transform(transformed);

    uint8_t mtf[256];
    for (int i = 0; i < 256; ++i) mtf[i] = static_cast<uint8_t>(i);

    std::vector<uint8_t> symbols;
    symbols.reserve(transformed.size());
    for (uint8_t b : transformed) {
        uint8_t idx = 0;
        while (mtf[idx] != b) ++idx;
        symbols.push_back(idx);
        if (idx > 0) {
            std::memmove(mtf + 1, mtf, idx);
            mtf[0] = b;
        }
    }

    BitWriter bw;
    std::size_t i = 0;
    while (i < symbols.size()) {
        uint8_t sym = symbols[i];
        uint32_t run = 1;
        while (i + run < symbols.size() && symbols[i + run] == sym) ++run;
        bw.write_elias_gamma(run);
        bw.write_byte(sym);
        i += run;
    }

    return bw.finish();
}

bool BdbStorage::igdc_decompress(const std::vector<uint8_t>& packed,
                                 std::size_t expected_raw_size,
                                 std::vector<uint8_t>& out_raw) {
    if (expected_raw_size == 0) {
        out_raw.clear();
        return packed.empty();
    }

    BitReader br(packed);
    std::vector<uint8_t> symbols;
    symbols.reserve(expected_raw_size);

    while (symbols.size() < expected_raw_size) {
        uint32_t run = 0;
        uint8_t sym = 0;
        if (!br.read_elias_gamma(run) || !br.read_byte(sym)) return false;
        if (symbols.size() + run > expected_raw_size) return false;
        symbols.insert(symbols.end(), run, sym);
    }

    uint8_t mtf[256];
    for (int i = 0; i < 256; ++i) mtf[i] = static_cast<uint8_t>(i);

    out_raw.resize(expected_raw_size);
    for (std::size_t i = 0; i < expected_raw_size; ++i) {
        uint8_t idx = symbols[i];
        uint8_t val = mtf[idx];
        out_raw[i] = val;
        if (idx > 0) {
            std::memmove(mtf + 1, mtf, idx);
            mtf[0] = val;
        }
    }

    apply_dyadic_block_transform(out_raw);
    return true;
}

bool BdbStorage::save_feed(const std::filesystem::path& bdb_path,
                           const std::vector<Post>& posts,
                           BdbStorageStats* out_stats) {
    std::vector<uint8_t> raw;
    for (const auto& p : posts) {
        write_str(raw, p.post_id);
        write_str(raw, p.author_pubkey);
        write_i64_le(raw, p.timestamp_utc);
        write_str(raw, p.reply_to_id);
        write_str(raw, p.content);
        write_str(raw, p.signature);
    }

    std::vector<uint8_t> packed = igdc_compress(raw);
    uint32_t crc = packed.empty() ? 0 : compute_crc32(packed.data(), packed.size());

    BdbContainerHeader hdr{};
    std::memcpy(hdr.magic, kMagic, sizeof(kMagic));
    hdr.version = kFormatVersion;
    hdr.codec_id = kCodecIgdcDyadicRle;
    hdr.record_count = static_cast<uint32_t>(posts.size());
    hdr.raw_size = static_cast<uint64_t>(raw.size());
    hdr.payload_size = static_cast<uint64_t>(packed.size());
    hdr.payload_crc32 = crc;

    if (bdb_path.has_parent_path() && !bdb_path.parent_path().empty()) {
        std::error_code ec;
        std::filesystem::create_directories(bdb_path.parent_path(), ec);
    }

    std::ofstream ofs(bdb_path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;

    ofs.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
    if (!packed.empty()) {
        ofs.write(reinterpret_cast<const char*>(packed.data()),
                  static_cast<std::streamsize>(packed.size()));
    }
    if (!ofs.good()) return false;

    if (out_stats) {
        out_stats->post_count = posts.size();
        out_stats->raw_bytes = raw.size();
        out_stats->compressed_bytes = sizeof(hdr) + packed.size();
        out_stats->checksum_crc32 = crc;
    }
    return true;
}

bool BdbStorage::load_feed(const std::filesystem::path& bdb_path,
                           FeedStore& out_store,
                           BdbStorageStats* out_stats) {
    std::ifstream ifs(bdb_path, std::ios::binary);
    if (!ifs) return false;

    BdbContainerHeader hdr{};
    ifs.read(reinterpret_cast<char*>(&hdr), sizeof(hdr));
    if (!ifs.good()) return false;

    if (std::memcmp(hdr.magic, kMagic, sizeof(kMagic)) != 0 ||
        hdr.version != kFormatVersion ||
        hdr.codec_id != kCodecIgdcDyadicRle) {
        return false;
    }

    std::vector<uint8_t> packed(static_cast<std::size_t>(hdr.payload_size));
    if (!packed.empty()) {
        ifs.read(reinterpret_cast<char*>(packed.data()),
                 static_cast<std::streamsize>(packed.size()));
        if (!ifs.good()) return false;
    }

    uint32_t crc = packed.empty() ? 0 : compute_crc32(packed.data(), packed.size());
    if (crc != hdr.payload_crc32) return false;

    std::vector<uint8_t> raw;
    if (!igdc_decompress(packed, static_cast<std::size_t>(hdr.raw_size), raw)) {
        return false;
    }

    std::size_t offset = 0;
    for (uint32_t i = 0; i < hdr.record_count; ++i) {
        Post p;
        if (!read_str(raw, offset, p.post_id) ||
            !read_str(raw, offset, p.author_pubkey) ||
            !read_i64_le(raw, offset, p.timestamp_utc) ||
            !read_str(raw, offset, p.reply_to_id) ||
            !read_str(raw, offset, p.content) ||
            !read_str(raw, offset, p.signature)) {
            return false;
        }
        out_store.append_post(p);
    }

    if (offset != raw.size()) return false;

    if (out_stats) {
        out_stats->post_count = hdr.record_count;
        out_stats->raw_bytes = raw.size();
        out_stats->compressed_bytes = sizeof(hdr) + packed.size();
        out_stats->checksum_crc32 = crc;
    }
    return true;
}

} // namespace bfsp
