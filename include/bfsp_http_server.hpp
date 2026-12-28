// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "bfsp_post.hpp"
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>

namespace bfsp {

class HttpServer {
public:
    HttpServer(uint16_t port,
               std::filesystem::path bdb_path,
               std::filesystem::path web_root);

    bool run();

private:
    void handle_client(int client_fd);
    std::string build_feed_json();
    bool handle_new_post(const std::string& body, std::string& out_response_json);

    uint16_t port_;
    std::filesystem::path bdb_path_;
    std::filesystem::path web_root_;
    std::mutex store_mutex_;
    FeedStore store_;
};

} // namespace bfsp
