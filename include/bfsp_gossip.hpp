// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "bfsp_post.hpp"
#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>

namespace bfsp {

class LanGossip {
public:
    static constexpr const char* kMulticastGroup = "239.255.9.15";
    static constexpr uint16_t kDefaultPort = 9150;

    using ReceiveCallback = std::function<void(const Post&)>;

    explicit LanGossip(uint16_t port = kDefaultPort);
    ~LanGossip();

    bool start(ReceiveCallback on_receive);
    void stop();

    bool broadcast_post(const Post& post);

    static std::string serialize_packet(const Post& post);
    static bool parse_packet(const std::string& raw, Post& out_post);

private:
    void listen_loop();

    uint16_t port_;
    int recv_fd_ = -1;
    std::atomic<bool> running_{false};
    std::thread worker_;
    ReceiveCallback callback_;
};

} // namespace bfsp
