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
    using SyncPeerCallback = std::function<void(const std::string& peer_ip, uint16_t peer_http_port)>;

    explicit LanGossip(uint16_t port = kDefaultPort);
    ~LanGossip();

    bool start(ReceiveCallback on_receive,
               uint16_t local_http_port = 8080,
               SyncPeerCallback on_sync_peer = nullptr);
    void stop();

    bool broadcast_post(const Post& post);
    bool broadcast_sync_request(uint16_t requester_http_port);

    static std::string serialize_packet(const Post& post);
    static bool parse_packet(const std::string& raw, Post& out_post);

private:
    bool send_raw_multicast(const std::string& payload);
    void listen_loop();

    uint16_t port_;
    uint16_t local_http_port_ = 8080;
    int recv_fd_ = -1;
    std::atomic<bool> running_{false};
    std::thread worker_;
    ReceiveCallback callback_;
    SyncPeerCallback sync_callback_;
};

} // namespace bfsp
