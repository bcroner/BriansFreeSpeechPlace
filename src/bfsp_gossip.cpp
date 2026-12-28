// SPDX-License-Identifier: AGPL-3.0-or-later
#include "bfsp_gossip.hpp"
#include "bfsp_crypto.hpp"
#include <arpa/inet.h>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <sstream>
#include <sys/socket.h>
#include <unistd.h>

namespace bfsp {

namespace {

std::string hex_encode_str(const std::string& s) {
    return Crypto::to_hex(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

bool hex_decode_str(const std::string& hex, std::string& out) {
    std::vector<uint8_t> bytes;
    if (!Crypto::from_hex(hex, bytes)) return false;
    out.assign(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    return true;
}

} // namespace

LanGossip::LanGossip(uint16_t port) : port_(port) {}

LanGossip::~LanGossip() {
    stop();
}

std::string LanGossip::serialize_packet(const Post& post) {
    std::ostringstream oss;
    oss << "BFSP1|"
        << hex_encode_str(post.post_id) << "|"
        << post.author_pubkey << "|"
        << post.timestamp_utc << "|"
        << hex_encode_str(post.reply_to_id) << "|"
        << hex_encode_str(post.content) << "|"
        << post.signature;
    return oss.str();
}

bool LanGossip::parse_packet(const std::string& raw, Post& out_post) {
    std::vector<std::string> parts;
    std::size_t start = 0;
    while (true) {
        std::size_t bar = raw.find('|', start);
        if (bar == std::string::npos) {
            parts.push_back(raw.substr(start));
            break;
        }
        parts.push_back(raw.substr(start, bar - start));
        start = bar + 1;
    }

    if (parts.size() != 7 || parts[0] != "BFSP1") return false;

    Post p;
    if (!hex_decode_str(parts[1], p.post_id)) return false;
    p.author_pubkey = parts[2];
    p.timestamp_utc = std::strtoll(parts[3].c_str(), nullptr, 10);
    if (!hex_decode_str(parts[4], p.reply_to_id)) return false;
    if (!hex_decode_str(parts[5], p.content)) return false;
    p.signature = parts[6];

    const std::string msg = Crypto::canonical_post_message(p.author_pubkey, p.reply_to_id, p.content);
    if (!Crypto::verify_ed25519(p.author_pubkey, msg, p.signature)) {
        return false;
    }

    out_post = std::move(p);
    return true;
}

bool LanGossip::send_raw_multicast(const std::string& payload) {
    if (payload.size() > 60000) return false;

    int sock = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return false;

    unsigned char ttl = 1;
    ::setsockopt(sock, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port_);
    ::inet_pton(AF_INET, kMulticastGroup, &dst.sin_addr);

    const ssize_t sent = ::sendto(sock, payload.data(), payload.size(), 0,
                                  reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
    ::close(sock);
    return sent == static_cast<ssize_t>(payload.size());
}

bool LanGossip::broadcast_post(const Post& post) {
    return send_raw_multicast(serialize_packet(post));
}

bool LanGossip::broadcast_sync_request(uint16_t requester_http_port) {
    return send_raw_multicast("BFSP_SYNC_REQ|" + std::to_string(requester_http_port));
}

bool LanGossip::start(ReceiveCallback on_receive,
                      uint16_t local_http_port,
                      SyncPeerCallback on_sync_peer) {
    if (running_.load()) return true;
    callback_ = std::move(on_receive);
    local_http_port_ = local_http_port;
    sync_callback_ = std::move(on_sync_peer);

    recv_fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (recv_fd_ < 0) return false;

    int reuse = 1;
    ::setsockopt(recv_fd_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#ifdef SO_REUSEPORT
    ::setsockopt(recv_fd_, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse));
#endif

    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 250000;
    ::setsockopt(recv_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    bind_addr.sin_port = htons(port_);

    if (::bind(recv_fd_, reinterpret_cast<sockaddr*>(&bind_addr), sizeof(bind_addr)) < 0) {
        ::close(recv_fd_);
        recv_fd_ = -1;
        return false;
    }

    ip_mreq mreq{};
    ::inet_pton(AF_INET, kMulticastGroup, &mreq.imr_multiaddr);
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    ::setsockopt(recv_fd_, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));

    running_.store(true);
    worker_ = std::thread(&LanGossip::listen_loop, this);
    return true;
}

void LanGossip::stop() {
    if (!running_.exchange(false)) return;
    if (recv_fd_ >= 0) {
        ::close(recv_fd_);
        recv_fd_ = -1;
    }
    if (worker_.joinable()) {
        worker_.join();
    }
}

void LanGossip::listen_loop() {
    char buf[65535];
    while (running_.load()) {
        sockaddr_in sender{};
        socklen_t sender_len = sizeof(sender);
        ssize_t n = ::recvfrom(recv_fd_, buf, sizeof(buf), 0,
                               reinterpret_cast<sockaddr*>(&sender), &sender_len);
        if (n <= 0) continue;

        std::string pkt(buf, static_cast<std::size_t>(n));
        char ip_buf[INET_ADDRSTRLEN]{};
        ::inet_ntop(AF_INET, &sender.sin_addr, ip_buf, sizeof(ip_buf));
        const std::string sender_ip = ip_buf;

        if (pkt.rfind("BFSP_SYNC_REQ|", 0) == 0) {
            uint16_t req_port = static_cast<uint16_t>(std::atoi(pkt.substr(14).c_str()));
            if (req_port != local_http_port_) {
                send_raw_multicast("BFSP_SYNC_ACK|" + std::to_string(local_http_port_));
            }
            continue;
        }

        if (pkt.rfind("BFSP_SYNC_ACK|", 0) == 0) {
            uint16_t peer_port = static_cast<uint16_t>(std::atoi(pkt.substr(14).c_str()));
            if (peer_port != 0 && peer_port != local_http_port_ && sync_callback_) {
                sync_callback_(sender_ip, peer_port);
            }
            continue;
        }

        Post incoming;
        if (parse_packet(pkt, incoming)) {
            if (callback_) callback_(incoming);
        }
    }
}

} // namespace bfsp
