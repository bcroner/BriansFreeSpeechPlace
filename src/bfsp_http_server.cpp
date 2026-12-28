// SPDX-License-Identifier: AGPL-3.0-or-later
#include "bfsp_http_server.hpp"
#include "bfsp_bdb_storage.hpp"
#include "bfsp_crypto.hpp"
#include <arpa/inet.h>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iostream>
#include <netinet/in.h>
#include <sstream>
#include <sys/socket.h>
#include <unistd.h>

namespace bfsp {

namespace {

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::string extract_json_string(const std::string& json, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    std::size_t pos = json.find(needle);
    if (pos == std::string::npos) return "";
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return "";
    pos = json.find('\"', pos + 1);
    if (pos == std::string::npos) return "";
    ++pos;

    std::string result;
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '\"') break;
        if (c == '\\' && pos < json.size()) {
            char esc = json[pos++];
            switch (esc) {
                case '\"': result.push_back('\"'); break;
                case '\\': result.push_back('\\'); break;
                case 'n': result.push_back('\n'); break;
                case 'r': result.push_back('\r'); break;
                case 't': result.push_back('\t'); break;
                default: result.push_back(esc); break;
            }
        } else {
            result.push_back(c);
        }
    }
    return result;
}

void send_http(int fd, int status, const std::string& status_text,
               const std::string& content_type, const std::string& body) {
    std::ostringstream oss;
    oss << "HTTP/1.1 " << status << " " << status_text << "\r\n"
        << "Content-Type: " << content_type << "\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Access-Control-Allow-Origin: *\r\n"
        << "Connection: close\r\n\r\n"
        << body;
    const std::string resp = oss.str();
    ::send(fd, resp.data(), resp.size(), 0);
}

} // namespace

HttpServer::HttpServer(uint16_t port,
                       std::filesystem::path bdb_path,
                       std::filesystem::path web_root,
                       uint16_t gossip_port)
    : port_(port),
      bdb_path_(std::move(bdb_path)),
      web_root_(std::move(web_root)),
      gossip_(gossip_port) {
    if (!BdbStorage::load_feed(bdb_path_, store_)) {
        const Ed25519Keypair genesis_kp = Crypto::generate_ed25519_keypair();
        const std::string genesis_content =
            "Welcome to BriansFreeSpeechPlace — Ed25519 signed, TCP snapshot synced & IGDC compressed.";
        const std::string msg = Crypto::canonical_post_message(
            genesis_kp.public_key_hex, "", genesis_content);
        const std::string sig = Crypto::sign_ed25519(genesis_kp.private_key_hex, msg);

        store_.append_post({
            "post_0001",
            genesis_kp.public_key_hex,
            1798472100,
            "",
            genesis_content,
            sig
        });
        BdbStorage::save_feed(bdb_path_, store_.fetch_recent(1000));
    }
}

std::size_t HttpServer::sync_from_peer(const std::string& peer_host, uint16_t peer_port) {
    int sock = ::socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return 0;

    timeval tv{};
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    ::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(peer_port);
    if (::inet_pton(AF_INET, peer_host.c_str(), &addr.sin_addr) != 1) {
        ::close(sock);
        return 0;
    }

    if (::connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(sock);
        return 0;
    }

    const std::string req =
        "GET /api/snapshot.bdb HTTP/1.1\r\nHost: " + peer_host + "\r\nConnection: close\r\n\r\n";
    ::send(sock, req.data(), req.size(), 0);

    std::string raw_resp;
    char buf[4096];
    ssize_t n = 0;
    while ((n = ::recv(sock, buf, sizeof(buf), 0)) > 0) {
        raw_resp.append(buf, static_cast<std::size_t>(n));
    }
    ::close(sock);

    const std::size_t body_pos = raw_resp.find("\r\n\r\n");
    if (body_pos == std::string::npos) return 0;
    const std::string bdb_bytes = raw_resp.substr(body_pos + 4);
    if (bdb_bytes.empty()) return 0;

    const std::filesystem::path tmp_snap =
        std::filesystem::temp_directory_path() / ("bfsp_snap_" + std::to_string(port_) + ".bdb");
    {
        std::ofstream ofs(tmp_snap, std::ios::binary | std::ios::trunc);
        ofs.write(bdb_bytes.data(), static_cast<std::streamsize>(bdb_bytes.size()));
    }

    FeedStore peer_store;
    const bool loaded = BdbStorage::load_feed(tmp_snap, peer_store);
    std::error_code ec;
    std::filesystem::remove(tmp_snap, ec);
    if (!loaded) return 0;

    std::size_t imported = 0;
    std::lock_guard<std::mutex> lock(store_mutex_);
    const auto existing = store_.fetch_recent(100000);
    for (const auto& candidate : peer_store.fetch_recent(100000)) {
        bool dup = false;
        for (const auto& cur : existing) {
            if (cur.signature == candidate.signature) { dup = true; break; }
        }
        if (dup) continue;

        const std::string msg = Crypto::canonical_post_message(
            candidate.author_pubkey, candidate.reply_to_id, candidate.content);
        if (!Crypto::verify_ed25519(candidate.author_pubkey, msg, candidate.signature)) {
            continue;
        }
        if (store_.append_post(candidate)) {
            ++imported;
        }
    }

    if (imported > 0) {
        BdbStorage::save_feed(bdb_path_, store_.fetch_recent(100000));
        std::cout << "[TCP Snapshot Sync] Imported " << imported
                  << " verified posts from " << peer_host << ":" << peer_port << "\n";
    }
    return imported;
}

void HttpServer::on_gossip_post(const Post& post) {
    std::lock_guard<std::mutex> lock(store_mutex_);
    const auto existing = store_.fetch_recent(100000);
    for (const auto& p : existing) {
        if (p.signature == post.signature) return;
    }
    if (store_.append_post(post)) {
        BdbStorage::save_feed(bdb_path_, store_.fetch_recent(100000));
        std::cout << "[LAN Gossip] Replicated verified post " << post.post_id << "\n";
    }
}

std::string HttpServer::build_feed_json() {
    std::lock_guard<std::mutex> lock(store_mutex_);
    const auto posts = store_.fetch_recent(250);
    std::ostringstream oss;
    oss << "{\"channel\":\"bfsp://feed\",\"gossip\":\"239.255.9.15\",\"count\":" << posts.size() << ",\"posts\":[";
    for (std::size_t i = 0; i < posts.size(); ++i) {
        const auto& p = posts[posts.size() - 1 - i];
        std::size_t replies = 0;
        for (const auto& candidate : posts) {
            if (candidate.reply_to_id == p.post_id) ++replies;
        }
        if (i > 0) oss << ",";
        oss << "{"
            << "\"post_id\":\"" << json_escape(p.post_id) << "\","
            << "\"author_pubkey\":\"" << json_escape(p.author_pubkey) << "\","
            << "\"timestamp_utc\":" << p.timestamp_utc << ","
            << "\"reply_to_id\":\"" << json_escape(p.reply_to_id) << "\","
            << "\"reply_count\":" << replies << ","
            << "\"content\":\"" << json_escape(p.content) << "\","
            << "\"signature\":\"" << json_escape(p.signature) << "\""
            << "}";
    }
    oss << "]}";
    return oss.str();
}

bool HttpServer::handle_new_post(const std::string& body, std::string& out_response_json) {
    const std::string author = extract_json_string(body, "author_pubkey");
    const std::string content = extract_json_string(body, "content");
    const std::string reply_to = extract_json_string(body, "reply_to_id");
    const std::string sig = extract_json_string(body, "signature");

    if (author.empty() || content.empty() || sig.empty()) {
        out_response_json = "{\"ok\":false,\"error\":\"missing_fields\"}";
        return false;
    }

    const std::string msg = Crypto::canonical_post_message(author, reply_to, content);
    if (!Crypto::verify_ed25519(author, msg, sig)) {
        out_response_json = "{\"ok\":false,\"error\":\"invalid_ed25519_signature\"}";
        return false;
    }

    const auto now = std::chrono::system_clock::now();
    const int64_t ts = std::chrono::duration_cast<std::chrono::seconds>(
        now.time_since_epoch()).count();

    Post post{};
    BdbStorageStats stats{};
    {
        std::lock_guard<std::mutex> lock(store_mutex_);
        const std::size_t next_idx = store_.fetch_recent(100000).size() + 1;
        char id_buf[32];
        std::snprintf(id_buf, sizeof(id_buf), "post_%04zu", next_idx);

        post = Post{id_buf, author, ts, reply_to, content, sig};
        if (!store_.append_post(post)) return false;
        if (!BdbStorage::save_feed(bdb_path_, store_.fetch_recent(100000), &stats)) {
            return false;
        }
    }

    gossip_.broadcast_post(post);

    std::ostringstream oss;
    oss << "{\"ok\":true,\"verified\":true,\"gossiped\":true,\"post_id\":\"" << post.post_id << "\","
        << "\"raw_bytes\":" << stats.raw_bytes << ","
        << "\"compressed_bytes\":" << stats.compressed_bytes << "}";
    out_response_json = oss.str();
    return true;
}

void HttpServer::handle_client(int client_fd) {
    std::string req;
    char buf[4096];
    ssize_t n = 0;
    while ((n = ::recv(client_fd, buf, sizeof(buf), 0)) > 0) {
        req.append(buf, static_cast<std::size_t>(n));
        if (req.find("\r\n\r\n") != std::string::npos) break;
    }
    if (req.empty()) {
        ::close(client_fd);
        return;
    }

    const std::size_t hdr_end = req.find("\r\n\r\n");
    const std::string headers = req.substr(0, hdr_end);
    std::string body = (hdr_end != std::string::npos) ? req.substr(hdr_end + 4) : "";

    std::size_t cl_pos = headers.find("Content-Length:");
    if (cl_pos == std::string::npos) cl_pos = headers.find("content-length:");
    if (cl_pos != std::string::npos) {
        const std::size_t val_start = cl_pos + 15;
        const std::size_t line_end = headers.find("\r\n", val_start);
        const std::size_t target_len = static_cast<std::size_t>(
            std::strtoull(headers.substr(val_start, line_end - val_start).c_str(), nullptr, 10));
        while (body.size() < target_len && (n = ::recv(client_fd, buf, sizeof(buf), 0)) > 0) {
            body.append(buf, static_cast<std::size_t>(n));
        }
    }

    std::istringstream line_ss(headers);
    std::string method, path;
    line_ss >> method >> path;

    if (method == "GET" && (path == "/" || path == "/index.html")) {
        std::ifstream ifs(web_root_ / "index.html", std::ios::binary);
        if (!ifs) {
            send_http(client_fd, 404, "Not Found", "text/plain", "Missing web/index.html");
        } else {
            std::ostringstream html;
            html << ifs.rdbuf();
            send_http(client_fd, 200, "OK", "text/html; charset=utf-8", html.str());
        }
    } else if (method == "GET" && path == "/api/feed") {
        send_http(client_fd, 200, "OK", "application/json", build_feed_json());
    } else if (method == "GET" && path == "/api/snapshot.bdb") {
        std::lock_guard<std::mutex> lock(store_mutex_);
        std::ifstream ifs(bdb_path_, std::ios::binary);
        if (!ifs) {
            send_http(client_fd, 404, "Not Found", "text/plain", "No snapshot");
        } else {
            std::ostringstream bin;
            bin << ifs.rdbuf();
            send_http(client_fd, 200, "OK", "application/octet-stream", bin.str());
        }
    } else if (method == "POST" && path == "/api/post") {
        std::string resp_json;
        if (handle_new_post(body, resp_json)) {
            send_http(client_fd, 201, "Created", "application/json", resp_json);
        } else {
            send_http(client_fd, 401, "Unauthorized", "application/json", resp_json);
        }
    } else {
        send_http(client_fd, 404, "Not Found", "application/json", "{\"error\":\"not_found\"}");
    }

    ::close(client_fd);
}

bool HttpServer::run() {
    gossip_.start(
        [this](const Post& post) { on_gossip_post(post); },
        port_,
        [this](const std::string& peer_ip, uint16_t peer_port) {
            std::thread([this, peer_ip, peer_port]() {
                sync_from_peer(peer_ip, peer_port);
            }).detach();
        });

    int server_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) return false;

    int opt = 1;
    ::setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port_);

    if (::bind(server_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(server_fd);
        return false;
    }
    if (::listen(server_fd, 32) < 0) {
        ::close(server_fd);
        return false;
    }

    // Broadcast startup sync beacon to pull historical .bdb snapshots from LAN peers
    gossip_.broadcast_sync_request(port_);

    std::cout << "BriansFreeSpeechPlace node live at http://127.0.0.1:" << port_ << "\n"
              << "  Feed API (bfsp://feed): http://127.0.0.1:" << port_ << "/api/feed\n"
              << "  Snapshot (.bdb TCP):    http://127.0.0.1:" << port_ << "/api/snapshot.bdb\n"
              << "  LAN Gossip Multicast:   " << LanGossip::kMulticastGroup << ":" << LanGossip::kDefaultPort << "\n"
              << "  Archive:                " << bdb_path_ << " (Ed25519 verified)\n";

    while (true) {
        int client_fd = ::accept(server_fd, nullptr, nullptr);
        if (client_fd >= 0) {
            handle_client(client_fd);
        }
    }
    ::close(server_fd);
    return true;
}

} // namespace bfsp
