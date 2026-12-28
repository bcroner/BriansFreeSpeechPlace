// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace bfsp {

struct Post {
    std::string post_id;
    std::string author_pubkey;
    int64_t timestamp_utc;
    std::string reply_to_id;
    std::string content;
    std::string signature;
};

class FeedStore {
public:
    bool append_post(const Post& post);
    std::vector<Post> fetch_recent(std::size_t limit) const;
private:
    std::vector<Post> posts_;
};

} // namespace bfsp
