// SPDX-License-Identifier: AGPL-3.0-or-later
#include "bfsp_post.hpp"
#include <algorithm>

namespace bfsp {

bool FeedStore::append_post(const Post& post) {
    if (post.post_id.empty() || post.author_pubkey.empty() || post.content.empty()) {
        return false;
    }
    posts_.push_back(post);
    return true;
}

std::vector<Post> FeedStore::fetch_recent(std::size_t limit) const {
    if (posts_.empty() || limit == 0) {
        return {};
    }
    const std::size_t count = std::min(limit, posts_.size());
    return std::vector<Post>(posts_.end() - static_cast<std::ptrdiff_t>(count), posts_.end());
}

} // namespace bfsp
