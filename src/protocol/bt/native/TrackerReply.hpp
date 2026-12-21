#pragma once

#include <chrono>
#include <string_view>
#include <vector>

#include <boost/asio/ip/tcp.hpp>

namespace aria2_next::bt::native
{
    struct TrackerReply
    {
            std::vector<boost::asio::ip::tcp::endpoint> peers_;
            std::chrono::seconds interval_{};
    };

    [[nodiscard]] auto decodeTrackerReply(std::string_view body) -> TrackerReply;
} // namespace aria2_next::bt::native
