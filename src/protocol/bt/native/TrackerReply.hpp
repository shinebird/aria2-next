#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <span>
#include <string>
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

    struct ScrapeResult
    {
            std::uint32_t complete_{};
            std::uint32_t incomplete_{};
            std::uint32_t downloaded_{};
            bool valid_{false};
    };

    struct TrackerHost
    {
            std::string name_;
            std::vector<std::uint16_t> ports_;
    };

    // Compact, dictionary and resolved addresses share the same limits and ordering.
    class TrackerPeers
    {
        public:
            void add(boost::asio::ip::address address, std::uint16_t port);
            [[nodiscard]] auto finish(std::int64_t wait) const -> TrackerReply;

        private:
            using Endpoint = boost::asio::ip::tcp::endpoint;
            std::set<Endpoint> seen_;
            std::vector<Endpoint> v4_, v6_;
    };

    [[nodiscard]] auto decodeUdpPeers(std::string_view compact, bool ipv6, std::uint32_t interval)
        -> TrackerReply;
    // Collect DNS fallbacks only when the caller needs peers and there are no numeric addresses.
    [[nodiscard]] auto decodeTrackerReply(std::string_view body,
                                          std::vector<TrackerHost>* hosts = nullptr)
        -> TrackerReply;

    // BEP 48: derive scrape URL only when the final path segment starts with "announce".
    [[nodiscard]] auto deriveScrapeUrl(std::string_view announce_url) -> std::optional<std::string>;
    [[nodiscard]] auto decodeScrapeReply(std::string_view body,
                                         std::span<const std::byte, 20> info_hash) -> ScrapeResult;
    [[nodiscard]] auto decodeUdpScrapeReply(std::span<const unsigned char> packet,
                                            std::uint32_t expected_tx) -> ScrapeResult;
} // namespace aria2_next::bt::native
