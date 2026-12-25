#pragma once

#include "protocol/bt/native/BtHttpConnection.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"
#include "protocol/bt/native/TrackerReply.hpp"

#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    using TrackerTls = BtHttpTls;

    // A single HTTP or HTTPS announce URL. Calls are serialized on the task executor.
    class HttpTracker
    {
        public:
            HttpTracker(std::string_view url, const InfoHash& hash, const PeerId& id,
                        std::uint16_t port, TrackerTls tls = {});
            [[nodiscard]] auto https() const -> bool { return connection_.https(); }
            HttpTracker(const HttpTracker&) = delete;
            auto operator=(const HttpTracker&) -> HttpTracker& = delete;

            auto announce(std::string_view event, std::uint64_t downloaded, std::uint64_t left,
                          std::chrono::milliseconds timeout, std::uint64_t uploaded = 0)
                -> boost::cobalt::promise<TrackerReply>;
            auto scrape(std::chrono::milliseconds timeout) -> boost::cobalt::promise<ScrapeResult>;
            void cancel() noexcept;

        private:
            auto request(std::string_view target, bool discover)
                -> boost::cobalt::promise<TrackerReply>;
            BtHttpConnection connection_;
            std::string target_;
            InfoHash info_hash_{};
            std::string scrape_url_;
            TrackerTls tls_{};
            bool tls_disable_ipv6_{};
    };
} // namespace aria2_next::bt::native
