#pragma once

#include "protocol/bt/native/PeerProtocol.hpp"
#include "protocol/bt/native/TrackerReply.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    // A single HTTP announce URL. Calls are serialized on the task executor.
    class HttpTracker
    {
        public:
            HttpTracker(std::string_view url, const InfoHash& hash, const PeerId& id,
                        std::uint16_t port);
            ~HttpTracker();
            HttpTracker(const HttpTracker&) = delete;
            auto operator=(const HttpTracker&) -> HttpTracker& = delete;

            auto announce(std::string_view event, std::uint64_t downloaded, std::uint64_t left,
                          std::chrono::milliseconds timeout, std::uint64_t uploaded = 0)
                -> boost::cobalt::promise<TrackerReply>;
            void cancel() noexcept;

        private:
            struct Exchange;
            std::string host_, service_, authority_, target_;
            std::unique_ptr<Exchange> active_;
    };
} // namespace aria2_next::bt::native
