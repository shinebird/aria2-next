#pragma once

#include "core/RateLimiter.hpp"
#include "protocol/bt/native/SeedListener.hpp"
#include "protocol/bt/native/SeedSession.hpp"
#include "protocol/bt/native/SeedSource.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    struct SeedSwarm
    {
            const SeedSource& source_;
            const SeedOptions& options_;
            std::function<void(std::exception_ptr)> fail_;
            std::function<void()> changed_;
            UploadBudget* budget_{};
            core::TokenBucket rate_{options_.upload_rate_};
            std::deque<boost::asio::steady_timer*> waiters_;
            std::vector<std::byte> bits_;
            std::uint64_t uploaded_{};
    };

    class SeedPeer
    {
        public:
            SeedPeer(SeedSwarm& swarm, std::unique_ptr<PeerWire> wire, const Handshake& hello,
                     const boost::asio::ip::tcp::endpoint& endpoint);
            Peer stats_{};
            void sample(std::chrono::steady_clock::time_point now);
            auto active() const noexcept -> bool { return !stopped_; }
            auto run() -> boost::cobalt::promise<void>;
            void stop() noexcept;

        private:
            using Clock = std::chrono::steady_clock;
            auto watch() -> boost::cobalt::promise<void>;
            auto read() -> boost::cobalt::promise<void>;
            auto write() -> boost::cobalt::promise<void>;
            auto pace() -> boost::cobalt::promise<void>;
            void receive(MessageView message);
            void discard() noexcept;

            SeedSwarm& swarm_;
            std::unique_ptr<PeerWire> wire_;
            std::uint64_t sent_{};
            Clock::time_point since_{Clock::now()};
            boost::asio::steady_timer wake_, timeout_;
            Clock::time_point deadline_;
            std::deque<BlockRequest> queue_;
            std::optional<BlockRequest> current_;
            bool interested_{}, unchoked_{}, pacing_{}, stopped_{};
    };
} // namespace aria2_next::bt::native
