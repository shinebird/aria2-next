#pragma once

#include "core/RateLimiter.hpp"
#include "protocol/bt/native/PeerExchange.hpp"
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
            core::TokenBucket local_rate_{options_.upload_rate_};
            core::TokenBucket& rate_ = options_.task_upload_ ? *options_.task_upload_ : local_rate_;
            std::deque<boost::asio::steady_timer*> waiters_;
            std::uint64_t uploaded_{};
            const VerifiedPieces* verified_{};
            bool growing_{};
            PeerExchange* exchange_{};
            std::function<void()> notify_pex_{};
    };

    // A connection owns one read buffer. Disk and token waits never own the wire.
    // The connection writer alone sends controls and prepared blocks.
    class UploadQueue
    {
        public:
            static constexpr std::uint32_t capacity = 64;
            explicit UploadQueue(SeedSwarm& swarm);
            auto controlPending() const -> bool { return unchoked_ != interested_; }
            auto receive(MessageView message, const PeerWire& wire) -> bool;
            auto control() -> std::optional<MessageId>;
            auto pending() const -> bool { return current_ || !queue_.empty(); }
            auto ready() const -> bool { return current_.has_value(); }
            auto pacing() const -> bool { return pacing_; }
            void discard() noexcept;
            // Called only after the reader, writer and pending preparation have settled.
            void releaseBuffer() noexcept;
            auto hasPayload() const -> bool { return current_ && current_->range_.length_; }
            auto prepare() -> boost::cobalt::promise<void>;
            auto write(PeerWire& wire) -> boost::cobalt::promise<std::uint32_t>;

        private:
            struct Request
            {
                    BlockRequest range_;
                    bool metadata_; // A zero-length metadata reply is a reject.
            };
            auto enqueue(Request request) -> bool;
            void discardKind(bool metadata) noexcept;
            auto pace() -> boost::cobalt::promise<void>;
            SeedSwarm& swarm_;
            boost::asio::steady_timer wake_;
            std::deque<Request> queue_;
            std::optional<Request> current_;
            std::uint32_t served_{};
            bool reserved_{};
            std::unique_ptr<std::byte[]> bytes_;
            std::optional<std::uint32_t> cached_;
            bool interested_{}, unchoked_{}, pacing_{};
    };

    class SeedPeer
    {
        public:
            SeedPeer(SeedSwarm& swarm, std::unique_ptr<PeerWire> wire, const Handshake& hello,
                     const boost::asio::ip::tcp::endpoint& endpoint, std::size_t slot);
            Peer stats_{};
            void sample(std::chrono::steady_clock::time_point now);
            auto active() const noexcept -> bool { return !stopped_; }
            auto run() -> boost::cobalt::promise<void>;
            void stop() noexcept;
            void notifyPex() { wake_.cancel(); }

        private:
            using Clock = std::chrono::steady_clock;
            auto watch() -> boost::cobalt::promise<void>;
            auto read() -> boost::cobalt::promise<void>;
            auto write() -> boost::cobalt::promise<void>;
            void receive(MessageView message);

            SeedSwarm& swarm_;
            std::unique_ptr<PeerWire> wire_;
            std::uint64_t sent_{};
            Clock::time_point since_{Clock::now()};
            boost::asio::steady_timer wake_, timeout_;
            Clock::time_point deadline_;
            UploadQueue upload_;
            std::size_t slot_;
            bool stopped_{};
    };
} // namespace aria2_next::bt::native
