#pragma once

#include "core/RateLimiter.hpp"
#include "protocol/bt/native/HolePunch.hpp"
#include "protocol/bt/native/PeerExchange.hpp"
#include "protocol/bt/native/PeerPriority.hpp"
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
#include <span>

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
            std::optional<InfoHash> alias_{};
            PeerExchange* exchange_{};
            std::function<void()> notify_pex_{};
            HolePunchState* holepunch_{};
            std::function<void(std::size_t, std::span<const std::byte>)> relay_holepunch_{};
            SuperSeeder* super_seeder_{};
            std::function<void(std::size_t)> notify_super_{};
    };

    // A connection owns one read buffer. Disk and token waits never own the wire.
    // The connection writer alone sends controls and prepared blocks.
    class UploadQueue
    {
        public:
            static constexpr std::uint32_t capacity = 64;
            static constexpr std::uint32_t hard_capacity = 256;
            explicit UploadQueue(SeedSwarm& swarm);
            auto controlPending() const -> bool
            {
                const bool target = interested_ && allow_unchoke_;
                return unchoked_ != target;
            }
            auto chokePending() const -> bool
            {
                return unchoked_ && !(interested_ && allow_unchoke_);
            }
            void setAllowUnchoke(bool allow) noexcept { allow_unchoke_ = allow; }
            void setAllowedFast(std::vector<std::uint32_t> pieces) noexcept
            {
                allowed_fast_ = std::move(pieces);
            }
            void recordWatermarkSample(std::uint64_t rate_bps, std::int64_t rtt_ms) noexcept;
            [[nodiscard]] auto effectiveCapacity() const noexcept -> std::uint32_t;
            [[nodiscard]] auto interested() const noexcept -> bool { return interested_; }
            auto receive(MessageView message, const PeerWire& wire) -> bool;
            auto control() -> std::optional<MessageId>;
            auto pending() const -> bool { return current_ || !queue_.empty(); }
            auto ready() const -> bool { return current_.has_value(); }
            auto pacing() const -> bool { return pacing_; }
            void discard() noexcept;
            // Called only after the reader, writer and pending preparation have settled.
            void releaseBuffer() noexcept;
            auto hasPayload() const -> bool
            {
                return current_ && current_->kind_ != Kind::reject && current_->range_.length_;
            }
            auto proofFailure() const noexcept -> std::exception_ptr;
            auto prepare() -> boost::cobalt::promise<void>;
            auto write(PeerWire& wire) -> boost::cobalt::promise<std::uint32_t>;

        private:
            enum class Kind : std::uint8_t
            {
                piece,
                metadata,
                hashes,
                reject
            };
            struct Request
            {
                    BlockRequest range_;
                    Kind kind_;
            };
            // Keep the common request entry small. Only v2 connections asking
            // for proofs need the 48-byte descriptors and the reply scratch.
            struct Hashes
            {
                    V2HashResponder responder_;
                    std::deque<HashRequest> requests_;
            };
            auto enqueue(Request request) -> bool;
            void cancelPieces(bool reject, const BlockRequest* range = nullptr) noexcept;
            auto pieceBuffer() -> std::span<std::byte>;
            auto pace(std::uint32_t n) -> boost::cobalt::promise<void>;
            SeedSwarm& swarm_;
            boost::asio::steady_timer wake_;
            std::deque<Request> queue_;
            std::optional<Request> current_;
            std::uint32_t served_{};
            bool reserved_{}, sending_{};
            std::unique_ptr<Hashes> hashes_;
            std::unique_ptr<std::byte[]> bytes_;
            std::shared_ptr<const SeedSource::PieceBytes> shared_piece_;
            std::optional<std::uint32_t> cached_;
            std::vector<std::uint32_t> allowed_fast_;
            std::uint64_t last_rate_bps_{};
            std::int64_t write_rtt_ms_{};
            bool has_watermark_sample_{false};
            bool interested_{}, unchoked_{}, allow_unchoke_{true}, holds_global_unchoke_{false},
                pacing_{};
    };

    class SeedPeer
    {
        public:
            SeedPeer(SeedSwarm& swarm, std::unique_ptr<PeerWire> wire, const Handshake& hello,
                     const boost::asio::ip::tcp::endpoint& endpoint, std::size_t slot);
            Peer stats_{};
            void sample(std::chrono::steady_clock::time_point now);
            auto active() const noexcept -> bool { return !stopped_; }
            auto idleForUpload() const noexcept -> bool
            {
                return !upload_.pending() && !upload_.pacing();
            }
            auto run() -> boost::cobalt::promise<void>;
            void stop() noexcept;
            void notifyPex() { wake_.cancel(); }
            [[nodiscard]] auto endpoint() const noexcept -> const boost::asio::ip::tcp::endpoint&
            {
                return endpoint_;
            }
            [[nodiscard]] auto supportsHolePunch() const noexcept -> bool
            {
                return wire_ && wire_->remoteHolePunchId() != 0U;
            }
            void queueHolePunch(std::string packet)
            {
                if (!stopped_ && holepunch_out_.size() < HolePunchState::max_outbound_queue)
                {
                    holepunch_out_.push_back(std::move(packet));
                    wake_.cancel();
                }
            }
            [[nodiscard]] auto interested() const noexcept -> bool { return upload_.interested(); }
            void setAllowUnchoke(bool allow) noexcept
            {
                const bool before = upload_.controlPending();
                upload_.setAllowUnchoke(allow);
                if (!before && upload_.controlPending())
                    wake_.cancel();
            }
            void queueSuperHave(std::uint32_t piece)
            {
                pending_haves_.push_back(piece);
                wake_.cancel();
            }

        private:
            using Clock = std::chrono::steady_clock;
            auto watch() -> boost::cobalt::promise<void>;
            auto read() -> boost::cobalt::promise<void>;
            auto write() -> boost::cobalt::promise<void>;
            void receive(MessageView message);

            SeedSwarm& swarm_;
            std::unique_ptr<PeerWire> wire_;
            Handshake hello_;
            boost::asio::ip::tcp::endpoint endpoint_;
            std::uint64_t sent_{};
            Clock::time_point since_{Clock::now()};
            Clock::time_point last_sent_{Clock::now()};
            boost::asio::steady_timer wake_, timeout_;
            Clock::time_point deadline_;
            UploadQueue upload_;
            std::deque<std::string> holepunch_out_;
            std::deque<std::uint32_t> pending_allowed_fast_;
            std::deque<std::uint32_t> pending_haves_;
            std::size_t slot_;
            bool stopped_{};
    };
} // namespace aria2_next::bt::native
