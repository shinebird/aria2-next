#pragma once

#include "core/RateLimiter.hpp"
#include "protocol/bt/native/PeerCrypto.hpp"
#include "protocol/bt/native/PeerWire.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::net
{
    class SamClient;
    class UtpContext;
} // namespace aria2_next::net

namespace aria2_next::pal
{
    struct SocketPressureSnapshot;
}

namespace aria2_next::bt::native
{
    class IpFilter;
    struct SeedOptions;

    enum class SeedPressure : std::uint8_t
    {
        normal,
        soft,
        critical,
    };

    struct SeedPressureThresholds
    {
            std::uint64_t max_time_wait_{12000};
            std::uint64_t max_nonpaged_mib_{0};
            std::uint64_t max_tcp_fail_rate_{0};
            std::uint64_t min_avail_mem_mib_{0};
    };

    class SeedPressureMonitor
    {
        public:
            using Clock = std::chrono::steady_clock;

            [[nodiscard]] auto state(Clock::time_point now = Clock::now()) const noexcept
                -> SeedPressure;
            [[nodiscard]] auto reason(Clock::time_point now = Clock::now()) const noexcept
                -> std::string_view;
            auto update(const pal::SocketPressureSnapshot& snapshot,
                        const SeedPressureThresholds& thresholds, Clock::time_point now) noexcept
                -> bool;
            auto notifyNoBufs(Clock::time_point now,
                              std::chrono::seconds cooldown = std::chrono::seconds{30}) noexcept
                -> bool;
            auto reset() noexcept -> bool;

        private:
            struct FailSample
            {
                    Clock::time_point at_;
                    std::uint64_t delta_{};
            };

            SeedPressure state_{SeedPressure::normal};
            std::string_view reason_{"none"};
            Clock::time_point nobufs_until_{};
            bool has_prev_fails_{false};
            std::uint64_t prev_attempt_fails_{};
            std::deque<FailSample> fail_samples_;
    };

    struct UploadBudget
    {
            core::TokenBucket rate_;
            std::deque<boost::asio::steady_timer*> waiters_;
            // One connection may never request file data. Track the sum of peer
            // piece sizes separately from the buffers actually reserved for uploads.
            std::size_t connections_{}, capacity_{}, bytes_{};
            std::size_t max_global_unchoked_{16}, active_unchoked_{};
            bool blocked_{};
            SeedPressureMonitor pressure_;

            void setRate(std::uint64_t rate, bool blocked = false);
            auto acquire(std::size_t size) -> bool;
            void release(std::size_t size) noexcept;
            auto reservePiece(std::size_t size) -> bool;
            void releasePiece(std::size_t size) noexcept;
            [[nodiscard]] auto tryAcquireUnchoke() noexcept -> bool;
            void releaseUnchoke() noexcept;
            [[nodiscard]] static auto adaptiveSendWatermark(std::uint64_t rate_bps,
                                                            std::chrono::milliseconds rtt) noexcept
                -> std::size_t;
            [[nodiscard]] auto seedPressure(std::chrono::steady_clock::time_point now =
                                                std::chrono::steady_clock::now()) const noexcept
                -> SeedPressure
            {
                return pressure_.state(now);
            }
            void notifyNoBufs(std::chrono::steady_clock::time_point now,
                              std::chrono::seconds cooldown = std::chrono::seconds{30}) noexcept
            {
                static_cast<void>(pressure_.notifyNoBufs(now, cooldown));
            }
    };

    // All sockets, routes and upload reservations belong to the engine executor.
    class SeedListener
    {
        public:
            using Accept = std::function<void(std::unique_ptr<PeerWire>, const Handshake&,
                                              const boost::asio::ip::tcp::endpoint&)>;
            void observePort(std::function<void(std::uint16_t)> callback);
            SeedListener();
            ~SeedListener();
            auto port() const noexcept -> std::uint16_t;
            [[nodiscard]] auto utpContext() const noexcept -> net::UtpContext*;
            // Each successful open must be paired with close, including failed downloads.
            auto open(const SeedOptions& options, bool required = true) -> std::uint16_t;
            auto close(bool required = true) -> boost::cobalt::promise<void>;
            // Release an optional listen port to libtorrent without dropping live peers.
            auto yieldPort() -> bool;
            void attach(const InfoHash& hash, Accept accept, std::function<bool()> available,
                        std::function<void(std::exception_ptr)> fail,
                        std::function<void()> released = {}, CryptoPolicy crypto = {});
            void detach(const InfoHash& hash) noexcept;
            // A hybrid transfer publishes both identities in one executor turn.
            void attachSeed(const InfoHash& hash, const std::optional<InfoHash>& alias,
                            Accept accept, std::function<bool()> available,
                            std::function<void(std::exception_ptr)> fail,
                            std::function<void()> released = {}, CryptoPolicy crypto = {});
            void detachSeed(const InfoHash& hash, const std::optional<InfoHash>& alias) noexcept;
            void attachSamAcceptor(net::SamClient& sam);
            [[nodiscard]] auto hasSamAcceptor() const noexcept -> bool;
            void setIpFilter(const IpFilter* filter) noexcept;
            UploadBudget uploads_;

        private:
            struct Impl;
            const IpFilter* ip_filter_{};
            std::function<void(std::uint16_t)> observer_;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::bt::native
