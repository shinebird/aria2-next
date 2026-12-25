#pragma once

#include "protocol/bt/native/ContentTrackers.hpp"
#include "protocol/bt/native/PeerCrypto.hpp"
#include "protocol/bt/native/PeerPriority.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::core
{
    class TokenBucket;
}

namespace aria2_next::bt
{
    struct Status;
}

namespace aria2_next::bt::native
{
    class DhtAnnounce;
    class LpdSession;
    class SeedSource;
    class SeedListener;
    class VerifiedPieces;
    struct TrackerHandoff
    {
            std::unique_ptr<ContentTrackers> session_;
            std::uint64_t downloaded_{}, uploaded_{};
    };

    struct SeedOptions
    {
            std::string tracker_;
            bool pex_{};
            bool holepunch_{false};
            bool fast_ext_{false};
            bool tit_for_tat_{true};
            SeedChokingAlgorithm choking_algorithm_{SeedChokingAlgorithm::round_robin};
            bool anonymous_mode_{false};
            bool incoming_only_{};
            bool super_seeding_{};
            DhtAnnounce* dht_{};
            LpdSession* lpd_{};
            PeerId peer_id_{};
            boost::asio::ip::address_v4 address_ = boost::asio::ip::address_v4::loopback();
            bool ipv6_{};
            boost::asio::ip::address_v6 address6_ = boost::asio::ip::address_v6::loopback();
            std::uint16_t port_{}, last_port_{};
            // Empty falls back to the single [port_, last_port_] range.
            std::vector<std::pair<std::uint16_t, std::uint16_t>> port_ranges_{};
            bool enable_utp_{true};
            std::uint32_t max_peers_{4};
            Status* status_{};
            std::function<bool()> goal_reached_;
            std::uint64_t upload_rate_{};
            // Borrow the same task bucket across download and seeding.
            core::TokenBucket* task_upload_{};
            std::function<void(const ScrapeResult&)> scrape_updated_;
            std::chrono::milliseconds peer_timeout_{30000}, tracker_timeout_{5000};
            std::chrono::seconds tracker_interval_{};
            std::chrono::seconds keep_alive_interval_{120};
            std::string peer_agent_;
            TrackerTls tracker_tls_{};
            CryptoPolicy crypto_{};
    };

    // One torrent, one executor. The caller keeps the source alive until run drains.
    class SeedSession
    {
        public:
            SeedSession(const SeedSource& source, SeedOptions options);
            ~SeedSession();
            auto run() -> boost::cobalt::promise<std::uint64_t>;
            // SwarmDownload has drained all writes. Keep the verified map and
            // listener alive through the last peer and stopped announcement.
            auto runCommitted(SeedListener& listener, TrackerHandoff handoff,
                              const VerifiedPieces& verified)
                -> boost::cobalt::promise<std::uint64_t>;
            void sample(std::chrono::steady_clock::time_point now);
            void cancel() noexcept;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::bt::native
