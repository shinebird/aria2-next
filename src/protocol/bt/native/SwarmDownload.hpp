#pragma once

#include "core/BlockingPool.hpp"
#include "core/RateLimiter.hpp"
#include "protocol/bt/native/PeerCrypto.hpp"
#include "protocol/bt/native/TrackerSession.hpp"
#include "protocol/bt/native/V1Payload.hpp"
#include "storage/DiskAdaptor.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include <boost/asio/ip/tcp.hpp>
#include <boost/cobalt/promise.hpp>

#include <proxy/proxy.h>

namespace aria2_next::net
{
    class SamClient;
    class UtpContext;
} // namespace aria2_next::net

namespace aria2_next::bt::native
{
    class IpFilter;
    struct BudgetUsage
    {
            std::uint32_t tasks_{}, peers_{}, requests_{};
            std::uint64_t piece_bytes_{};
            bool operator==(const BudgetUsage&) const = default;
    };

    // One executor owns a budget and its transfers. Use separate reserved shares
    // to prevent a stalled task from exhausting another task's request window.
    class SessionBudget
    {
        public:
            explicit SessionBudget(BudgetUsage limits = {4, 256, 2048, 256ULL * 1024 * 1024});
            ~SessionBudget();
            [[nodiscard]] auto used() const -> BudgetUsage;
            [[nodiscard]] auto peak() const -> BudgetUsage;

        private:
            friend class BudgetSlot;
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };

    struct SwarmPeer
    {
            std::string address_;
            PeerId id_{};
            std::uint16_t port_{};
            bool choked_{true}, seed_{};
            // Connection lifetime, independent of the scheduler slot and verified file progress.
            std::uint64_t received_{}, uploaded_{};
            bool incoming_{}, am_choking_{true};
    };
    class SeedSource;
    class VerifiedPieces;
    struct TrackerHandoff;
    class SeedListener;
    struct SeedOptions;
    struct SwarmUpload
    {
            const SeedSource& source_;
            SeedListener& listener_;
            const SeedOptions& options_;
            bool listening_;
    };
    struct SwarmOptions
    {
            std::vector<TrackerUrl> trackers_;
            // Explicit peers (e.g. magnet x.pe=) tried before/alongside dynamic discovery.
            std::vector<boost::asio::ip::tcp::endpoint> initial_peers_;
            // BEP 19 addresses and original paths are borrowed until the transfer settles.
            std::span<const std::string> web_seeds_, web_paths_;
            // BEP 17 httpseeds endpoints (used after BEP 19 mirrors or standalone).
            std::span<const std::string> http_seeds_;
            std::string web_name_;
            TrackerTls tracker_tls_;
            CryptoPolicy crypto_{};
            PeerId peer_id_{};
            std::uint16_t announce_port_{};
            std::chrono::milliseconds tracker_timeout_{5000}, peer_timeout_{10000},
                retry_delay_{250};
            std::chrono::seconds tracker_interval_{};
            std::chrono::seconds keep_alive_interval_{120};
            std::uint64_t request_peer_speed_limit_{50U * 1024U};
            std::string peer_agent_;
            std::uint32_t max_discoveries_{3}, max_peers_{4};
            bool check_only_{}, skip_verify_{};
            bool enable_peer_priority_{true}, enable_smart_ban_{true};
            bool enable_holepunch_{false}, anonymous_mode_{false};
            bool enable_fast_ext_{false}, enable_tit_for_tat_{true}, sequential_{false};
            bool enable_endgame_{true}, rarest_first_{false}, enable_donthave_{false};
            std::vector<std::uint8_t> piece_priorities_{};
            std::vector<std::string> i2p_peers_{};
            net::SamClient* sam_{};
            const IpFilter* ip_filter_{};
            std::vector<std::uint32_t> priority_pieces_{};
            // A non-null source requests a read-only recheck before any writes.
            // Publish only a finished scan, then credit each successful piece write.
            std::function<boost::cobalt::promise<void>(std::shared_ptr<const VerifiedPieces>)>
                ready_;
            std::function<void(std::uint32_t)> piece_written_;
            // Borrowed until the operation settles.
            const SeedSource* existing_{};
            TrackerHandoff* handoff_{};
            const SwarmUpload* upload_{};
            net::UtpContext* utp_{};
            core::TokenBucket* shared_rate_{};
            std::uint64_t task_rate_{};
            std::function<void(std::uint64_t, std::uint64_t)> progress_;
            std::function<void(std::uint8_t, const SwarmPeer*)> peer_changed_;
            std::function<void(const ScrapeResult&)> scrape_updated_;
    };

    struct SwarmResult
    {
            std::uint64_t written_{}, received_{};
            std::uint32_t discoveries_{}, retries_{}, peak_requests_{}, dropped_{}, reclaimed_{};
            std::array<std::uint32_t, 4> blocks_by_slot_{};
            bool completed_sent_{}, stopped_sent_{};
    };

    // One caller-reserved output. Keep the budget, pool, callbacks and operation
    // alive until run settles. Cancel on the same executor. No implicit fallback.
    class SwarmDownload
    {
        public:
            SwarmDownload(SessionBudget&, core::BlockingPool&);
            ~SwarmDownload();
            auto run(V1Payload file, SwarmOptions options,
                     pro::proxy<storage::DiskAdaptorFacade> disk)
                -> boost::cobalt::promise<SwarmResult>;
            auto runShared(std::shared_ptr<const V1Payload> file, SwarmOptions options,
                           pro::proxy<storage::DiskAdaptorFacade> disk)
                -> boost::cobalt::promise<SwarmResult>;
            auto addTracker(std::string_view url, int tier = 0) -> bool;
            auto removeTracker(std::string_view url) -> bool;
            void cancel() noexcept;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::bt::native
