#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string_view>
#include <vector>

#include <boost/asio/ip/address.hpp>

namespace aria2_next::bt::native
{
    [[nodiscard]] auto crc32c(std::span<const std::byte> data) noexcept -> std::uint32_t;

    // BEP 40 canonical peer priority (lower value = higher priority).
    [[nodiscard]] auto canonicalPeerPriority(const boost::asio::ip::address& local,
                                             const boost::asio::ip::address& remote) noexcept
        -> std::uint32_t;

    // BEP 6 Allowed Fast Set (deterministic SHA-1 iteration over /24 IPv4 prefix + info_hash).
    [[nodiscard]] auto allowedFastSet(const boost::asio::ip::address& remote_ip,
                                      std::span<const std::byte, 20> info_hash,
                                      std::uint32_t num_pieces, std::size_t k = 10)
        -> std::vector<std::uint32_t>;

    // Single-executor Tit-for-Tat + Optimistic Unchoke + Anti-snubbing scheduler.
    class ChokeScheduler
    {
        public:
            using Clock = std::chrono::steady_clock;
            static constexpr std::size_t kDefaultUnchoked = 4;
            static constexpr std::chrono::seconds kRechokeInterval{10};
            static constexpr std::chrono::seconds kOptimisticInterval{30};
            static constexpr std::chrono::seconds kSnubTimeout{60};

            struct PeerMetrics
            {
                    std::size_t slot_{};
                    bool interested_{false};
                    bool snubbed_{false};
                    std::uint64_t recent_bytes_{};
            };

            explicit ChokeScheduler(std::size_t max_unchoked = kDefaultUnchoked) noexcept
                : max_unchoked_(max_unchoked ? max_unchoked : 1)
            {
            }

            // Returns sorted slot indices that should be unchoked.
            auto evaluate(std::span<const PeerMetrics> peers, Clock::time_point now)
                -> std::vector<std::size_t>;

            [[nodiscard]] auto optimisticSlot() const noexcept -> std::optional<std::size_t>
            {
                return optimistic_slot_;
            }

        private:
            std::size_t max_unchoked_{kDefaultUnchoked};
            std::size_t optimistic_cursor_{};
            std::optional<std::size_t> optimistic_slot_;
            Clock::time_point last_rechoke_{};
            Clock::time_point last_optimistic_{};
    };

    // Per-block CRC32C blame tracker. Zero memory/CPU cost until a piece fails verification.
    class SmartBan
    {
        public:
            static constexpr std::uint32_t kBanStrikes = 2;
            static constexpr std::size_t kMaxBannedIps = 256;
            static constexpr std::size_t kMaxTrackedPieces = 32;
            static constexpr std::size_t kMaxAttemptsPerPiece = 8;

            void recordFailedPiece(std::uint32_t piece, std::span<const std::byte> data,
                                   std::uint32_t block_size,
                                   std::span<const boost::asio::ip::address> block_ips);

            // Returns newly banned IP addresses that reached kBanStrikes.
            auto recordGoodPiece(std::uint32_t piece, std::span<const std::byte> data,
                                 std::uint32_t block_size) -> std::vector<boost::asio::ip::address>;

            [[nodiscard]] auto isBanned(const boost::asio::ip::address& ip) const noexcept -> bool;
            [[nodiscard]] auto bannedCount() const noexcept -> std::size_t
            {
                return banned_.size();
            }

        private:
            struct BlockSample
            {
                    std::uint32_t crc_{};
                    boost::asio::ip::address ip_;
            };

            std::map<std::uint32_t, std::deque<std::vector<BlockSample>>> failed_;
            std::map<boost::asio::ip::address, std::uint32_t> strikes_;
            std::set<boost::asio::ip::address> banned_;
    };

    // BEP 16 initial-seeding (super-seeding) piece distributor.
    class SuperSeeder
    {
        public:
            SuperSeeder(std::size_t piece_count, std::size_t max_slots);

            auto assignNext(std::size_t slot) -> std::optional<std::uint32_t>;
            // Returns slots whose previously offered piece was just confirmed propagated
            // by another peer and should be offered a new piece.
            auto onPeerHave(std::size_t slot, std::uint32_t piece) -> std::vector<std::size_t>;
            void disconnect(std::size_t slot) noexcept;
            [[nodiscard]] auto isAllowed(std::size_t slot, std::uint32_t piece) const noexcept
                -> bool;
            [[nodiscard]] auto allPropagated() const noexcept -> bool
            {
                return remaining_pieces_ == 0U;
            }

        private:
            struct PieceState
            {
                    std::uint32_t offers_{};
                    bool propagated_{false};
                    std::optional<std::size_t> active_owner_{};
            };

            std::vector<PieceState> pieces_;
            std::vector<std::set<std::uint32_t>> allowed_;
            std::vector<std::optional<std::uint32_t>> waiting_piece_;
            std::size_t remaining_pieces_{};
    };

    enum class SeedChokingAlgorithm : std::uint8_t
    {
        round_robin,
        fastest_upload,
        anti_leech
    };

    [[nodiscard]] auto parseSeedChokingAlgorithm(std::string_view name) noexcept
        -> SeedChokingAlgorithm;

    // Single-executor seed peer unchoking scheduler supporting libtorrent's three algorithms.
    class SeedChokeScheduler
    {
        public:
            using Clock = std::chrono::steady_clock;

            struct PeerMetrics
            {
                    std::size_t slot_{};
                    bool interested_{false};
                    std::uint64_t upload_rate_{};
                    double progress_{0.0}; // [0.0, 1.0]
            };

            explicit SeedChokeScheduler(
                std::size_t max_unchoked = ChokeScheduler::kDefaultUnchoked,
                SeedChokingAlgorithm algo = SeedChokingAlgorithm::round_robin) noexcept
                : max_unchoked_(max_unchoked ? max_unchoked : 1U), algo_(algo)
            {
            }

            void setAlgorithm(SeedChokingAlgorithm algo) noexcept { algo_ = algo; }
            [[nodiscard]] auto algorithm() const noexcept -> SeedChokingAlgorithm { return algo_; }

            auto evaluate(std::span<const PeerMetrics> peers, Clock::time_point now)
                -> std::vector<std::size_t>;

        private:
            std::size_t max_unchoked_{ChokeScheduler::kDefaultUnchoked};
            SeedChokingAlgorithm algo_{SeedChokingAlgorithm::round_robin};
            std::size_t rr_cursor_{};
            std::map<std::size_t, Clock::time_point> last_unchoked_;
    };
} // namespace aria2_next::bt::native
