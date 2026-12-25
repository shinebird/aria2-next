#pragma once

#include "protocol/bt/native/DhtProtocol.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace aria2_next::bt::native
{
    // One table per address family. Only direct, validated replies may confirm nodes.
    class DhtRoutingTable
    {
        public:
            using Clock = std::chrono::steady_clock;
            static constexpr std::size_t k = 8;
            struct Probe
            {
                    DhtNode node_;
                    std::uint64_t revision_;
            };

            explicit DhtRoutingTable(DhtNode local);
            void setEnforceBep42(bool enforce) noexcept { enforce_bep42_ = enforce; }
            [[nodiscard]] auto enforceBep42() const noexcept -> bool { return enforce_bep42_; }
            [[nodiscard]] auto local() const noexcept -> const DhtNode& { return local_; }
            [[nodiscard]] auto bucketCount() const noexcept -> std::size_t
            {
                return buckets_.size();
            }
            [[nodiscard]] static auto closer(const NodeId& a, const NodeId& b,
                                             const NodeId& target) noexcept -> bool;
            [[nodiscard]] auto accepts(const DhtNode& node) const -> bool;
            auto confirm(const DhtNode& node, Clock::time_point now) -> bool;
            [[nodiscard]] auto closest(const NodeId& target, std::size_t limit = k,
                                       const DhtNode* requester = nullptr,
                                       Clock::time_point now = {}) const -> std::vector<DhtNode>;

            [[nodiscard]] auto fresh(const DhtNode& node, Clock::time_point now) const -> bool;
            [[nodiscard]] auto snapshot(Clock::time_point now) const -> std::vector<DhtNode>;
            // Preserve the bucket prefix, randomize the remaining bits. Rotate across idle buckets.
            auto refreshTarget(Clock::time_point now, NodeId random) -> std::optional<NodeId>;

            // The caller must first try the probe twice. A refresh invalidates the snapshot.
            [[nodiscard]] auto probe(Clock::time_point now) const -> std::optional<Probe>;
            auto replace(const Probe& probe, Clock::time_point now) -> bool;

        private:
            struct Entry
            {
                    DhtNode node_;
                    Clock::time_point seen_;
                    std::uint64_t revision_;
            };
            struct Bucket
            {
                    std::vector<Entry> live_, spare_;
                    Clock::time_point activity_{};
            };
            DhtNode local_;
            std::vector<Bucket> buckets_{1};
            std::uint64_t revision_{};
            std::size_t cursor_{};
            bool enforce_bep42_{false};

            [[nodiscard]] auto index(const NodeId& id) const noexcept -> std::size_t;
            void split();
    };

    [[nodiscard]] auto validDhtAddress(const boost::asio::ip::address& address) -> bool;
    // Untrusted referrals may only lead to contacts in the source's network scope.
    [[nodiscard]] auto dhtReferralAllowed(const boost::asio::ip::address& source,
                                          const boost::asio::ip::address& contact) -> bool;
    // BEP 42 DHT security extension (global IPs only; loopback/private return true).
    [[nodiscard]] auto bep42NodeIdValid(const NodeId& id,
                                        const boost::asio::ip::address& address) noexcept -> bool;
    [[nodiscard]] auto generateBep42NodeId(const boost::asio::ip::address& address,
                                           std::uint8_t rand_byte) noexcept -> NodeId;
} // namespace aria2_next::bt::native
