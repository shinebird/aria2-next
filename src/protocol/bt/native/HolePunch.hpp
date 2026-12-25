#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <span>
#include <string>

#include <boost/asio/ip/tcp.hpp>

namespace aria2_next::bt::native
{
    enum class HolePunchMsgType : std::uint8_t
    {
        rendezvous = 0,
        connect = 1,
        error = 2,
    };

    // BEP 55 standard error codes.
    enum class HolePunchError : std::uint32_t
    {
        none = 0,
        no_such_peer = 1,
        not_connected = 2,
        no_support = 3,
        no_self = 4,
    };

    struct HolePunchMessage
    {
            HolePunchMsgType type_{HolePunchMsgType::rendezvous};
            boost::asio::ip::tcp::endpoint endpoint_{};
            std::uint32_t error_code_{};
    };

    [[nodiscard]] auto encodeHolePunch(const HolePunchMessage& msg) -> std::string;
    [[nodiscard]] auto decodeHolePunch(std::span<const std::byte> body) -> HolePunchMessage;

    // Single-executor, bounded BEP 55 state tracker for one swarm.
    class HolePunchState
    {
        public:
            using Clock = std::chrono::steady_clock;
            using Endpoint = boost::asio::ip::tcp::endpoint;

            static constexpr std::uint8_t local_id = 3;
            static constexpr std::size_t max_pending = 32;
            static constexpr std::size_t max_outbound_queue = 16;
            static constexpr std::chrono::seconds retry_cooldown{60};
            static constexpr std::chrono::milliseconds relay_interval{500};

            struct RelayDecision
            {
                    bool relay_{false};
                    HolePunchError error_{HolePunchError::none};
            };

            [[nodiscard]] auto canRequestRendezvous(const Endpoint& target,
                                                    Clock::time_point now) const -> bool;
            void recordRendezvous(const Endpoint& target, Clock::time_point now);
            void clearTarget(const Endpoint& target) noexcept;

            [[nodiscard]] auto allowRelay(std::uint8_t from_slot, Clock::time_point now) -> bool;

            [[nodiscard]] static auto decideRelay(const Endpoint& requester, const Endpoint& target,
                                                  bool target_connected,
                                                  bool target_supports_holepunch) noexcept
                -> RelayDecision;

        private:
            struct PendingEntry
            {
                    Endpoint endpoint_;
                    Clock::time_point requested_at_;
            };
            std::deque<PendingEntry> pending_;
            std::map<std::uint8_t, Clock::time_point> last_relay_;
    };
} // namespace aria2_next::bt::native
