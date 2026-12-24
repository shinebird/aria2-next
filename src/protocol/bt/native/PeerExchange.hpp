#pragma once

#include "protocol/bt/native/PeerProtocol.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <boost/asio/ip/tcp.hpp>

namespace aria2_next::bt::native
{
    // One instance per public swarm, on the task executor. Only handshaken
    // connections enter the advertised set. Recommendations never do.
    class PeerExchange
    {
        public:
            using Clock = std::chrono::steady_clock;
            using Endpoint = boost::asio::ip::tcp::endpoint;
            static constexpr std::uint8_t local_id = 2;
            static constexpr std::size_t capacity = 64;
            struct Delta
            {
                    std::vector<Endpoint> added_, dropped_;
            };
            explicit PeerExchange(std::uint16_t port) : port_(port) {}
            [[nodiscard]] auto port() const -> std::uint16_t { return port_; }
            void connected(std::size_t slot, Endpoint remote, const PeerId& id, bool incoming,
                           Endpoint local = {});
            void disconnected(std::size_t slot) noexcept;
            auto negotiate(std::size_t slot, std::uint8_t id, std::uint16_t port) -> bool;
            [[nodiscard]] auto next(std::size_t slot) const -> Clock::time_point;
            auto take(std::size_t slot, Clock::time_point now) -> std::string;
            auto receive(std::size_t slot, std::span<const std::byte> body, Clock::time_point now)
                -> Delta;

            // Only untried, PEX-exclusive endpoints need a source mask. A tracker
            // confirmation or starting the connection removes the bookkeeping.
            void endorse(const Endpoint& ep, std::optional<std::uint8_t> source);
            void remember(std::span<const Endpoint> batch, std::uint8_t source);
            template <class Candidate>
            void withdraw(std::uint8_t source, std::span<const Endpoint> dropped,
                          std::vector<Candidate>& queue, std::size_t cursor)
            {
                for (const auto& ep : dropped)
                    if (withdrawLast(source, ep))
                    {
                        const auto it = std::find(
                            queue.begin() + static_cast<std::ptrdiff_t>(cursor), queue.end(), ep);
                        if (it != queue.end())
                            queue.erase(it);
                    }
            }
            void resetBatch() noexcept { pending_.clear(); }

        private:
            struct Link
            {
                    Endpoint remote_, local_;
                    PeerId id_{};
                    std::vector<Endpoint> sent_;
                    Clock::time_point send_after_{}, receive_after_{};
                    bool incoming_{}, enabled_{}, dirty_{};
            };
            struct Recommendation
            {
                    Endpoint endpoint_;
                    unsigned mask_;
            };
            auto withdrawLast(std::uint8_t source, const Endpoint&) -> bool;
            void changed() noexcept;
            [[nodiscard]] auto eligible(const Link& recipient, const Endpoint& ep) const -> bool;
            std::array<Link, 4> links_{};
            std::vector<Recommendation> pending_;
            std::uint16_t port_;
    };
} // namespace aria2_next::bt::native
