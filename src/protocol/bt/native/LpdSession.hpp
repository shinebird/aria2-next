#pragma once

#include "protocol/bt/native/LpdProtocol.hpp"

#include <chrono>
#include <cstdint>
#include <exception>
#include <functional>
#include <initializer_list>
#include <map>
#include <memory>
#include <optional>
#include <vector>

#include <boost/asio/ip/tcp.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    // One schedule per interface. Changing membership never resets the send limit.
    class LpdSchedule
    {
        public:
            using Clock = std::chrono::steady_clock;
            void add(const InfoHash& hash, Clock::time_point now,
                     std::optional<InfoHash> alias = {});
            void remove(const InfoHash& hash);
            [[nodiscard]] auto next() const -> Clock::time_point;
            auto take(Clock::time_point now) -> std::vector<InfoHash>;

        private:
            struct Entry
            {
                    Clock::time_point due_;
                    std::optional<InfoHash> alias_;
            };
            std::map<InfoHash, Entry> due_;
            Clock::time_point allowed_{Clock::time_point::min()};
    };

    struct LpdInterface
    {
            boost::asio::ip::address address_;
            unsigned index_{}; // Required for IPv6 multicast.
    };

    // Use on one serialized engine executor. The owner selects the interfaces
    // and registers only eligible swarms. A zero TCP port permits receive only.
    class LpdSession
    {
        public:
            using Receive = std::function<void(const InfoHash&, boost::asio::ip::tcp::endpoint)>;
            explicit LpdSession(std::initializer_list<LpdInterface> interfaces,
                                std::uint16_t groupPort = lpd_port);
            ~LpdSession();
            LpdSession(const LpdSession&) = delete;
            auto operator=(const LpdSession&) -> LpdSession& = delete;

            [[nodiscard]] auto port() const noexcept -> std::uint16_t;
            void setPort(std::uint16_t port);
            // Receive-only routes must stay silent even when a sibling can accept connections.
            // Hybrid identities share one announcement but accept peers independently.
            void attach(const InfoHash& hash, std::optional<InfoHash> alias = {},
                        Receive receive = {}, bool advertise = true);
            void detach(const InfoHash& hash);
            [[nodiscard]] auto error() const -> std::exception_ptr;
            void stop() noexcept;
            auto shutdown() -> boost::cobalt::promise<void>;

        private:
            struct Impl;
            std::shared_ptr<Impl> impl_;
    };
} // namespace aria2_next::bt::native
