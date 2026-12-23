#pragma once

#include "protocol/bt/native/DhtRoutingTable.hpp"

#include <array>
#include <cstddef>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <boost/asio/steady_timer.hpp>

namespace aria2_next::bt::native
{
    class DhtLookup;

    // Confined to the RPC executor. Never persist announce keys, peers or unverified contacts.
    class DhtResponder
    {
        public:
            using Clock = DhtRoutingTable::Clock;
            explicit DhtResponder(DhtLookup& lookup, boost::asio::steady_timer* wake = nullptr);
            auto answer(const boost::asio::ip::udp::endpoint& from, const DhtRequest& request,
                        Clock::time_point now) -> std::string;
            void expire(Clock::time_point now);
            // The front stays in the queue while its ping is in flight, suppressing duplicates.
            [[nodiscard]] auto pending() const -> std::optional<DhtNode>;
            void completed();

        private:
            using Key = std::array<unsigned char, 32>;
            struct Peer
            {
                    boost::asio::ip::tcp::endpoint endpoint_;
                    Clock::time_point seen_;
            };
            DhtLookup& lookup_;
            boost::asio::steady_timer* wake_;
            std::deque<DhtNode> pending_;
            std::map<InfoHash, std::vector<Peer>> peers_;
            std::size_t count_{};
            Clock::time_point window_{}, rotated_{}, swept_{};
            std::map<boost::asio::ip::address, unsigned> sources_;
            unsigned replies_{};
            std::optional<Key> key_, previous_;

            auto allowed(const boost::asio::ip::address& source, Clock::time_point now) -> bool;
            void remember(const InfoHash& hash, const boost::asio::ip::tcp::endpoint& peer,
                          Clock::time_point now);
            void rotate(Clock::time_point now);
            static auto token(const Key& key, const boost::asio::ip::udp::endpoint& from,
                              const InfoHash& hash) -> std::string;
    };
} // namespace aria2_next::bt::native
