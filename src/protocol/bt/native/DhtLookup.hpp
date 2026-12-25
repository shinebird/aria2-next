#pragma once

#include "protocol/bt/native/DhtRoutingTable.hpp"
#include "protocol/bt/native/DhtRpc.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace aria2_next::bt::native
{
    struct DhtLookupResult
    {
            // Up to eight responders per family, in XOR order within each family.
            std::vector<DhtNode> nodes_;
            std::vector<boost::asio::ip::tcp::endpoint> peers_;
            std::optional<std::uint32_t> scrape_seeders_, scrape_leechers_;
            std::size_t announced_{};
            bool deadline_reached_{}, rpc_full_{};
    };

    // Share the tables on the RPC executor. Keep both objects alive until all
    // lookups, including cancelled ones, have been awaited.
    class DhtLookup
    {
        public:
            explicit DhtLookup(DhtRpc& rpc,
                               std::chrono::milliseconds timeout = std::chrono::seconds(10),
                               std::chrono::milliseconds total = std::chrono::seconds(30));
            DhtLookup(const DhtLookup&) = delete;
            auto operator=(const DhtLookup&) -> DhtLookup& = delete;
            [[nodiscard]] auto routes(boost::asio::ip::udp family) -> DhtRoutingTable*;
            auto bootstrap(std::vector<boost::asio::ip::udp::endpoint> seeds)
                -> boost::cobalt::promise<DhtLookupResult>;
            auto findNode(NodeId target) -> boost::cobalt::promise<DhtLookupResult>;
            auto refresh(boost::asio::ip::udp family, NodeId target)
                -> boost::cobalt::promise<DhtLookupResult>;
            // A zero port suppresses announces. Tokens never outlive this operation.
            auto getPeers(InfoHash hash, std::uint16_t listenPort = 0)
                -> boost::cobalt::promise<DhtLookupResult>;
            // Probe at most one stale node per family, separately from content lookups.
            auto probeReplacements() -> boost::cobalt::promise<DhtLookupResult>;

        private:
            DhtRpc& rpc_;
            std::optional<DhtRoutingTable> v4_, v6_;
            std::chrono::milliseconds timeout_, total_;
            struct Round;
    };
} // namespace aria2_next::bt::native
