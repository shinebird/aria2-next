#pragma once

#include "protocol/bt/native/DhtLookup.hpp"

#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <memory>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::core
{
    class BlockingPool;
}

namespace aria2_next::bt::native
{
    struct DhtBinding
    {
            boost::asio::ip::udp::endpoint endpoint_;
            // Empty keeps this family entirely in memory.
            std::filesystem::path file_{};
            bool create_parent_{};
    };

    struct DhtTiming
    {
            std::chrono::milliseconds timeout_{std::chrono::seconds(10)};
            std::chrono::milliseconds maintenance_{std::chrono::minutes(5)};
            std::chrono::milliseconds save_{std::chrono::minutes(30)};
            bool enforce_bep42_{false};
    };

    // One serialized executor. The pool must outlive shutdown, which also drains callers' lookups.
    class DhtSession
    {
        public:
            static auto open(core::BlockingPool& pool, std::vector<DhtBinding> bindings,
                             DhtTiming timing = {}, std::vector<std::uint16_t> ports = {})
                -> boost::cobalt::promise<std::unique_ptr<DhtSession>>;
            ~DhtSession();
            DhtSession(const DhtSession&) = delete;
            auto operator=(const DhtSession&) -> DhtSession& = delete;
            [[nodiscard]] auto routes(boost::asio::ip::udp family) const -> const DhtRoutingTable*;
            [[nodiscard]] auto error() const -> std::exception_ptr;
            // A restored route becomes usable only after its first confirmed reply.
            auto waitForRoutes() -> boost::cobalt::promise<void>;
            auto bootstrap(std::vector<boost::asio::ip::udp::endpoint> seeds)
                -> boost::cobalt::promise<DhtLookupResult>;
            auto getPeers(InfoHash hash, std::uint16_t listenPort = 0)
                -> boost::cobalt::promise<DhtLookupResult>;
            auto shutdown() -> boost::cobalt::promise<void>;

        private:
            struct Impl;
            std::shared_ptr<Impl> impl_;
            explicit DhtSession(std::shared_ptr<Impl> impl);
    };
} // namespace aria2_next::bt::native
