#pragma once

#include "protocol/bt/native/BudgetSlot.hpp"
#include "protocol/bt/native/PeerCrypto.hpp"
#include "protocol/bt/native/V2Metadata.hpp"

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <boost/asio/ip/tcp.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::core
{
    class BlockingPool;
    class TokenBucket;
} // namespace aria2_next::core

namespace aria2_next::net
{
    class UtpContext;
}

namespace aria2_next::bt::native
{
    struct V2Transfer
    {
            std::optional<BudgetSlot> lease_;
            std::optional<V2Metadata> metadata_;
            // The peer that authenticated a hybrid via a v1-only magnet.
            std::optional<boost::asio::ip::tcp::endpoint> provider_;
    };

    // Borrowed across the batches of one online magnet, including failed peers.
    struct MetadataFlow
    {
            core::TokenBucket& task_;
            core::TokenBucket* shared_;
            std::function<void(std::size_t)> received_;
    };

    struct BtNetworkOptions;

    // Single use, owned by the budget's executor. Keep this operation, the pool and
    // the budget alive until run settles. A v2 parent retains its verified layers across batches.
    class MetadataDownload
    {
        public:
            MetadataDownload(SessionBudget& budget, core::BlockingPool& pool,
                             const MetadataFlow* flow = nullptr,
                             std::shared_ptr<const BtNetworkOptions> network = {},
                             CryptoPolicy crypto = {}, net::UtpContext* utp = nullptr);
            MetadataDownload(const MetadataDownload&) = delete;
            auto operator=(const MetadataDownload&) -> MetadataDownload& = delete;
            auto run(InfoHash hash, PeerId local, std::vector<boost::asio::ip::tcp::endpoint> peers,
                     std::chrono::milliseconds timeout = std::chrono::seconds(10),
                     V2Transfer* transfer = nullptr, V2Mode mode = V2Mode::direct)
                -> boost::cobalt::promise<std::string>;
            void cancel() noexcept;

        private:
            struct Attempt;
            SessionBudget& budget_;
            core::BlockingPool& pool_;
            const MetadataFlow* flow_;
            std::shared_ptr<const BtNetworkOptions> network_;
            CryptoPolicy crypto_{};
            net::UtpContext* utp_{};
            BudgetSlot* slot_{};
            Attempt* active_{};
            bool started_{}, cancelled_{};
    };
} // namespace aria2_next::bt::native
