#pragma once

#include "protocol/bt/native/PeerProtocol.hpp"

#include <chrono>
#include <string>
#include <vector>

#include <boost/asio/ip/tcp.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::core
{
    class BlockingPool;
}

namespace aria2_next::bt::native
{
    class BudgetSlot;
    class SessionBudget;

    // Single use, owned by the budget's executor. Keep this operation, the pool and
    // the budget alive until run settles. The result is a minimal v1 torrent.
    class MetadataDownload
    {
        public:
            MetadataDownload(SessionBudget& budget, core::BlockingPool& pool);
            MetadataDownload(const MetadataDownload&) = delete;
            auto operator=(const MetadataDownload&) -> MetadataDownload& = delete;
            auto run(InfoHash hash, PeerId local, std::vector<boost::asio::ip::tcp::endpoint> peers,
                     std::chrono::milliseconds timeout = std::chrono::seconds(10))
                -> boost::cobalt::promise<std::string>;
            void cancel() noexcept;

        private:
            struct Attempt;
            SessionBudget& budget_;
            core::BlockingPool& pool_;
            BudgetSlot* slot_{};
            Attempt* active_{};
            bool started_{}, cancelled_{};
    };
} // namespace aria2_next::bt::native
