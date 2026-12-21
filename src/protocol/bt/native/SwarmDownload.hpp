#pragma once

#include "core/BlockingPool.hpp"
#include "protocol/bt/native/SingleFileV1.hpp"
#include "storage/DiskAdaptor.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>

#include <boost/cobalt/promise.hpp>

#include <proxy/proxy.h>

namespace aria2_next::bt::native
{
    struct BudgetUsage
    {
            std::uint32_t tasks_{}, peers_{}, requests_{};
            std::uint64_t piece_bytes_{};
            bool operator==(const BudgetUsage&) const = default;
    };

    // One executor owns a budget and its transfers. Use separate reserved shares
    // to prevent a stalled task from exhausting another task's request window.
    class SessionBudget
    {
        public:
            explicit SessionBudget(BudgetUsage limits = {4, 16, 512, 64ULL * 1024 * 1024});
            ~SessionBudget();
            [[nodiscard]] auto used() const -> BudgetUsage;
            [[nodiscard]] auto peak() const -> BudgetUsage;

        private:
            friend class BudgetSlot;
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };

    struct SwarmOptions
    {
            std::string tracker_;
            PeerId peer_id_{};
            std::uint16_t announce_port_{};
            std::chrono::milliseconds tracker_timeout_{5000}, peer_timeout_{10000},
                retry_delay_{250};
            std::uint32_t max_discoveries_{3};
    };

    struct SwarmResult
    {
            std::uint64_t written_{}, received_{};
            std::uint32_t discoveries_{}, retries_{}, peak_requests_{}, dropped_{}, reclaimed_{};
            std::array<std::uint32_t, 4> blocks_by_slot_{};
            bool completed_sent_{}, stopped_sent_{};
    };

    // One fresh, caller-reserved output. Keep the budget, pool and operation
    // alive until run settles. Cancel on the same executor. No implicit fallback.
    class SwarmDownload
    {
        public:
            SwarmDownload(SessionBudget&, core::BlockingPool&);
            ~SwarmDownload();
            auto run(SingleFileV1 file, SwarmOptions options,
                     pro::proxy<storage::DiskAdaptorFacade> disk)
                -> boost::cobalt::promise<SwarmResult>;
            void cancel() noexcept;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::bt::native
