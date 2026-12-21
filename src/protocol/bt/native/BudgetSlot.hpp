#pragma once

#include "protocol/bt/native/SwarmDownload.hpp"

#include <boost/asio/steady_timer.hpp>

namespace aria2_next::bt::native
{
    // One lease per running file. Admission is FIFO; cancellation removes a waiter.
    class BudgetSlot
    {
        public:
            explicit BudgetSlot(SessionBudget& session);
            ~BudgetSlot();
            BudgetSlot(const BudgetSlot&) = delete;
            auto operator=(const BudgetSlot&) -> BudgetSlot& = delete;

            auto acquire(std::uint64_t bytes, const bool& cancelled)
                -> boost::cobalt::promise<void>;
            void wake() noexcept;
            [[nodiscard]] auto limits() const -> const BudgetUsage&;
            [[nodiscard]] auto pending() const -> std::uint32_t;
            void openPeer();
            void closePeer() noexcept;
            void request();
            void release(std::uint32_t count) noexcept;

        private:
            SessionBudget::Impl& state_;
            boost::asio::steady_timer wait_;
            BudgetUsage held_;
    };
} // namespace aria2_next::bt::native
