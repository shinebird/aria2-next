#include "protocol/bt/native/BudgetSlot.hpp"

#include <algorithm>
#include <cassert>
#include <deque>
#include <stdexcept>

#include <boost/asio/error.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::bt::native
{
    namespace co = boost::cobalt;
    struct SessionBudget::Impl
    {
            BudgetUsage limits_, share_, used_, peak_;
            std::deque<BudgetSlot*> queue_;

            void advance()
            {
                if (!queue_.empty() && used_.tasks_ < limits_.tasks_)
                    queue_.front()->wake();
            }
    };

    SessionBudget::SessionBudget(BudgetUsage limits) : impl_(std::make_unique<Impl>())
    {
        const auto count = limits.tasks_;
        if (!count || count > 64 || limits.peers_ < count || limits.requests_ < count ||
            limits.piece_bytes_ < count)
            throw std::invalid_argument("Invalid session budget");
        impl_->limits_ = limits;
        auto& share = impl_->share_;
        share.tasks_ = 1;
        share.requests_ = std::min(512U, limits.requests_ / count);
        share.peers_ = std::min({254U, limits.peers_ / count, share.requests_});
        share.piece_bytes_ = limits.piece_bytes_ / count;
    }
    SessionBudget::~SessionBudget() = default;
    auto SessionBudget::used() const -> BudgetUsage { return impl_->used_; }
    auto SessionBudget::peak() const -> BudgetUsage { return impl_->peak_; }

    BudgetSlot::BudgetSlot(SessionBudget& session)
        : state_(*session.impl_), wait_(co::this_thread::get_executor())
    {
    }
    BudgetSlot::~BudgetSlot()
    {
        if (held_.tasks_)
        {
            auto& used = state_.used_;
            --used.tasks_;
            used.peers_ -= held_.peers_;
            used.requests_ -= held_.requests_;
            used.piece_bytes_ -= held_.piece_bytes_;
        }
        else
            std::erase(state_.queue_, this);
        state_.advance();
    }
    auto BudgetSlot::acquire(std::uint64_t bytes, const bool& cancelled) -> co::promise<void>
    {
        if (!bytes || bytes > limits().piece_bytes_)
            throw std::length_error("Piece exceeds task budget");
        auto& queue = state_.queue_;
        if (queue.size() >= 64)
            throw std::length_error("Budget queue full");
        queue.push_back(this);
        wait_.expires_at(boost::asio::steady_timer::time_point::max());
        while (!cancelled &&
               (queue.front() != this || state_.used_.tasks_ == state_.limits_.tasks_))
            static_cast<void>(co_await co::as_tuple(wait_.async_wait(co::use_op)));
        if (cancelled)
            throw boost::system::system_error(boost::asio::error::operation_aborted);
        queue.pop_front();
        held_ = {1, 0, 0, bytes};
        auto& used = state_.used_;
        ++used.tasks_;
        used.piece_bytes_ += bytes;
        state_.peak_.tasks_ = std::max(state_.peak_.tasks_, used.tasks_);
        state_.peak_.piece_bytes_ = std::max(state_.peak_.piece_bytes_, used.piece_bytes_);
        state_.advance();
    }
    void BudgetSlot::wake() noexcept { wait_.cancel(); }
    auto BudgetSlot::limits() const -> const BudgetUsage& { return state_.share_; }
    auto BudgetSlot::pending() const -> std::uint32_t { return held_.requests_; }
    void BudgetSlot::openPeer()
    {
        if (held_.peers_ >= limits().peers_)
            throw std::logic_error("Peer quota exceeded");
        ++held_.peers_;
        ++state_.used_.peers_;
        state_.peak_.peers_ = std::max(state_.peak_.peers_, state_.used_.peers_);
    }
    void BudgetSlot::closePeer() noexcept
    {
        assert(held_.peers_);
        --held_.peers_;
        --state_.used_.peers_;
    }
    void BudgetSlot::request()
    {
        if (held_.requests_ >= limits().requests_)
            throw std::logic_error("Request quota exceeded");
        ++held_.requests_;
        ++state_.used_.requests_;
        state_.peak_.requests_ = std::max(state_.peak_.requests_, state_.used_.requests_);
    }
    void BudgetSlot::release(std::uint32_t count) noexcept
    {
        assert(count <= held_.requests_);
        held_.requests_ -= count;
        state_.used_.requests_ -= count;
    }
} // namespace aria2_next::bt::native
