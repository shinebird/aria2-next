#include "protocol/http/Http2Pool.hpp"

#include <algorithm>
#include <iterator>
#include <list>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <unordered_map>
#include <utility>

#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/scope/scope_exit.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::protocol::http
{
    struct Http2IdleBudget
    {
            explicit Http2IdleBudget(Http2Limits limits) : limits_(limits) {}
            const Http2Limits limits_;
            std::mutex mutex_;
            std::unordered_map<std::string, std::size_t> origins_;
            std::size_t count_ = 0;

            bool acquire(const std::string& origin)
            {
                std::lock_guard lock(mutex_);
                if (count_ >= limits_.max_idle_ || limits_.per_origin_ == 0)
                    return false;
                auto& n = origins_[origin];
                if (n >= limits_.per_origin_)
                    return false;
                ++n;
                ++count_;
                return true;
            }

            void release(const std::string& origin) noexcept
            {
                std::lock_guard lock(mutex_);
                --count_;
                auto it = origins_.find(origin);
                if (--it->second == 0)
                    origins_.erase(it);
            }
    };

    auto makeHttp2Budget(Http2Limits limits) -> std::shared_ptr<Http2IdleBudget>
    {
        return std::make_shared<Http2IdleBudget>(limits);
    }

    struct Http2Pool::Impl : std::enable_shared_from_this<Impl>
    {
            struct Entry
            {
                    PoolKey key_;
                    std::shared_ptr<Http2Session> session_;
                    std::string origin_;
                    Http2IdleBudget* budget_;
                    Clock::time_point expires_ = Clock::time_point::max();

                    Entry(const PoolKey& key, std::shared_ptr<Http2Session> session,
                          Http2IdleBudget& budget)
                        : key_(key), session_(std::move(session)),
                          origin_(key.host_ + ":" + std::to_string(key.port_)), budget_(&budget)
                    {
                    }
                    Entry(const Entry&) = delete;
                    auto operator=(const Entry&) -> Entry& = delete;
                    ~Entry() { activate(); }
                    bool idle() const noexcept { return expires_ != Clock::time_point::max(); }
                    void activate() noexcept
                    {
                        if (idle())
                        {
                            budget_->release(origin_);
                            expires_ = Clock::time_point::max();
                        }
                    }
            };

            struct Waiter
            {
                    boost::asio::steady_timer timer_;
                    bool notified_ = false;
                    bool stopped_ = false;
                    void notify()
                    {
                        if (!std::exchange(notified_, true))
                            timer_.cancel();
                    }
            };

            // The front waiter keeps priority until it has opened its stream. No other
            // caller can consume the last available slot between notification and resume.
            struct Queue
            {
                    PoolKey key_;
                    std::list<Waiter*> fifo_;
                    std::size_t reservations_ = 0;
                    const Entry* ready_ = nullptr;
            };

            explicit Impl(std::shared_ptr<Http2IdleBudget> budget) : budget_(std::move(budget)) {}
            std::shared_ptr<Http2IdleBudget> budget_;
            std::list<Entry> sessions_;
            std::list<Queue> queues_;
            std::optional<boost::asio::steady_timer> timer_;
            Http2PoolStats stats_;
            bool maintaining_ = false;

            struct Choice
            {
                    Entry* ready_ = nullptr;
                    bool any_ = false;
                    bool all_paused_ = true;
            };

            auto select(const PoolKey& key) -> Choice
            {
                Choice result;
                for (auto& e : sessions_)
                {
                    const auto& session = *e.session_;
                    if (e.key_ != key || !session.isAlive() || session.draining())
                        continue;
                    result.any_ = true;
                    result.all_paused_ &= session.paused();
                    if (session.canAcceptNewStream())
                    {
                        result.ready_ = &e;
                        break;
                    }
                }
                return result;
            }

            void arm(Clock::time_point due)
            {
                if (due == Clock::time_point::max())
                {
                    timer_.reset();
                    return;
                }
                if (timer_ && timer_->expiry() == due)
                    return;
                if (!timer_)
                    timer_.emplace(boost::cobalt::this_thread::get_executor());
                timer_->expires_at(due);
                timer_->async_wait(
                    [weak = weak_from_this()](const boost::system::error_code& ec)
                    {
                        if (!ec)
                            if (auto self = weak.lock())
                            {
                                self->timer_.reset();
                                self->maintain();
                            }
                    });
            }

            void maintain() noexcept
            {
                if (std::exchange(maintaining_, true))
                    return;
                boost::scope::scope_exit done([this] { maintaining_ = false; });
                try
                {
                    const auto now = Clock::now();
                    auto due = Clock::time_point::max();
                    std::size_t idle = 0;
                    for (auto& queue : queues_)
                    {
                        // Protect the next usable slot before considering other paused peers.
                        queue.ready_ = select(queue.key_).ready_;
                        queue.reservations_ = queue.fifo_.size() - (queue.ready_ ? 1U : 0U);
                    }
                    auto reserved = [&](const Entry& entry)
                    {
                        auto queue = std::ranges::find(queues_, entry.key_, &Queue::key_);
                        if (queue == queues_.end())
                            return false;
                        if (queue->ready_ == &entry)
                            return true;
                        if (queue->reservations_ == 0)
                            return false;
                        --queue->reservations_;
                        return true;
                    };
                    for (auto it = sessions_.begin(); it != sessions_.end();)
                    {
                        auto& e = *it;
                        auto& s = *e.session_;
                        if (!s.isAlive())
                            ++stats_.disconnected_;
                        else if (s.inUse() || (!s.draining() && reserved(e)))
                        {
                            e.activate();
                            ++it;
                            continue;
                        }
                        else if (s.draining())
                            ++stats_.drained_;
                        else if (e.expires_ <= now)
                            ++stats_.expired_;
                        else if (e.idle() || budget_->acquire(e.origin_))
                        {
                            if (!e.idle())
                                e.expires_ = now + budget_->limits_.ttl_;
                            due = std::min(due, e.expires_);
                            ++it;
                            ++idle;
                            continue;
                        }
                        else
                            ++stats_.overflow_;

                        auto session = std::move(e.session_);
                        it = sessions_.erase(it);
                        session->retire();
                    }
                    stats_.peak_idle_ = std::max(stats_.peak_idle_, idle);
                    arm(due);
                    for (auto& q : queues_)
                    {
                        const auto choice = select(q.key_);
                        if (choice.ready_ || !choice.any_)
                            q.fifo_.front()->notify();
                    }
                }
                catch (...)
                {
                    // Failure to allocate an idle entry or timer must not strand live requests.
                    for (auto it = sessions_.begin(); it != sessions_.end();)
                    {
                        if (it->session_->inUse())
                            ++it;
                        else
                        {
                            auto session = std::move(it->session_);
                            it = sessions_.erase(it);
                            session->close();
                        }
                    }
                    stopWaiters();
                }
            }

            void stopWaiters() noexcept
            {
                for (auto& q : queues_)
                    for (auto* w : q.fifo_)
                    {
                        w->stopped_ = true;
                        w->notify();
                    }
            }
    };

    Http2Pool::Http2Pool(std::shared_ptr<Http2IdleBudget> budget)
        : impl_(std::make_shared<Impl>(std::move(budget)))
    {
    }

    void Http2Pool::put(const PoolKey& key, const std::shared_ptr<Http2Session>& session)
    {
        session->observe(
            [weak = std::weak_ptr(impl_)]
            {
                if (auto pool = weak.lock())
                    pool->maintain();
            });
        impl_->sessions_.emplace_front(key, session, *impl_->budget_);
        ++impl_->stats_.created_;
        if (!impl_->queues_.empty())
            impl_->maintain();
    }

    auto Http2Pool::asyncOpen(const PoolKey& key, std::string_view method,
                              std::string_view authority, std::string_view path,
                              std::span<const std::pair<std::string, std::string>> headers,
                              std::uint32_t timeout, Clock::time_point& deadline)
        -> boost::cobalt::promise<std::shared_ptr<Http2StreamHandle>>
    {
        auto& pool = *impl_;
        if (pool.timer_ && pool.timer_->expiry() <= Clock::now())
            pool.maintain();
        auto open = [&](Impl::Entry& e)
        {
            e.activate();
            try
            {
                return e.session_->openStream(method, "https", authority, path, headers);
            }
            catch (const std::runtime_error&)
            {
                // A pooled stream rejected before submission can use a fresh connection.
                ++pool.stats_.retries_;
                pool.maintain();
                return std::shared_ptr<Http2StreamHandle>{};
            }
            catch (...)
            {
                pool.maintain();
                throw;
            }
        };
        auto group = std::ranges::find(pool.queues_, key, &Impl::Queue::key_);
        if (group == pool.queues_.end())
        {
            const auto choice = pool.select(key);
            if (choice.ready_)
                co_return open(*choice.ready_);
            if (!choice.any_ || !choice.all_paused_)
                co_return nullptr;
        }
        if (timeout != 0)
            deadline = Clock::now() + std::chrono::seconds(timeout);
        Impl::Waiter waiter{
            boost::asio::steady_timer(boost::cobalt::this_thread::get_executor(), deadline)};
        if (group == pool.queues_.end())
            group = pool.queues_.insert(group, Impl::Queue{key, {&waiter}});
        else
            group->fifo_.push_back(&waiter);
        auto& queue = group->fifo_;
        auto pos = std::prev(queue.end());
        boost::scope::scope_exit unregister(
            [&]
            {
                queue.erase(pos);
                if (queue.empty())
                    pool.queues_.erase(group);
                pool.maintain();
            });
        pool.maintain();
        for (;;)
        {
            if (waiter.stopped_)
                throw boost::system::system_error(boost::asio::error::operation_aborted);
            if (Clock::now() >= deadline)
                throw boost::system::system_error(boost::asio::error::timed_out);
            if (queue.front() == &waiter)
            {
                const auto choice = pool.select(key);
                if (choice.ready_)
                    co_return open(*choice.ready_);
                if (!choice.any_)
                    co_return nullptr;
            }
            waiter.notified_ = false;
            auto [ec] =
                co_await boost::cobalt::as_tuple(waiter.timer_.async_wait(boost::cobalt::use_op));
            const auto cancel = co_await boost::asio::this_coro::cancellation_state;
            if (cancel.cancelled() != boost::asio::cancellation_type::none ||
                (ec && !waiter.notified_))
                throw boost::system::system_error(boost::asio::error::operation_aborted);
        }
    }

    void Http2Pool::clear() noexcept
    {
        impl_->timer_.reset();
        impl_->stopWaiters();
        auto sessions = std::move(impl_->sessions_);
        for (auto& e : sessions)
        {
            e.session_->observe({});
            e.session_->close();
        }
    }

    void Http2Pool::received(bool reused) noexcept
    {
        if (reused)
            ++impl_->stats_.reused_;
        else
            ++impl_->stats_.fresh_;
    }

    void Http2Pool::retry() noexcept { ++impl_->stats_.retries_; }

    auto Http2Pool::stats() const -> Http2PoolStats
    {
        auto out = impl_->stats_;
        for (const auto& e : impl_->sessions_)
        {
            out.idle_ += e.idle();
            out.active_streams_ += e.session_->activeStreams();
        }
        for (const auto& q : impl_->queues_)
            out.waiting_ += q.fifo_.size();
        return out;
    }
} // namespace aria2_next::protocol::http
