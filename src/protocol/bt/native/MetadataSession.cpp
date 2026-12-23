#include "protocol/bt/native/MetadataSession.hpp"
#include "protocol/bt/native/NativeDht.hpp"

#include <algorithm>
#include <exception>
#include <utility>

#include <boost/asio/error.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/scope/scope_exit.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::bt::native
{
    namespace co = boost::cobalt;
    using Clock = TrackerSession::Clock;

    namespace
    {
        // No content has been downloaded. Match the legacy session's initial
        // estimate until the content child can report its actual length.
        constexpr AnnounceStats unknown{0, block_size, 0};
        constexpr std::size_t batch_size = 4, max_candidates = 64;
    } // namespace

    MetadataSession::MetadataSession(SessionBudget& budget, core::BlockingPool& pool, InfoHash hash,
                                     const SwarmOptions& options, V2Transfer* v2)
        : budget_(budget), pool_(pool), hash_(hash), options_(options), v2_(v2),
          retry_(co::this_thread::get_executor()), event_(co::this_thread::get_executor()),
          timer_(co::this_thread::get_executor())
    {
        if (!options.trackers_.empty())
            trackers_.emplace(options.trackers_, hash, options.peer_id_, options.announce_port_,
                              options.tracker_timeout_, options.tracker_tls_);
    }

    void MetadataSession::cancel() noexcept
    {
        cancelled_ = true;
        stop();
    }

    void MetadataSession::stop() noexcept
    {
        if (trackers_)
            trackers_->cancel();
        if (dht_ && !dht_->ready())
            dht_->cancel();
        if (active_)
            active_->cancel();
        retry_.cancel();
        event_.cancel();
        timer_.cancel();
    }

    void MetadataSession::check() const
    {
        if (cancelled_)
            throw boost::system::system_error(boost::asio::error::operation_aborted);
    }

    auto MetadataSession::watch() -> co::promise<void>
    {
        while (!done_ && !cancelled_)
        {
            timer_.expires_at(deadline_);
            const auto [ec] = co_await co::as_tuple(timer_.async_wait(co::use_op));
            if (ec || done_ || cancelled_)
                co_return;
            if (Clock::now() >= deadline_)
            {
                timed_out_ = true;
                cancel();
            }
        }
    }

    void MetadataSession::receive(TrackerReply reply, bool fresh, std::size_t budget)
    {
        if (done_ || cancelled_ || reply.peers_.empty())
            return;
        // Keep the consumed prefix for late duplicates from the other source.
        // A subsequent lookup can retry an exhausted batch, including failed peers.
        if (fresh && !active_ && cursor_ == candidates_.size())
        {
            candidates_.clear();
            cursor_ = 0;
        }
        for (const auto& peer : reply.peers_)
        {
            if (std::ranges::contains(candidates_, peer))
                continue;
            if (candidates_.size() == max_candidates)
            {
                if (!cursor_ || active_)
                    break;
                candidates_.erase(candidates_.begin(), candidates_.begin() + cursor_);
                cursor_ = 0;
            }
            candidates_.push_back(peer);
            // An endpoint already tried via DHT does not cost a tracker attempt.
            if (--budget == 0)
                break;
        }
        if (cursor_ < candidates_.size())
            event_.cancel();
    }

    auto MetadataSession::queryDht(DhtAnnounce& lookup) -> co::promise<void>
    {
        // Wake the consumer even if the shared UDP session could not start.
        const boost::scope::scope_exit wake([&] { event_.cancel(); });
        bool first = true;
        co_await lookup.run(nullptr,
                            [&](TrackerReply reply)
                            {
                                // Leave room for an outstanding tracker batch.
                                const bool pending =
                                    tracking_ ? !tracking_->ready() : trackers_.has_value();
                                receive(std::move(reply), !std::exchange(first, false),
                                        pending ? max_candidates - batch_size : max_candidates);
                            });
    }

    auto MetadataSession::queryTrackers() -> co::promise<void>
    {
        using Mode = TrackerSession::Mode;
        const boost::scope::scope_exit wake([&] { event_.cancel(); });
        for (std::uint32_t round = 0; round < options_.max_discoveries_; ++round)
        {
            if (done_ || cancelled_)
                co_return;
            if (round)
            {
                const auto due = std::min(trackers_->discovery(), trackers_->nextUntried());
                retry_.expires_at(std::max(due, Clock::now() + options_.retry_delay_));
                co_await retry_.async_wait(co::use_op);
            }
            for (auto mode = Mode::discover;; mode = Mode::resume)
            {
                if (done_ || cancelled_)
                    co_return;
                TrackerReply reply;
                try
                {
                    reply = co_await trackers_->announce(unknown, mode);
                }
                catch (...)
                {
                    failure_ = std::current_exception();
                    break;
                }
                if (reply.peers_.empty())
                    break;
                receive(std::move(reply), round != 0 && mode == Mode::discover, batch_size);
                // Only try the next tier when the current candidates have failed.
                while (!done_ && !cancelled_ && (active_ || cursor_ < candidates_.size()))
                {
                    retry_.expires_at(Clock::time_point::max());
                    draining_ = true;
                    static_cast<void>(co_await co::as_tuple(retry_.async_wait(co::use_op)));
                    draining_ = false;
                }
            }
        }
    }

    auto MetadataSession::discover(const MetadataFlow& flow) -> co::promise<std::string>
    {
        for (;;)
        {
            check();
            if (cursor_ == candidates_.size())
            {
                if (draining_)
                    retry_.cancel();
                if ((!tracking_ || tracking_->ready()) && (!dht_ || dht_->ready()))
                {
                    if (failure_)
                        std::rethrow_exception(failure_);
                    throw ProtocolError(trackers_ ? "No metadata peers"
                                                  : "DHT unavailable for magnet");
                }
                event_.expires_at(Clock::time_point::max());
                static_cast<void>(co_await co::as_tuple(event_.async_wait(co::use_op)));
                continue;
            }
            // A single reader owns the metadata budget. Producers may append
            // more candidates while the reader holds this independent batch.
            const auto end = std::min(cursor_ + batch_size, candidates_.size());
            std::vector<boost::asio::ip::tcp::endpoint> peers(candidates_.begin() + cursor_,
                                                              candidates_.begin() + end);
            cursor_ = end;
            MetadataDownload fetch(budget_, pool_, &flow);
            active_ = &fetch;
            const boost::scope::scope_exit reset([&] { active_ = nullptr; });
            try
            {
                co_return co_await fetch.run(hash_, options_.peer_id_, std::move(peers),
                                             options_.peer_timeout_, v2_);
            }
            catch (const ProtocolError&)
            {
                failure_ = std::current_exception();
            }
            catch (const boost::system::system_error&)
            {
                failure_ = std::current_exception();
            }
        }
    }

    auto MetadataSession::run(std::chrono::seconds stall, DhtAnnounce* lookup)
        -> co::promise<std::string>
    {
        core::TokenBucket rate(options_.task_rate_);
        std::uint64_t received = 0;
        const MetadataFlow flow{rate, options_.shared_rate_, [&](std::size_t n)
                                {
                                    if (stall.count())
                                        deadline_ = Clock::now() + stall;
                                    received += n;
                                    if (options_.progress_)
                                        options_.progress_(0, received);
                                }};
        deadline_ = stall.count() ? Clock::now() + stall : Clock::time_point::max();
        auto watchdog = watch();
        std::exception_ptr failure;
        std::string raw;
        try
        {
            if (lookup)
                dht_.emplace(queryDht(*lookup));
            if (trackers_)
                tracking_.emplace(queryTrackers());
            raw = co_await discover(flow);
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        done_ = true;
        stop();
        if (dht_)
            static_cast<void>(co_await co::as_tuple(*dht_));
        if (tracking_)
            static_cast<void>(co_await co::as_tuple(*tracking_));
        co_await watchdog;
        if (trackers_ && trackers_->started())
            co_await trackers_->report("stopped", unknown);
        check();
        if (failure)
            std::rethrow_exception(failure);
        co_return raw;
    }
} // namespace aria2_next::bt::native
