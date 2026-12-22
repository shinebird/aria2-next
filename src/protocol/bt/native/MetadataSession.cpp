#include "protocol/bt/native/MetadataSession.hpp"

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
    } // namespace

    MetadataSession::MetadataSession(SessionBudget& budget, core::BlockingPool& pool, InfoHash hash,
                                     const SwarmOptions& options)
        : budget_(budget), pool_(pool), hash_(hash), options_(options),
          trackers_(options.trackers_, hash, options.peer_id_, options.announce_port_,
                    options.tracker_timeout_, options.tracker_tls_),
          retry_(co::this_thread::get_executor()), timer_(co::this_thread::get_executor())
    {
    }

    void MetadataSession::cancel() noexcept
    {
        cancelled_ = true;
        trackers_.cancel();
        if (active_)
            active_->cancel();
        retry_.cancel();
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

    auto MetadataSession::discover(const MetadataFlow& flow) -> co::promise<std::string>
    {
        using Mode = TrackerSession::Mode;
        std::exception_ptr failure;
        for (std::uint32_t round = 0; round < options_.max_discoveries_; ++round)
        {
            check();
            if (round)
            {
                const auto due = std::min(trackers_.discovery(), trackers_.nextUntried());
                retry_.expires_at(std::max(due, Clock::now() + options_.retry_delay_));
                co_await retry_.async_wait(co::use_op);
            }
            for (auto mode = Mode::discover;; mode = Mode::resume)
            {
                check();
                TrackerReply reply;
                try
                {
                    reply = co_await trackers_.announce(unknown, mode);
                }
                catch (...)
                {
                    check();
                    failure = std::current_exception();
                    break;
                }
                check();
                if (reply.peers_.empty())
                    break;
                MetadataDownload fetch(budget_, pool_, &flow);
                active_ = &fetch;
                const boost::scope::scope_exit reset([&] { active_ = nullptr; });
                try
                {
                    co_return co_await fetch.run(hash_, options_.peer_id_, std::move(reply.peers_),
                                                 options_.peer_timeout_);
                }
                catch (const ProtocolError&)
                {
                    failure = std::current_exception();
                }
                catch (const boost::system::system_error&)
                {
                    failure = std::current_exception();
                }
            }
        }
        if (failure)
            std::rethrow_exception(failure);
        throw ProtocolError("No metadata peers");
    }

    auto MetadataSession::run(std::chrono::seconds stall) -> co::promise<std::string>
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
            raw = co_await discover(flow);
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        done_ = true;
        timer_.cancel();
        co_await watchdog;
        if (trackers_.started())
            co_await trackers_.report("stopped", unknown);
        check();
        if (failure)
            std::rethrow_exception(failure);
        co_return raw;
    }
} // namespace aria2_next::bt::native
