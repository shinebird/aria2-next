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
        constexpr std::size_t batch_size = 4, max_candidates = 64;
    } // namespace

    MetadataSession::Search::Search(InfoHash hash, V2Mode mode, const SwarmOptions& options)
        : hash_(hash), mode_(mode), retry_(co::this_thread::get_executor())
    {
        if (!options.trackers_.empty())
            trackers_.emplace(options.trackers_, hash, options.peer_id_, options.announce_port_,
                              options.tracker_timeout_, options.tracker_tls_);
    }

    MetadataSession::MetadataSession(SessionBudget& budget, core::BlockingPool& pool, InfoHash hash,
                                     const SwarmOptions& options, V2Transfer* v2)
        : budget_(budget), pool_(pool), options_(options), v2_(v2),
          event_(co::this_thread::get_executor()), timer_(co::this_thread::get_executor())
    {
        const bool hybrid = v2 && v2->metadata_.identity_.v1_;
        searches_.reserve(hybrid ? 2 : 1);
        searches_.emplace_back(hash, hybrid ? V2Mode::offer_upgrade : V2Mode::direct, options);
        if (hybrid)
            searches_.emplace_back(v2->metadata_.identity_.prefix(), V2Mode::direct, options);
    }

    void MetadataSession::cancel() noexcept
    {
        cancelled_ = true;
        stop();
    }

    void MetadataSession::stop() noexcept
    {
        for (auto& search : searches_)
        {
            if (search.trackers_)
                search.trackers_->cancel();
            if (search.dht_ && !search.dht_->ready())
                search.dht_->cancel();
            search.retry_.cancel();
        }
        if (active_)
            active_->cancel();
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

    void MetadataSession::receive(Search& search, TrackerReply reply, bool fresh,
                                  std::size_t budget)
    {
        if (done_ || cancelled_ || reply.peers_.empty())
            return;
        // Split the bounded queue so neither lookup can crowd out the other.
        const auto capacity = max_candidates / searches_.size();
        auto& peers = search.candidates_;
        auto& cursor = search.cursor_;
        if (fresh && search.empty())
        {
            peers.clear();
            cursor = 0;
        }
        for (const auto& peer : reply.peers_)
        {
            if (std::ranges::contains(peers, peer))
                continue;
            if (peers.size() == capacity)
            {
                if (!cursor)
                    break;
                peers.erase(peers.begin(), peers.begin() + cursor);
                cursor = 0;
            }
            peers.push_back(peer);
            if (--budget == 0)
                break;
        }
        if (!search.empty())
            event_.cancel();
    }

    auto MetadataSession::queryDht(Search& search, NativeDht& dht, const DhtNodes& nodes)
        -> co::promise<void>
    {
        DhtAnnounce lookup(dht, nodes, search.hash_);
        // Wake the consumer even if the shared UDP session could not start.
        const boost::scope::scope_exit wake([&] { event_.cancel(); });
        bool first = true;
        co_await lookup.run(nullptr,
                            [&](TrackerReply reply)
                            {
                                // Leave room for an outstanding tracker batch.
                                const bool pending = search.tracking_
                                                         ? !search.tracking_->ready()
                                                         : search.trackers_.has_value();
                                const auto capacity = max_candidates / searches_.size();
                                receive(search, std::move(reply), !std::exchange(first, false),
                                        pending ? capacity - batch_size : capacity);
                            });
    }

    auto MetadataSession::queryTrackers(Search& search) -> co::promise<void>
    {
        auto& trackers = *search.trackers_;
        auto& retry = search.retry_;
        using Mode = TrackerSession::Mode;
        const boost::scope::scope_exit wake([&] { event_.cancel(); });
        for (std::uint32_t round = 0; round < options_.max_discoveries_; ++round)
        {
            if (done_ || cancelled_)
                co_return;
            if (round)
            {
                const auto due = std::min(trackers.discovery(), trackers.nextUntried());
                retry.expires_at(std::max(due, Clock::now() + options_.retry_delay_));
                co_await retry.async_wait(co::use_op);
            }
            for (auto mode = Mode::discover;; mode = Mode::resume)
            {
                if (done_ || cancelled_)
                    co_return;
                TrackerReply reply;
                try
                {
                    reply = co_await trackers.announce(unknown, mode);
                }
                catch (...)
                {
                    failure_ = std::current_exception();
                    break;
                }
                if (reply.peers_.empty())
                    break;
                receive(search, std::move(reply), round != 0 && mode == Mode::discover, batch_size);
                // Only try the next tier when the current candidates have failed.
                while (!done_ && !cancelled_ && !search.empty())
                {
                    retry.expires_at(Clock::time_point::max());
                    search.draining_ = true;
                    static_cast<void>(co_await co::as_tuple(retry.async_wait(co::use_op)));
                    search.draining_ = false;
                }
            }
        }
    }

    auto MetadataSession::discover(const MetadataFlow& flow) -> co::promise<std::string>
    {
        std::size_t next = 0;
        for (;;)
        {
            check();
            // Alternate nonempty batches. A stalled tracker or a long list of
            // unreachable DHT peers for one hash must not starve the other.
            if (searches_[next].empty())
                next = (next + 1) % searches_.size();
            auto& search = searches_[next];
            next = (next + 1) % searches_.size();
            if (search.empty())
            {
                if (std::ranges::all_of(searches_,
                                        [](const Search& s)
                                        {
                                            return (!s.tracking_ || s.tracking_->ready()) &&
                                                   (!s.dht_ || s.dht_->ready());
                                        }))
                {
                    if (failure_)
                        std::rethrow_exception(failure_);
                    throw ProtocolError(search.trackers_ ? "No metadata peers"
                                                         : "DHT unavailable for magnet");
                }
                event_.expires_at(Clock::time_point::max());
                static_cast<void>(co_await co::as_tuple(event_.async_wait(co::use_op)));
                continue;
            }
            // Keep the active batch in the deduplication set until the reader
            // finishes. Producers can append while it uses an independent copy.
            const auto count = std::min(batch_size, search.candidates_.size() - search.cursor_);
            const auto first = search.candidates_.begin() + search.cursor_;
            std::vector<boost::asio::ip::tcp::endpoint> peers(first, first + count);
            MetadataDownload fetch(budget_, pool_, &flow);
            active_ = &fetch;
            const boost::scope::scope_exit reset([&] { active_ = nullptr; });
            try
            {
                co_return co_await fetch.run(search.hash_, options_.peer_id_, std::move(peers),
                                             options_.peer_timeout_, v2_, search.mode_);
            }
            catch (const ProtocolError&)
            {
                failure_ = std::current_exception();
            }
            catch (const boost::system::system_error&)
            {
                failure_ = std::current_exception();
            }
            search.cursor_ += count;
            if (search.empty() && search.draining_)
                search.retry_.cancel();
        }
    }

    auto MetadataSession::run(std::chrono::seconds stall, NativeDht* dht, const DhtNodes& nodes)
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
            for (auto& search : searches_)
            {
                if (dht)
                    search.dht_.emplace(queryDht(search, *dht, nodes));
                if (search.trackers_)
                    search.tracking_.emplace(queryTrackers(search));
            }
            raw = co_await discover(flow);
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        done_ = true;
        stop();
        for (auto& search : searches_)
        {
            if (search.dht_)
                static_cast<void>(co_await co::as_tuple(*search.dht_));
            if (search.tracking_)
                static_cast<void>(co_await co::as_tuple(*search.tracking_));
        }
        co_await watchdog;
        // Send final events concurrently within one shutdown interval.
        std::vector<co::promise<bool>> reports;
        for (auto& search : searches_)
            if (search.trackers_ && search.trackers_->started())
                reports.emplace_back(search.trackers_->report("stopped", unknown));
        for (auto& report : reports)
            co_await report;
        check();
        if (failure)
            std::rethrow_exception(failure);
        co_return raw;
    }
} // namespace aria2_next::bt::native
