#include "protocol/bt/native/TrackerSession.hpp"

#include "util/StringUtil.hpp"

#include <algorithm>
#include <exception>
#include <random>
#include <set>
#include <utility>

#include <boost/url/parse.hpp>

namespace aria2_next::bt::native
{
    namespace co = boost::cobalt;
    using namespace std::chrono_literals;

    auto TrackerSession::parse(std::string_view url, const InfoHash& hash, const PeerId& id,
                               std::uint16_t port, TrackerTls tls) -> Target
    {
        if (util::iequalsAscii(url.substr(0, 4), "udp:"))
            return UdpTracker::parse(url);
        return std::make_unique<HttpTracker>(url, hash, id, port, tls);
    }

    auto TrackerSession::validate(std::span<const std::string> urls) -> std::vector<std::size_t>
    {
        std::vector<std::size_t> skipped;
        for (std::size_t i = 0; i < urls.size(); ++i)
        {
            const std::string_view url = urls[i];
            if (util::iequalsAscii(url.substr(0, 3), "ws:") ||
                util::iequalsAscii(url.substr(0, 4), "wss:"))
            {
                const auto uri = boost::urls::parse_uri(url);
                if (!uri || !uri->has_authority() || uri->has_userinfo() || uri->has_fragment() ||
                    uri->host_address().empty() || (uri->has_port() && !uri->port_number()))
                    throw ProtocolError("Invalid WebSocket tracker URL");
                skipped.push_back(i);
                continue;
            }
            parse(url, {}, {}, 1, {});
        }
        if (skipped.size() == urls.size())
            throw ProtocolError("No native tracker");
        return skipped;
    }

    TrackerSession::TrackerSession(std::span<const TrackerUrl> urls, const InfoHash& hash,
                                   const PeerId& id, std::uint16_t port,
                                   std::chrono::milliseconds timeout, TrackerTls tls,
                                   std::chrono::seconds interval_override)
        : hash_(hash), id_(id), port_(port), tls_(tls), timeout_(timeout),
          interval_override_(interval_override)
    {
        if (urls.empty())
            throw ProtocolError("No tracker");
        std::set<std::string_view> seen;
        for (const auto& [url, tier] : urls)
        {
            if (!seen.insert(url).second)
                continue;
            auto tracker = parse(url, hash, id, port, tls);
            if (const auto* http = std::get_if<std::unique_ptr<HttpTracker>>(&tracker))
            {
                if ((*http)->https() && !tls.context_)
                    throw ProtocolError("Missing HTTPS tracker context");
            }
            else if (!udp_)
                udp_ = std::make_unique<UdpTracker>(hash, id, port, tls.network_);
            entries_.push_back({std::move(tracker), tier, url});
        }
        // Metadata and appended options are already in tier order. Shuffle each
        // tier just once, keeping the RPC and libtorrent lists in their original order.
        for (auto first = entries_.begin(); first != entries_.end();)
        {
            auto last = std::find_if(first, entries_.end(),
                                     [&](const Entry& e) { return e.tier_ != first->tier_; });
            if (last - first > 1)
            {
                std::minstd_rand random(std::random_device{}());
                std::shuffle(first, last, random);
            }
            first = last;
        }
    }

    auto TrackerSession::nextUntried() const -> Clock::time_point
    {
        auto due = Clock::time_point::max();
        for (const auto& entry : entries_)
            if (!entry.tried_)
                due = std::min(due, entry.due_);
        return due;
    }

    void TrackerSession::cancel() noexcept
    {
        cancelled_ = true;
        stopRequest();
    }

    void TrackerSession::interruptProbe() noexcept
    {
        interrupted_ = true;
        // Let the initial registration finish. Only interrupt a redundant probe.
        if (probing_)
            stopRequest();
    }

    void TrackerSession::stopRequest() noexcept
    {
        if (active_)
            active_->cancel();
        else if (udp_)
            udp_->cancel();
    }

    auto TrackerSession::request(Entry& entry, std::string_view event, AnnounceStats stats,
                                 std::chrono::milliseconds timeout) -> co::promise<TrackerReply>
    {
        if (const auto* target = std::get_if<UdpTracker::Target>(&entry.tracker_))
            return udp_->announce(*target, event, stats, timeout);
        active_ = std::get<std::unique_ptr<HttpTracker>>(entry.tracker_).get();
        return active_->announce(event, stats.downloaded_, stats.left_, timeout, stats.uploaded_);
    }

    auto TrackerSession::announce(AnnounceStats stats, Mode mode) -> co::promise<TrackerReply>
    {
        cancelled_ = interrupted_ = false;
        std::exception_ptr failure;
        TrackerReply reply;
        if (mode == Mode::discover)
            for (auto& entry : entries_)
                entry.tried_ = false;
        // After the last batch runs out, its source is still registered. Later
        // failures do not invalidate it, and an incoming peer can end the search.
        const bool resume = mode == Mode::resume;
        bool registered = resume;
        auto earliest = resume ? discovery_ : Clock::time_point::max();
        auto first = entries_.begin();
        for (auto it = first; it != entries_.end(); ++it)
        {
            if (registered && (interrupted_ || cancelled_))
                break;
            if (it->tier_ != first->tier_)
                first = it;
            if ((resume && it->tried_) || Clock::now() < it->due_)
            {
                if (it->started_)
                    earliest = std::min(earliest, it->due_);
                continue;
            }
            // Keep the marker on the entry across tier promotion and periodic updates.
            it->tried_ = true;
            probing_ = registered;
            try
            {
                reply = co_await request(*it, it->started_ ? "" : "started", stats, timeout_);
            }
            catch (...)
            {
                active_ = nullptr;
                probing_ = false;
                if (cancelled_)
                    throw;
                // A useful HAVE or inbound peer can interrupt a speculative request.
                // If the new source runs out, this URL is still eligible.
                if (resume && interrupted_)
                    it->tried_ = false;
                failure = std::current_exception();
                continue;
            }
            active_ = nullptr;
            probing_ = false;
            if (!it->started_)
            {
                it->started_ = true;
                ++started_;
            }
            const auto now = Clock::now();
            if (next_scrape_ == Clock::time_point{})
                next_scrape_ = now + 5s;
            const auto interval =
                interval_override_.count() > 0 ? interval_override_ : reply.interval_;
            it->due_ = now + interval;
            // Missing/zero intervals permit on-demand rediscovery, never a busy refresh loop.
            const auto refresh = interval > 0s ? it->due_ : now + 30min;
            backoff_ = 1s;
            if (mode != Mode::refresh && reply.peers_.empty())
            {
                // Keep this registration for final events. Only promote a peer source.
                earliest = std::min(earliest, it->due_);
                next_ = registered ? std::min(next_, refresh) : refresh;
                registered = true;
                continue;
            }
            discovery_ = it->due_;
            // A backup with a long interval must not defer a pending refresh.
            next_ = resume ? std::min(next_, refresh) : refresh;
            std::rotate(first, it, it + 1);
            co_return reply;
        }
        if (registered)
        {
            // A later failure cannot undo a successful announce. Previously skipped
            // URLs may become eligible before the ones that answered this round.
            discovery_ = earliest;
            co_return reply;
        }
        next_ = Clock::now() + backoff_;
        backoff_ = std::min(backoff_ * 2, 60s);
        if (failure)
            std::rethrow_exception(failure);
        throw ProtocolError("No tracker due");
    }

    auto TrackerSession::scrape() -> co::promise<ScrapeResult>
    {
        cancelled_ = false;
        next_scrape_ = Clock::now() + 5min;
        for (auto& entry : entries_)
        {
            if (!entry.started_ || cancelled_)
                continue;
            try
            {
                ScrapeResult res;
                if (const auto* target = std::get_if<UdpTracker::Target>(&entry.tracker_))
                    res = co_await udp_->scrape(*target, timeout_);
                else
                {
                    active_ = std::get<std::unique_ptr<HttpTracker>>(entry.tracker_).get();
                    res = co_await active_->scrape(timeout_);
                }
                active_ = nullptr;
                if (res.valid_)
                    co_return res;
            }
            catch (...)
            {
                active_ = nullptr;
                if (cancelled_)
                    throw;
            }
        }
        co_return ScrapeResult{};
    }

    auto TrackerSession::addTracker(std::string_view url, int tier) -> bool
    {
        for (const auto& e : entries_)
            if (e.url_ == url)
                return false;
        auto tracker = parse(url, hash_, id_, port_, tls_);
        if (const auto* http = std::get_if<std::unique_ptr<HttpTracker>>(&tracker))
        {
            if ((*http)->https() && !tls_.context_)
                throw ProtocolError("Missing HTTPS tracker context");
        }
        else if (!udp_)
            udp_ = std::make_unique<UdpTracker>(hash_, id_, port_, tls_.network_);
        entries_.push_back({std::move(tracker), tier, std::string(url)});
        // Make the newly added tracker immediately eligible on the next refresh cycle.
        const auto now = Clock::now();
        if (now < next_)
            next_ = now;
        return true;
    }

    auto TrackerSession::removeTracker(std::string_view url) -> bool
    {
        for (auto it = entries_.begin(); it != entries_.end(); ++it)
        {
            if (it->url_ != url)
                continue;
            if (const auto* http = std::get_if<std::unique_ptr<HttpTracker>>(&it->tracker_))
            {
                if (active_ && http->get() == active_)
                    return false;
            }
            if (it->started_ && started_ > 0)
                --started_;
            entries_.erase(it);
            return true;
        }
        return false;
    }

    auto TrackerSession::report(std::string_view event, AnnounceStats stats) -> co::promise<bool>
    {
        // Share the existing one-second final-event budget across all registrations.
        // A missing acknowledgement cannot revoke data already synced to disk.
        const auto deadline = Clock::now() + std::min(timeout_, 1000ms);
        auto remaining = started_;
        bool success = remaining != 0;
        bool scheduled = false;
        cancelled_ = false;
        for (auto& entry : entries_)
        {
            if (!entry.started_)
                continue;
            const auto budget =
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
            if (budget <= 0ms || cancelled_)
                co_return false;
            const auto bound = std::max(1ms, budget / static_cast<std::int64_t>(remaining--));
            try
            {
                const auto reply = co_await request(entry, event, stats, bound);
                if (event == "completed")
                {
                    const auto interval =
                        interval_override_.count() > 0 ? interval_override_ : reply.interval_;
                    entry.due_ = Clock::now() + (interval > 0s ? interval : 30min);
                    // Lower-tier acknowledgements must not postpone the preferred URL.
                    if (!scheduled)
                    {
                        next_ = entry.due_;
                        scheduled = true;
                    }
                }
            }
            catch (...)
            {
                success = false;
            }
            active_ = nullptr;
        }
        co_return success;
    }
} // namespace aria2_next::bt::native
