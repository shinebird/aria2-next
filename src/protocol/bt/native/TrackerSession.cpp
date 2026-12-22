#include "protocol/bt/native/TrackerSession.hpp"

#include "util/StringUtil.hpp"

#include <algorithm>
#include <exception>
#include <random>
#include <set>
#include <utility>

namespace aria2_next::bt::native
{
    namespace co = boost::cobalt;
    using namespace std::chrono_literals;

    namespace
    {
        auto usesUdp(std::string_view url) -> bool
        {
            return util::iequalsAscii(url.substr(0, 4), "udp:");
        }
    } // namespace

    auto TrackerSession::parse(bool udp, std::string_view url, const InfoHash& hash,
                               const PeerId& id, std::uint16_t port, TrackerTls tls) -> Target
    {
        // A session accepts HTTP(S) tiers or UDP tiers. Never silently drop a URL.
        if (udp != usesUdp(url))
            throw ProtocolError("Mixed UDP and HTTP trackers");
        if (udp)
            return UdpTracker::parse(url);
        return std::make_unique<HttpTracker>(url, hash, id, port, tls);
    }

    void TrackerSession::validate(std::span<const std::string> urls)
    {
        if (urls.empty())
            throw ProtocolError("No tracker");
        const bool udp = usesUdp(urls.front());
        for (const auto& url : urls)
            parse(udp, url, {}, {}, 1, {});
    }

    TrackerSession::TrackerSession(std::span<const TrackerUrl> urls, const InfoHash& hash,
                                   const PeerId& id, std::uint16_t port,
                                   std::chrono::milliseconds timeout, TrackerTls tls)
        : timeout_(timeout)
    {
        if (urls.empty())
            throw ProtocolError("No tracker");
        const bool udp = usesUdp(urls.front().url_);
        if (udp)
            udp_ = std::make_unique<UdpTracker>(hash, id, port);
        std::set<std::string_view> seen;
        for (const auto& [url, tier] : urls)
        {
            if (!seen.insert(url).second)
                continue;
            auto tracker = parse(udp, url, hash, id, port, tls);
            if (!udp && !tls.context_ && std::get<std::unique_ptr<HttpTracker>>(tracker)->https())
                throw ProtocolError("Missing HTTPS tracker context");
            entries_.push_back({std::move(tracker), tier});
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

    void TrackerSession::cancel() noexcept
    {
        cancelled_ = true;
        if (active_)
            active_->cancel();
        if (udp_)
            udp_->cancel();
    }

    auto TrackerSession::request(Entry& entry, std::string_view event, AnnounceStats stats,
                                 std::chrono::milliseconds timeout) -> co::promise<TrackerReply>
    {
        if (udp_)
            return udp_->announce(std::get<UdpTracker::Target>(entry.tracker_), event, stats,
                                  timeout);
        active_ = std::get<std::unique_ptr<HttpTracker>>(entry.tracker_).get();
        return active_->announce(event, stats.downloaded_, stats.left_, timeout, stats.uploaded_);
    }

    auto TrackerSession::announce(AnnounceStats stats) -> co::promise<TrackerReply>
    {
        cancelled_ = false;
        std::exception_ptr failure;
        auto first = entries_.begin();
        for (auto it = first; it != entries_.end(); ++it)
        {
            if (it->tier_ != first->tier_)
                first = it;
            if (Clock::now() < it->due_)
                continue;
            TrackerReply reply;
            try
            {
                reply = co_await request(*it, it->started_ ? "" : "started", stats, timeout_);
            }
            catch (...)
            {
                active_ = nullptr;
                if (cancelled_)
                    throw;
                failure = std::current_exception();
                continue;
            }
            active_ = nullptr;
            if (!it->started_)
            {
                it->started_ = true;
                ++started_;
            }
            const auto now = Clock::now();
            discovery_ = it->due_ = now + reply.interval_;
            // Missing/zero intervals permit on-demand rediscovery, never a busy refresh loop.
            next_ = reply.interval_ > 0s ? discovery_ : now + 30min;
            backoff_ = 1s;
            std::rotate(first, it, it + 1);
            co_return reply;
        }
        next_ = Clock::now() + backoff_;
        backoff_ = std::min(backoff_ * 2, 60s);
        if (failure)
            std::rethrow_exception(failure);
        throw ProtocolError("No tracker due");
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
                    entry.due_ = Clock::now() + (reply.interval_ > 0s ? reply.interval_ : 30min);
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
