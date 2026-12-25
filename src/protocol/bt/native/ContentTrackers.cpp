#include "protocol/bt/native/ContentTrackers.hpp"
#include "protocol/bt/native/V1Payload.hpp"

#include <algorithm>

#include <boost/cobalt/op.hpp>

namespace aria2_next::bt::native
{
    namespace co = boost::cobalt;

    ContentTrackers::ContentTrackers(const V1Payload& file, std::span<const TrackerUrl> urls,
                                     const PeerId& id, std::uint16_t port,
                                     std::chrono::milliseconds timeout, TrackerTls tls,
                                     std::chrono::seconds interval_override)
    {
        const bool hybrid = file.v2_ && !file.pureV2();
        routes_.reserve(hybrid ? 2 : 1);
        const auto add = [&](const InfoHash& hash, V2Mode mode)
        {
            routes_.push_back(
                {TrackerSession(urls, hash, id, port, timeout, tls, interval_override), mode});
        };
        add(file.info_hash_, hybrid ? V2Mode::offer_upgrade : V2Mode::direct);
        if (hybrid)
            add(file.identity().prefix(), V2Mode::direct);
    }

    auto ContentTrackers::started() const -> bool
    {
        return std::ranges::any_of(routes_, [](const Route& r) { return r.session_.started(); });
    }

    auto ContentTrackers::nextUntried() const -> Clock::time_point
    {
        auto earliest = Clock::time_point::max();
        for (const auto& r : routes_)
            earliest = std::min(earliest, r.session_.nextUntried());
        return earliest;
    }

    void ContentTrackers::cancel() noexcept
    {
        for (auto& r : routes_)
            r.session_.cancel();
    }

    void ContentTrackers::interruptProbe() noexcept
    {
        for (auto& r : routes_)
            r.session_.interruptProbe();
    }

    auto ContentTrackers::drain() -> co::promise<void>
    {
        cancel();
        for (auto& r : routes_)
            if (r.pending_)
            {
                static_cast<void>(co_await co::as_tuple(*r.pending_));
                r.pending_.reset();
            }
    }

    auto ContentTrackers::report(std::string_view event, AnnounceStats stats) -> co::promise<bool>
    {
        // Eager promises share one wall-clock budget even when both replies are lost.
        std::vector<co::promise<bool>> reports;
        reports.reserve(routes_.size());
        for (auto& r : routes_)
            if (r.session_.started())
                reports.emplace_back(r.session_.report(event, stats));
        bool success = !reports.empty();
        for (auto& report : reports)
            if (!(co_await report))
                success = false;
        co_return success;
    }

    auto ContentTrackers::addTracker(std::string_view url, int tier) -> bool
    {
        bool added = false;
        for (auto& r : routes_)
            added = r.session_.addTracker(url, tier) || added;
        return added;
    }

    auto ContentTrackers::removeTracker(std::string_view url) -> bool
    {
        bool removed = false;
        for (auto& r : routes_)
            removed = r.session_.removeTracker(url) || removed;
        return removed;
    }
} // namespace aria2_next::bt::native
