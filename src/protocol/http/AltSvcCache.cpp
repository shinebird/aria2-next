#include "protocol/http/AltSvcCache.hpp"
#include "protocol/http/Http3Session.hpp"

#include <algorithm>
#include <cassert>
#include <utility>

namespace aria2_next::protocol::http
{
    namespace
    {
        auto unixSeconds() -> std::int64_t
        {
            return std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                .count();
        }
    } // namespace

    void AltSvcCache::seed(const std::string& origin, std::uint16_t port, std::int64_t expires_unix)
    {
        const auto now = unixSeconds();
        if (origin.empty() || port == 0 || expires_unix <= now)
            return;
        std::lock_guard lock(mutex_);
        // A response (including clear) may have arrived during the asynchronous load.
        const auto revision = ++revision_;
        const auto age = std::min<std::int64_t>(86400, expires_unix - now);
        Entry entry;
        entry.route_ = {port, revision, revision};
        entry.expires_ = Clock::now() + std::chrono::seconds(age);
        entry.expires_unix_ = expires_unix;
        entries_.try_emplace(origin, entry);
    }

    void AltSvcCache::record(const std::string& origin, std::uint16_t port, std::string_view header,
                             Time now)
    {
        const auto hint = parseAltSvcH3(header, port);
        if (!hint)
            return;

        const auto expires = unixSeconds() + hint->max_age_sec_;
        std::function<void()> wake;
        {
            std::lock_guard lock(mutex_);
            auto [it, inserted] = entries_.try_emplace(origin);
            auto& entry = it->second;
            if (!hint->clear_ && !inserted)
            {
                const std::int64_t delta = expires - entry.expires_unix_;
                const std::int64_t persist_step =
                    std::min<std::int64_t>(300, std::max<std::int64_t>(1, hint->max_age_sec_ / 2));
                if (entry.route_.port_ == hint->port_ && entry.expires_ > now && delta >= 0 &&
                    delta < persist_step)
                {
                    entry.expires_ = now + std::chrono::seconds(hint->max_age_sec_);
                    return;
                }
            }
            if (!entry.dirty_)
            {
                if (dirty_.empty())
                    wake = wake_;
                dirty_.push_back(origin);
                entry.dirty_ = true;
            }

            const auto version = ++revision_;
            if (hint->clear_)
            {
                entry = {};
                entry.route_ = {0, version, version};
                entry.dirty_ = true;
            }
            else
            {
                if (entry.route_.port_ != hint->port_ || entry.expires_ <= now)
                {
                    entry.route_.route_id_ = version;
                    entry.failed_until_ = {};
                }
                entry.route_.revision_ = version;
                entry.route_.port_ = hint->port_;
                entry.expires_ = now + std::chrono::seconds(hint->max_age_sec_);
                entry.expires_unix_ = expires;
            }
        }
        if (wake)
            wake();
    }

    auto AltSvcCache::lookup(const std::string& origin, Time now) -> std::optional<AltSvcRoute>
    {
        std::lock_guard lock(mutex_);
        auto it = entries_.find(origin);
        if (it == entries_.end())
            return std::nullopt;
        const auto& entry = it->second;
        if (entry.expires_ <= now)
        {
            if (!entry.dirty_)
                entries_.erase(it);
            return std::nullopt;
        }
        if (entry.failed_until_ > now || entry.route_.port_ == 0)
            return std::nullopt;
        return entry.route_;
    }

    void AltSvcCache::markFailed(const std::string& origin, AltSvcRoute attempted, Time now)
    {
        std::lock_guard lock(mutex_);
        const auto it = entries_.find(origin);
        if (it == entries_.end() || it->second.route_.route_id_ != attempted.route_id_)
            return;
        it->second.failed_until_ = std::min(it->second.expires_, now + std::chrono::minutes(5));
    }

    void AltSvcCache::setWake(std::function<void()> wake)
    {
        std::lock_guard lock(mutex_);
        wake_ = std::move(wake);
    }

    auto AltSvcCache::pending() const -> std::size_t
    {
        std::lock_guard lock(mutex_);
        return dirty_.size();
    }

    auto AltSvcCache::snapshot(std::size_t limit) const -> std::vector<AltSvcChange>
    {
        std::vector<AltSvcChange> batch;
        std::lock_guard lock(mutex_);
        const auto count = std::min(limit, dirty_.size());
        batch.reserve(count);
        for (std::size_t i = 0; i < count; ++i)
        {
            const auto& key = dirty_[i];
            const auto& entry = entries_.at(key);
            batch.push_back({key, entry.route_.port_, entry.expires_unix_, entry.route_.revision_});
        }
        return batch;
    }

    void AltSvcCache::acknowledge(std::span<const AltSvcChange> batch)
    {
        std::lock_guard lock(mutex_);
        for (const auto& change : batch)
        {
            assert(dirty_.front() == change.origin_);
            auto it = entries_.find(change.origin_);
            auto& entry = it->second;
            if (entry.route_.revision_ != change.revision_)
                dirty_.push_back(std::move(dirty_.front()));
            else if (entry.route_.port_ == 0 || entry.expires_ <= Clock::now())
                entries_.erase(it);
            else
                entry.dirty_ = false;
            dirty_.pop_front();
        }
    }
} // namespace aria2_next::protocol::http
