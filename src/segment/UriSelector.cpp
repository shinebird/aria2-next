#include "segment/UriSelector.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <limits>
#include <sstream>
#include <tuple>

#include <boost/url/parse.hpp>

namespace aria2_next::segment
{
    namespace
    {
        auto secondsNow() -> std::int64_t
        {
            return std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                .count();
        }

        auto decrementHostLocked(std::map<std::string, std::size_t>& active_hosts,
                                 const std::string& host, std::size_t amount) noexcept -> void
        {
            if (amount == 0U)
            {
                return;
            }
            const auto it = active_hosts.find(host);
            if (it == active_hosts.end())
            {
                return;
            }
            if (it->second <= amount)
            {
                active_hosts.erase(it);
            }
            else
            {
                it->second -= amount;
            }
        }
    } // namespace
    auto ServerStat::sample(const std::string& key) -> ServerSample& { return samples_[key]; }
    auto ServerStat::activeHostCount(const std::string& host) const -> std::size_t
    {
        std::lock_guard lock(mutex_);
        const auto it = active_hosts_.find(host);
        return it == active_hosts_.end() ? 0U : it->second;
    }
    void ServerStat::load(std::string_view text, std::int64_t timeout)
    {
        std::lock_guard lock(mutex_);
        std::istringstream in{std::string(text)};
        for (std::string line; std::getline(in, line);)
        {
            std::istringstream fields(line);
            std::map<std::string, std::string> values;
            for (std::string field; std::getline(fields, field, ',');)
            {
                auto pos = field.find('=');
                if (pos != field.npos)
                    values[std::string(util::trim(field.substr(0, pos)))] =
                        util::trim(field.substr(pos + 1));
            }
            auto number = [&](const char* key)
            { return std::max<std::int64_t>(0, util::parseInt64(values[key]).value_or(0)); };
            auto updated = number("last_updated");
            if (values["host"].empty() || values["protocol"].empty() ||
                secondsNow() - updated > timeout)
                continue;
            auto& s = sample(util::toLowerAscii(values["protocol"] + "://" + values["host"]));
            s.speed_ = number("dl_speed");
            s.single_ = number("sc_avg_speed");
            s.multi_ = number("mc_avg_speed");
            s.count_ = number("counter");
            s.updated_ = updated;
            s.failed_ = values["status"] == "ERROR";
        }
    }
    auto ServerStat::serialize() const -> std::string
    {
        std::lock_guard lock(mutex_);
        std::ostringstream out;
        for (const auto& [key, s] : samples_)
        {
            if (!s.updated_)
                continue;
            auto pos = key.find("://");
            out << "host=" << key.substr(pos + 3) << ", protocol=" << key.substr(0, pos)
                << ", dl_speed=" << s.speed_ << ", sc_avg_speed=" << s.single_
                << ", mc_avg_speed=" << s.multi_ << ", last_updated=" << s.updated_
                << ", counter=" << s.count_ << ", status=" << (s.failed_ ? "ERROR" : "OK") << '\n';
        }
        return out.str();
    }
    UriSelector::UriSelector(const std::vector<std::string>& uris, ServerStat& stats,
                             std::string mode, std::size_t cap, bool reuse_uri,
                             bool select_least_used_host)
        : stats_(&stats), used_(uris.size(), false), mode_(std::move(mode)), cap_(cap),
          reuse_uri_(reuse_uri), select_least_used_host_(select_least_used_host)
    {
        for (const auto& uri : uris)
        {
            auto parsed = boost::urls::parse_uri(uri).value();
            auto host = util::toLowerAscii(parsed.host());
            hosts_.push_back(host);
            keys_.push_back(util::toLowerAscii(parsed.scheme()) + "://" + host);
            active_.try_emplace(host, 0);
        }
    }
    UriSelector::~UriSelector()
    {
        if (!stats_)
        {
            return;
        }
        std::lock_guard lock(stats_->mutex_);
        for (const auto& [host, count] : active_)
        {
            decrementHostLocked(stats_->active_hosts_, host, count);
        }
    }
    void UriSelector::probeFailed(std::size_t index)
    {
        std::lock_guard lock(stats_->mutex_);
        auto& stat = stats_->sample(keys_.at(index));
        stat.failed_ = true;
        stat.updated_ = secondsNow();
    }
    auto UriSelector::capacity() const -> std::size_t
    {
        const std::size_t host_cap = cap_ * active_.size();
        return reuse_uri_ ? host_cap : std::min(host_cap, keys_.size());
    }
    auto UriSelector::pick(std::size_t start, bool probe) -> std::size_t
    {
        std::lock_guard lock(stats_->mutex_);
        std::optional<std::size_t> best;
        auto hostUsed = [&](const std::string& host) -> std::size_t
        {
            const auto it = stats_->active_hosts_.find(host);
            return it == stats_->active_hosts_.end() ? 0U : it->second;
        };
        auto rank = [&](std::size_t i)
        {
            auto& s = stats_->sample(keys_[i]);
            auto used = active_.at(hosts_[i]);
            const std::size_t host_score =
                select_least_used_host_
                    ? (std::numeric_limits<std::size_t>::max() - hostUsed(hosts_[i]))
                    : std::size_t{0};
            if (mode_ == "inorder")
            {
                return std::tuple{!s.failed_, host_score, false, std::uint64_t{0}};
            }
            return std::tuple{!s.failed_, host_score,
                              mode_ == "adaptive" && start > 0 &&
                                  (!s.count_ || secondsNow() - s.updated_ > 3600) && !used,
                              s.speed_};
        };
        for (std::size_t j = 0; j < keys_.size(); ++j)
        {
            auto i = (start + j) % keys_.size();
            if (active_.at(hosts_[i]) >= cap_ || (!reuse_uri_ && used_[i]))
                continue;
            if (!best || ((mode_ != "inorder" || select_least_used_host_) && rank(i) > rank(*best)))
                best = i;
        }
        if (!best)
        {
            throw NoAvailableUriError(reuse_uri_
                                          ? "No available mirror connection"
                                          : "No unused mirror URI available (--reuse-uri=false)");
        }
        if (!probe)
        {
            ++active_.at(hosts_[*best]);
            ++stats_->active_hosts_[hosts_[*best]];
            used_[*best] = true;
        }
        return *best;
    }
    void UriSelector::release(std::size_t i, std::uint64_t bytes,
                              std::chrono::steady_clock::duration elapsed, bool failed)
    {
        auto& used = active_.at(hosts_[i]);
        if (used == 0U)
            return;
        auto multi = used > 1;
        --used;
        std::lock_guard lock(stats_->mutex_);
        decrementHostLocked(stats_->active_hosts_, hosts_[i], 1U);
        if (!failed && !bytes)
            return;
        auto& s = stats_->sample(keys_[i]);
        s.updated_ = secondsNow();
        s.failed_ = failed;
        if (bytes)
        {
            s.speed_ = static_cast<std::uint64_t>(
                static_cast<double>(bytes) /
                std::max(0.001, std::chrono::duration<double>(elapsed).count()));
            auto& average = multi ? s.multi_ : s.single_;
            average = average ? (average / 2 + s.speed_ / 2) : s.speed_;
            ++s.count_;
        }
    }
} // namespace aria2_next::segment
