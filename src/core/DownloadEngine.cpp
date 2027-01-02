#include "core/DownloadEngine.hpp"
#include "app/ConsoleProgress.hpp"
#include "core/DownloadIoPool.hpp"
#include "core/DownloadItem.hpp"
#include "core/SessionFile.hpp"
#include "core/StreamDownloadTask.hpp"
#include "metalink/Metalink.hpp"
#include "net/DnsResolver.hpp"
#include "net/TlsContextFactory.hpp"
#include "option/InputFileReader.hpp"
#include "option/OptionParser.hpp"
#include "option/OptionSpec.hpp"
#include "option/UriExpander.hpp"
#include "pal/HookProcess.hpp"
#include "pal/Platform.hpp"
#include "protocol/bt/BtSession.hpp"
#ifdef ARIA2_NEXT_HAVE_HTTP3
    #include "protocol/http/AltSvcCache.hpp"
#endif
#include "protocol/http/HttpClient.hpp"
#include "util/AsyncFile.hpp"
#include "util/Log.hpp"
#include "util/PathUtil.hpp"
#include "util/StringUtil.hpp"

#if defined(ARIA2_NEXT_ENABLE_BT)
    #include "checksum/DigestEngine.hpp"
    #include "core/BtCheckpoint.hpp"
    #include "core/NativeBt.hpp"
    #include "protocol/bt/native/TrackerSession.hpp"
    #include "protocol/bt/upnp/Service.hpp"
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <deque>
#include <iostream>
#include <iterator>
#include <list>
#include <map>
#include <memory>
#include <memory_resource>
#include <mutex>
#include <set>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <utility>

#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/result.hpp>
#include <boost/cobalt/spawn.hpp>
#include <boost/cobalt/this_coro.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/scope/scope_exit.hpp>

namespace aria2_next::core
{
    namespace
    {
        using option::PrefId;
        using Clock = std::chrono::steady_clock;
        using State = DownloadState;
        using Item = DownloadItem;
#ifdef ARIA2_NEXT_HAVE_HTTP3
        // Only this control-executor coroutine writes snapshots. Worker notifications
        // never retain an executor-local coroutine frame or touch its timer directly.
        class AltSvcWriter
        {
            public:
                AltSvcWriter(protocol::http::AltSvcCache& cache, storage::ResumeDatabase& db)
                    : cache_(cache), db_(db)
                {
                }

                auto start() -> boost::cobalt::promise<void>
                {
                    try
                    {
                        for (const auto& entry : co_await db_.asyncLoadAltSvcCache())
                            cache_.seed(entry.origin_key_, entry.h3_port_, entry.expires_at_unix_);
                    }
                    catch (const std::exception& ex)
                    {
                        A2_LOG_WARN("Failed to load persisted Alt-Svc cache: {}", ex.what());
                    }

                    const auto ex = boost::cobalt::this_thread::get_executor();
                    timer_ = std::make_shared<boost::asio::steady_timer>(ex);
                    cache_.setWake(
                        [ex, weak = std::weak_ptr(timer_)]
                        {
                            boost::asio::post(ex,
                                              [weak]
                                              {
                                                  if (auto timer = weak.lock();
                                                      timer &&
                                                      timer->expiry() == Clock::time_point::max())
                                                      timer->cancel();
                                              });
                        });
                    job_.emplace(run());
                }

                auto finish() -> boost::cobalt::promise<void>
                {
                    stopping_ = true;
                    cache_.setWake({});
                    if (job_)
                    {
                        timer_->cancel();
                        co_await std::move(*job_);
                    }
                    for (int attempt = 0; cache_.pending() != 0 && attempt < 2; ++attempt)
                        co_await flush();
                    if (const auto n = cache_.pending(); n != 0)
                        A2_LOG_WARN("Unsaved Alt-Svc changes: {}", n);
                }

            private:
                auto run() -> boost::cobalt::promise<void>
                {
                    while (!stopping_)
                    {
                        const bool dirty = cache_.pending() != 0;
                        timer_->expires_at(dirty ? Clock::now() + std::chrono::seconds(30)
                                                 : Clock::time_point::max());
                        auto [ec] = co_await boost::cobalt::as_tuple(
                            timer_->async_wait(boost::cobalt::use_op));
                        if (!ec && !stopping_)
                            co_await flush();
                    }
                }

                auto flush() -> boost::cobalt::promise<void>
                {
                    try
                    {
                        auto remaining = cache_.pending();
                        while (remaining != 0)
                        {
                            const auto batch =
                                cache_.snapshot(std::min<std::size_t>(remaining, 256U));
                            std::vector<storage::AltSvcCacheEntry> rows;
                            std::vector<std::string> deletes;
                            rows.reserve(batch.size());
                            for (const auto& entry : batch)
                            {
                                if (entry.port_ != 0)
                                    rows.push_back(
                                        {entry.origin_, entry.port_, entry.expires_unix_});
                                else
                                    deletes.push_back(entry.origin_);
                            }
                            co_await db_.asyncSaveAltSvcCache(std::move(rows), std::move(deletes));
                            cache_.acknowledge(batch);
                            remaining -= batch.size();
                        }
                    }
                    catch (const std::exception& ex)
                    {
                        A2_LOG_WARN("Failed to persist Alt-Svc cache: {}", ex.what());
                    }
                }
                protocol::http::AltSvcCache& cache_;
                storage::ResumeDatabase& db_;
                std::shared_ptr<boost::asio::steady_timer> timer_;
                std::optional<boost::cobalt::promise<void>> job_;
                bool stopping_ = false;
        };
#endif

        void invalidateReplacement(Item& item)
        {
            if (item.editing_sources_)
                throw std::invalid_argument("Download source update in progress");
            if (auto state = std::exchange(item.replacement_, {}))
            {
                state->cancelled_ = true;
                state->expiry_.reset();
                if (auto check = state->checking_.lock())
                    check->cancel();
            }
        }

        void interrupt(Item& item)
        {
            if (auto& task = item.request_.torrent_)
            {
                if (task->wake_)
                    task->wake_();
            }
            else if (item.job_)
                item.job_->cancel();
        }
        void releaseTorrent(Item& item)
        {
            if (auto& task = item.request_.torrent_)
            {
                if (task->release_)
                    std::exchange(task->release_, {})();
                task->source_.reset();
                task->native_file_.reset();
                task->verified_.reset();
                std::string{}.swap(task->metadata_);
                std::string{}.swap(task->torrent_);
                task->checkpoint_.reset();
                task->status_.peers_.clear();
                task->status_.connections_ = task->status_.upload_speed_ = 0;
            }
        }
        bool torrentUri(std::string_view url)
        {
            return url.starts_with("magnet:") ||
                   (!url.contains("://") && url.size() >= 8 &&
                    util::iequalsAscii(url.substr(url.size() - 8), ".torrent"));
        }

        auto releaseFinishedJob(Item& item) -> void
        {
            // The job must have returned before we can destroy its promise.
            if (item.state_ != State::finished || !item.job_ || !item.job_->ready())
            {
                return;
            }
            item.job_->get();
            item.job_.reset();
            item.executor_.reset();
            item.runtime_.stopping_.reset();
            std::string{}.swap(item.result_.manifest_body_);
        }

        auto hook(Item& item, PrefId event, BlockingPool& pool) -> boost::cobalt::promise<void>
        {
            const auto& opts = item.request_.options_;
            auto cmd = std::string(opts.getView(event));
            if (cmd.empty() &&
                (event == PrefId::on_download_complete || event == PrefId::on_download_error))
                cmd = opts.getView(PrefId::on_download_stop);
            if (cmd.empty())
                co_return;
            try
            {
                co_await pool.asyncRun(
                    [&] { pal::launchHook(cmd, item.gid_, item.runtime_.output_path_); });
            }
            catch (const std::exception& ex)
            {
                A2_LOG_WARN("Hook failed: {}", ex.what());
            }
        }
    } // namespace
    struct DownloadEngine::Impl
    {
            option::OptionStore opts;
            BlockingPool& pool;
            storage::ResumeDatabase& db;
            RateLimiter& limiter;
            std::atomic<bool>& stop;
            std::list<Item> items;
            struct PendingQueue
            {
                    // Paused items keep their queue positions but must not keep the scheduler
                    // awake.
                    std::deque<Item*> order;
                    std::size_t runnable = 0;

                    void add(Item& item)
                    {
                        order.push_back(&item);
                        if (item.request_.options_.getBool(PrefId::pause))
                            item.state_ = State::paused;
                        else
                            ++runnable;
                    }
                    void pause(Item& item)
                    {
                        if (item.state_ == State::active)
                            order.push_front(&item);
                        else
                            --runnable;
                        item.state_ = State::paused;
                    }
                    void resume(Item& item)
                    {
                        item.state_ = State::waiting;
                        ++runnable;
                    }
                    void remove(Item& item)
                    {
                        if (item.state_ == State::waiting)
                            --runnable;
                        std::erase(order, &item);
                        item.state_ = State::finished;
                    }
                    Item* take()
                    {
                        if (!runnable)
                            return nullptr;
                        auto it = std::ranges::find_if(
                            order, [](const Item* i)
                            { return i->state_ == State::waiting && !i->editing_sources_; });
                        auto* item = *it;
                        order.erase(it);
                        --runnable;
                        return item;
                    }
            } waiting;

            struct SourceEdit
            {
                    Impl& owner_;
                    Item& item_;
                    SourceEdit(Impl& owner, Item& item) : owner_(owner), item_(item)
                    {
                        invalidateReplacement(item);
                        item.editing_sources_ = true;
                        if (item.state_ == State::waiting)
                            --owner.waiting.runnable;
                    }
                    SourceEdit(const SourceEdit&) = delete;
                    SourceEdit& operator=(const SourceEdit&) = delete;
                    SourceEdit(SourceEdit&&) = delete;
                    SourceEdit& operator=(SourceEdit&&) = delete;
                    ~SourceEdit()
                    {
                        item_.editing_sources_ = false;
                        if (item_.state_ == State::waiting)
                            ++owner_.waiting.runnable;
                        owner_.wake.cancel();
                    }
            };
            std::set<std::string> gids;
            std::shared_ptr<OutputReservations> active_paths =
                std::make_shared<OutputReservations>();
            segment::ServerStat stats;
            protocol::http::CookieStore cookies;
            boost::asio::steady_timer wake{boost::cobalt::this_thread::get_executor()};
            Listener listener;
            struct Results
            {
                    std::size_t total = 0;
                    std::deque<Item*> history;
                    std::string archive;
                    std::size_t error_order = 0;
                    ExitCode error = ExitCode::finished;

                    // An explicit purge forgets visible errors, but not evicted ones.
                    void rememberError(const Item& item)
                    {
                        if (item.error_order_ > error_order)
                        {
                            error_order = item.error_order_;
                            error = item.result_.exit_code_;
                        }
                    }
            } results;
            void recordResult(Item& item, bool failed)
            {
                ++results.total;
                if (failed)
                    item.error_order_ = results.total;
                results.history.push_back(&item);
                const auto limit =
                    static_cast<std::size_t>(opts.getInt64(PrefId::max_download_result));
                while (results.history.size() > limit)
                {
                    auto& old = *results.history.front();
                    results.history.pop_front();
                    results.rememberError(old);
                    if (opts.getBool(PrefId::keep_unfinished_download_result))
                        old.archived_ = appendSessionItem(results.archive, old);
                    // Hide immediately. The completing job may still be on the stack.
                    old.hidden_ = true;
                }
            }
            std::vector<std::int64_t> deleted;
            std::set<std::string> adding;
            std::map<std::string, std::string> pending_conf_updates_;
            bool conf_write_in_flight_{false};
            struct Demand
            {
                    std::size_t direct{}, torrents{};
#if defined(ARIA2_NEXT_ENABLE_BT)
                    std::size_t native_count{}, legacy_active{};
                    std::int64_t legacy_down{};
                    std::unique_ptr<bt::upnp::Service> mappings;
                    NativeResources native{};
                    pal::SocketPressureSnapshot last_pressure_snap_{};
#endif
                    double direct_rate{}, bt_rate{};
                    unsigned samples{};
                    std::int64_t share{};
            } demand;
#if defined(ARIA2_NEXT_ENABLE_BT)
            // Uploaders outlive download demand. Never pass a zero share to
            // either backend under a positive limit: both interpret it as unlimited.
            void allocateUploads(bt::Session* session)
            {
                auto& d = demand;
                auto& listener = d.native.listener_;
                auto& budget = listener.uploads_;
                budget.max_global_unchoked_ = static_cast<std::size_t>(
                    std::max<std::int64_t>(0, opts.getInt64(PrefId::bt_max_global_unchoked)));
                const auto overall = opts.getInt64(PrefId::max_overall_upload_limit);
                const auto bt = opts.getInt64(PrefId::max_bt_upload_limit);
                const auto limit = overall && bt ? std::min(overall, bt) : std::max(overall, bt);
                auto legacy = limit, native = limit;
                bool blocked = false;
                if (limit && (listener.port() || d.native_count) && d.legacy_active)
                {
                    // An attached but idle peer does not need a sustained upload share.
                    // Keep a small allowance for the first request on either backend.
                    bool active = !budget.waiters_.empty(), busy = false;
                    for (const auto& item : items)
                    {
                        const auto& task = item.request_.torrent_;
                        if (item.state_ != State::active || !task)
                            continue;
                        if (task->status_.upload_speed_ > 0)
                            (task->native_ ? active : busy) = true;
                        if (limit == 1 && !task->native_ &&
                            task->status_.connections_ > task->status_.seeds_)
                            busy = true;
                        if (active && busy)
                            break;
                    }
                    // Zero means unlimited to libtorrent. With a one-byte limit,
                    // let native use the single byte only while legacy is idle.
                    if (limit == 1)
                        blocked = busy;
                    else
                    {
                        const auto floor = std::max<std::int64_t>(1, limit / 16);
                        native = active == busy ? limit / 2 : active ? limit - floor : floor;
                        legacy = limit - native;
                    }
                }
                budget.setRate(native, blocked);
                if (session)
                    session->setLimits(d.legacy_down, legacy);
            }

            void updateSeedPressure(Clock::time_point now, bool has_seeding)
            {
                auto& listener = demand.native.listener_;
                auto& monitor = listener.uploads_.pressure_;
                if (!opts.getBool(PrefId::bt_seed_buffer_guard))
                {
                    demand.last_pressure_snap_ = {};
                    if (monitor.reset())
                        A2_LOG_INFO("BT seed buffer guard disabled; pressure cleared");
                    return;
                }
                if (!has_seeding || !listener.port())
                {
                    demand.last_pressure_snap_ = {};
                    if (monitor.reset())
                        A2_LOG_INFO("BT seed buffer guard cleared; no active seeding");
                    return;
                }

                bt::native::SeedPressureThresholds thresholds;
                thresholds.max_time_wait_ = static_cast<std::uint64_t>(
                    std::max<std::int64_t>(0, opts.getInt64(PrefId::bt_seed_max_time_wait)));
                thresholds.max_nonpaged_mib_ = static_cast<std::uint64_t>(
                    std::max<std::int64_t>(0, opts.getInt64(PrefId::bt_seed_max_nonpaged_mib)));
                thresholds.max_tcp_fail_rate_ = static_cast<std::uint64_t>(
                    std::max<std::int64_t>(0, opts.getInt64(PrefId::bt_seed_max_tcp_fail_rate)));
                thresholds.min_avail_mem_mib_ = static_cast<std::uint64_t>(
                    std::max<std::int64_t>(0, opts.getInt64(PrefId::bt_seed_min_avail_mem_mib)));

                const auto snap = pal::querySocketPressureSnapshot();
                demand.last_pressure_snap_ = snap;
                if (monitor.update(snap, thresholds, now))
                {
                    const auto level = monitor.state(now);
                    const char* name = level == bt::native::SeedPressure::critical ? "critical"
                                       : level == bt::native::SeedPressure::soft   ? "soft"
                                                                                   : "normal";
                    A2_LOG_NOTICE(
                        "BT seed buffer guard -> {} (reason={}, time_wait={}, nonpaged_mib={}, "
                        "avail_mib={})",
                        name, monitor.reason(now), snap.time_wait_count_,
                        snap.nonpaged_used_bytes_ / (1024U * 1024U),
                        snap.avail_phys_bytes_ / (1024U * 1024U));
                }
            }

            void allocateRates(bt::Session* session, bool sample = false)
            {
                auto cap = [](std::int64_t a, std::int64_t b)
                { return a && b ? std::min(a, b) : std::max(a, b); };
                const auto total = opts.getInt64(PrefId::max_overall_download_limit);
                auto bt = cap(total, opts.getInt64(PrefId::max_bt_download_limit));
                auto direct = total;
                auto& d = demand;
                if (total && d.direct && d.torrents)
                {
                    // Zero means unlimited in both APIs. Keep a positive allowance
                    // so a stalled peer can recover and signal renewed demand.
                    const auto half = std::max<std::int64_t>(1, total / 2);
                    if (!sample)
                        d.share = half;
                    else if (++d.samples < 3)
                        return;
                    else
                    {
                        const auto used = static_cast<double>(std::min(bt, d.share));
                        const auto remaining = static_cast<double>(total) - used;
                        const auto floor = std::max<std::int64_t>(1, total / 8);
                        const auto bt_mean = d.bt_rate / d.samples;
                        const auto direct_mean = d.direct_rate / d.samples;
                        if (bt_mean < 0.7 * used && direct_mean >= 0.8 * remaining)
                            d.share = std::max(floor, static_cast<std::int64_t>(used / 2));
                        else if (direct_mean < 0.7 * remaining && bt_mean >= 0.8 * used)
                            d.share =
                                total - std::max(floor, static_cast<std::int64_t>(remaining / 2));
                        else
                            d.share = half;
                    }
                    bt = std::max<std::int64_t>(1, std::min(bt, d.share));
                    direct = std::max<std::int64_t>(1, total - bt);
                }
                else if (sample)
                    return;
                d.direct_rate = d.bt_rate = 0;
                d.samples = 0;
                limiter.setGlobalDownloadLimit(direct);
                auto native = bt;
                if (bt && d.native_count && d.torrents > d.native_count)
                {
                    native = std::max<std::int64_t>(1, bt / 2);
                    bt = std::max<std::int64_t>(1, bt - native);
                }
                d.native.shared_rate_.setRate(native);
                d.legacy_down = bt;
                allocateUploads(session);
            }
#endif
            Item& find(std::string_view gid)
            {
                // GID prefixes can end on a single hex digit, unlike encoded byte strings.
                if (gid.empty() || gid.size() > 16 ||
                    gid.find_first_not_of("0123456789abcdefABCDEF") != std::string_view::npos)
                    throw std::invalid_argument("Invalid GID");
                const auto prefix = util::toLowerAscii(gid);
                Item* result = nullptr;
                for (auto& item : items)
                    if (!item.hidden_ && item.gid_.starts_with(prefix))
                    {
                        if (result)
                            throw std::invalid_argument("Ambiguous GID");
                        result = &item;
                    }
                if (!result)
                    throw std::invalid_argument("GID not found");
                return *result;
            }
            void emit(std::string_view event, const Item& item)
            {
                if (listener)
                    listener(event, item.gid_);
            }
    };
    DownloadEngine::DownloadEngine(const option::OptionStore& options, BlockingPool& pool,
                                   storage::ResumeDatabase& db, RateLimiter& limiter,
                                   std::atomic<bool>& stop)
        : impl_(std::make_unique<Impl>(options, pool, db, limiter, stop))
    {
#if defined(ARIA2_NEXT_ENABLE_BT)
        if (options.getBool(PrefId::bt_enable_upnp) && !options.getBool(PrefId::bt_anonymous_mode))
        {
            auto& d = impl_->demand;
            d.mappings = std::make_unique<bt::upnp::Service>(
                pool, std::string(options.getView(PrefId::interface_addr)));
            d.native.listener_.observePort([service = d.mappings.get()](std::uint16_t port)
                                           { service->bound(bt::upnp::Source::nativeTcp, port); });
            d.native.dht_.observePort([service = d.mappings.get()](std::uint16_t port)
                                      { service->bound(bt::upnp::Source::nativeUdp, port); });
        }
#endif
    }
    auto DownloadEngine::upnp() const noexcept -> const bt::upnp::Service*
    {
#if defined(ARIA2_NEXT_ENABLE_BT)
        return impl_->demand.mappings.get();
#else
        return nullptr;
#endif
    }
    auto DownloadEngine::seedPressureStatus() const noexcept -> SeedPressureStatus
    {
        SeedPressureStatus status;
#if defined(ARIA2_NEXT_ENABLE_BT)
        status.enabled_ = impl_->opts.getBool(PrefId::bt_seed_buffer_guard);
        const auto& monitor = impl_->demand.native.listener_.uploads_.pressure_;
        const auto now = Clock::now();
        const auto level = monitor.state(now);
        status.level_ = level == bt::native::SeedPressure::critical ? "critical"
                        : level == bt::native::SeedPressure::soft   ? "soft"
                                                                    : "normal";
        status.reason_ = monitor.reason(now);
        const auto& snap = impl_->demand.last_pressure_snap_;
        status.sampled_ = snap.supported_;
        status.time_wait_count_ = snap.time_wait_count_;
        status.nonpaged_used_bytes_ = snap.nonpaged_used_bytes_;
        status.nonpaged_limit_bytes_ = snap.nonpaged_limit_bytes_;
        status.avail_phys_bytes_ = snap.avail_phys_bytes_;
        status.total_phys_bytes_ = snap.total_phys_bytes_;
#endif
        return status;
    }
    DownloadEngine::~DownloadEngine() = default;
    void DownloadEngine::requestStop() noexcept
    {
        impl_->stop = true;
        impl_->wake.cancel();
    }
    auto DownloadEngine::snapshot() const -> std::vector<DownloadSnapshot>
    {
        std::vector<DownloadSnapshot> result;
        result.reserve(impl_->items.size());
        auto append = [&](const Item& item)
        {
            if (item.hidden_)
                return;
            std::lock_guard lock(item.runtime_.metadata_mutex_);
            result.push_back({item.gid_, item.state_, item.runtime_.total_,
                              item.runtime_.bytes_.load(), item.rate_, item.runtime_.output_path_,
                              item.result_.exit_code_, item.followed_by_, item.following_,
                              item.request_.torrent_, item.result_.error_message_});
        };
        // Queue positions and completion order can both differ from submission order.
        for (const auto* item : impl_->waiting.order)
            append(*item);
        for (const auto& item : impl_->items)
            if (item.state_ == State::active)
                append(item);
        for (const auto* item : impl_->results.history)
            append(*item);
        return result;
    }
    std::size_t DownloadEngine::finishedCount() const noexcept { return impl_->results.total; }
    void DownloadEngine::setListener(Listener listener) { impl_->listener = std::move(listener); }
    const option::OptionStore& DownloadEngine::options() const { return impl_->opts; }
    const option::OptionStore& DownloadEngine::options(std::string_view gid) const
    {
        return impl_->find(gid).request_.options_;
    }
    auto DownloadEngine::rpcDefaults() -> std::shared_ptr<const option::OptionStore>
    {
        // Existing tasks keep their original snapshot across changeGlobalOption.
        if (!rpc_defaults_)
        {
            auto defaults = std::make_shared<option::OptionStore>(impl_->opts);
            defaults->remove(PrefId::gid);
            defaults->remove(PrefId::out);
            rpc_defaults_ = std::move(defaults);
        }
        return rpc_defaults_;
    }
    DownloadSources DownloadEngine::sources(std::string_view gid) const
    {
        const auto& item = impl_->find(gid);
        return {item.request_.uris_, !item.request_.torrent_ && (item.state_ == State::waiting ||
                                                                 item.state_ == State::paused)};
    }
    auto DownloadEngine::servers(std::string_view gid) const -> std::vector<ServerInfo>
    {
        const auto& item = impl_->find(gid);
        std::vector<ServerInfo> out;
        if (item.request_.torrent_ || item.state_ != State::active)
            return out;
        const auto now = Clock::now();
        std::lock_guard lock(item.runtime_.metadata_mutex_);
        out.reserve(item.runtime_.servers_.size());
        for (const auto& srv : item.runtime_.servers_)
        {
            const double elapsed =
                std::max(0.001, std::chrono::duration<double>(now - srv->started_).count());
            const auto speed = static_cast<std::uint64_t>(
                static_cast<double>(srv->bytes_.load(std::memory_order_relaxed)) / elapsed);
            out.push_back({srv->uri_, srv->current_uri_, speed});
        }
        return out;
    }
    auto DownloadEngine::changeUris(std::string_view gid, std::span<const std::string_view> drop,
                                    std::vector<std::string> add, std::int64_t position)
        -> std::pair<std::size_t, std::size_t>
    {
        auto& item = impl_->find(gid);
        if (item.request_.torrent_ ||
            (item.state_ != State::waiting && item.state_ != State::paused))
            throw std::invalid_argument("Expected a waiting or paused stream download");
        if (position < 0)
            throw std::invalid_argument("Negative position");

        invalidateReplacement(item);
        // Each removal consumes just one occurrence, in the original source order.
        std::map<std::string_view, std::size_t> remaining;
        for (auto uri : drop)
            ++remaining[uri];
        auto& sources = item.request_.uris_;
        std::vector<std::string> next;
        next.reserve(sources.size() + add.size());
        for (const auto& uri : sources)
        {
            auto it = remaining.find(uri);
            if (it != remaining.end() && it->second)
                --it->second;
            else
                next.push_back(uri);
        }
        const auto removed = sources.size() - next.size();
        const auto offset = std::min(position, static_cast<std::int64_t>(next.size()));
        next.insert(next.begin() + offset, std::make_move_iterator(add.begin()),
                    std::make_move_iterator(add.end()));
        sources.swap(next);
        return {removed, add.size()};
    }
    auto DownloadEngine::asyncChangeUris(std::string_view gid,
                                         std::span<const std::string_view> drop,
                                         std::vector<std::string> add, std::int64_t position)
        -> boost::cobalt::promise<std::pair<std::size_t, std::size_t>>
    {
        auto& item = impl_->find(gid);
        auto before = item.request_.uris_;
        auto result = changeUris(gid, drop, std::move(add), position);
        item.request_.uris_.swap(before);
        Impl::SourceEdit edit(*impl_, item);
        if (auto existing = co_await impl_->db.asyncFindByGid(item.gid_))
            co_await impl_->db.asyncReplaceSources(existing->task_id_, before);
        item.request_.uris_.swap(before);
        co_return result;
    }

    auto DownloadEngine::asyncCheckReplacement(std::string gid, ReplacementRequest request)
        -> boost::cobalt::promise<ReplacementReport>
    {
        auto& item = impl_->find(gid);
        if (impl_->stop || item.state_ != State::paused || item.request_.torrent_ ||
            item.editing_sources_ || item.request_.uris_.empty())
            throw std::invalid_argument("Pause the HTTP task before updating its link");
        if (validations_ >= 2)
            throw std::invalid_argument("Two validations are already running");
        if (item.replacement_ && !item.replacement_->checking_.expired())
            throw std::invalid_argument("This task is already being checked");
        if (request.uris_.empty() || request.uris_.size() > 32 || request.request_id_.size() > 128)
            throw std::invalid_argument("Expected 1 to 32 HTTP download links");
        auto state = std::make_shared<ReplacementState>();
        const bool secure =
            std::ranges::any_of(item.request_.uris_, [](const auto& uri)
                                { return replacementOrigin(uri).starts_with("https://"); });
        for (const auto& uri : request.uris_)
        {
            const auto next_origin = replacementOrigin(uri);
            if (secure && next_origin.starts_with("http://"))
                state->report_.downgrade_ = true;
        }
        state->gid_ = item.gid_;
        state->origin_ = item.runtime_.replacement_origin_.empty()
                             ? replacementOrigin(item.request_.uris_.front())
                             : item.runtime_.replacement_origin_;
        state->request_ = std::move(request);
        state->report_.ticket_ = generateGid() + generateGid();
        item.replacement_ = state;
        ++validations_;
        boost::scope::scope_exit cleanup(
            [&]
            {
                --validations_;
                if (state->report_.status_ == "checking")
                    state->cancelled_ = true;
                if (impl_->stop)
                    impl_->wake.cancel();
            });
        auto operation = std::make_shared<boost::cobalt::promise<void>>(
            validateSource(state, item.request_.options_, impl_->pool, impl_->limiter, impl_->db,
                           item.runtime_.bytes_.load()));
        state->checking_ = operation;
        try
        {
            co_await *operation;
        }
        catch (...)
        {
            state->cancelled_ = true;
            state->record_.reset();
            state->request_.uris_.clear();
            state->sources_.clear();
            throw;
        }
        if (impl_->stop || state->cancelled_ || impl_->find(state->gid_).replacement_ != state)
            throw std::invalid_argument("Link validation cancelled");
        state->expires_ = Clock::now() + std::chrono::seconds(120);
        state->expiry_ = std::make_unique<boost::asio::steady_timer>(
            boost::cobalt::this_thread::get_executor(), state->expires_);
        state->expiry_->async_wait(
            [weak = std::weak_ptr(state)](boost::system::error_code ec)
            {
                auto pending = weak.lock();
                if (!ec && pending && !pending->committing_)
                {
                    pending->cancelled_ = true;
                    pending->record_.reset();
                    pending->request_.uris_.clear();
                    pending->sources_.clear();
                }
            });
        co_return state->report_;
    }

    auto DownloadEngine::replacementProgress(std::string_view gid, std::string_view id) const
        -> ReplacementReport
    {
        const auto& state = impl_->find(gid).replacement_;
        if (!state || state->cancelled_ || id.empty() || id != state->request_.request_id_)
            throw std::invalid_argument("No matching validation");
        auto result = state->report_;
        result.ticket_.clear();
        return result;
    }

    void DownloadEngine::cancelReplacement(std::string_view gid, std::string_view id)
    {
        auto& item = impl_->find(gid);
        if (item.replacement_ && (id.empty() || id == item.replacement_->request_.request_id_ ||
                                  id == item.replacement_->report_.ticket_))
            invalidateReplacement(item);
    }

    auto DownloadEngine::asyncReplaceUri(std::string gid, ReplacementCommit commit)
        -> boost::cobalt::promise<std::uint64_t>
    {
        auto& item = impl_->find(gid);
        auto state = item.replacement_;
        if (impl_->stop || item.state_ != State::paused || item.editing_sources_ || !state ||
            state->cancelled_ || !state->checking_.expired() ||
            state->report_.ticket_ != commit.ticket_ || Clock::now() >= state->expires_)
            throw std::invalid_argument("Validation expired or the task changed");
        if ((state->report_.confirm_ && !commit.confirm_sampled_) ||
            (state->report_.downgrade_ && !commit.confirm_downgrade_))
            throw std::invalid_argument("Explicit confirmation required");

        // Pin the paused item. Control, edits, relocate and deletion cannot pass
        // this guard until the serial SQLite job and the no-throw swaps finish.
        state->committing_ = true;
        item.editing_sources_ = true;
        boost::scope::scope_exit release(
            [&]
            {
                item.editing_sources_ = false;
                item.replacement_.reset();
                if (impl_->stop)
                    impl_->wake.cancel();
            });
        // Prepare everything that can allocate before entering the SQLite transaction.
        auto next_options = item.request_.options_;
        if (std::ranges::any_of(state->request_.uris_, [&](const auto& uri)
                                { return replacementOrigin(uri) != state->origin_; }))
        {
            for (auto key : {PrefId::header, PrefId::http_user, PrefId::http_passwd,
                             PrefId::referer, PrefId::certificate, PrefId::private_key})
                next_options.put(key, {});
            next_options.put(PrefId::no_netrc, "true");
        }
        if (state->report_.completed_)
        {
            // Also protect session restores if the side database is unavailable.
            next_options.put(PrefId::allow_overwrite, "false");
            next_options.put(PrefId::auto_file_renaming, "false");
            next_options.put(PrefId::out, state->record_->primary_path_);
        }
        co_await checkLocalStamp(impl_->pool, *state);
        if (impl_->stop || Clock::now() >= state->expires_ ||
            !!(co_await boost::cobalt::this_coro::cancelled))
            throw std::invalid_argument("Validation expired");
        // Once the transaction has started, publish its result even if the RPC
        // disconnects or shutdown begins while the DB worker is running.
        co_await boost::asio::this_coro::reset_cancellation_state(
            boost::asio::disable_cancellation());
        if (state->record_)
            co_await impl_->db.asyncReplaceValidatedSources(*state->record_, state->sources_,
                                                            replacementGuard(*state));
        static_assert(std::is_nothrow_move_assignable_v<option::OptionStore>);
        item.request_.options_ = std::move(next_options);
        item.request_.uris_.swap(state->request_.uris_);
        item.result_.error_message_.clear();
        item.runtime_.replacement_checkpoint_ = state->report_.completed_ != 0;
        item.runtime_.replacement_origin_.swap(state->origin_);
        if (state->record_)
        {
            item.runtime_.explicit_gid_ = true;
            item.runtime_.total_ = state->report_.total_;
            item.runtime_.bytes_ = state->report_.completed_;
        }
        if (commit.resume_ && !impl_->stop)
        {
            impl_->waiting.resume(item);
            impl_->wake.cancel();
        }
        co_return state->report_.completed_;
    }

    namespace
    {
        auto moveFileAcrossVolumes(const std::filesystem::path& from,
                                   const std::filesystem::path& to) -> void
        {
            if (to.has_parent_path())
            {
                std::filesystem::create_directories(to.parent_path());
            }
            std::error_code ec;
            std::filesystem::rename(from, to, ec);
            if (!ec)
            {
                return;
            }
            std::filesystem::copy_file(from, to, std::filesystem::copy_options::none);
            const auto src_size = std::filesystem::file_size(from);
            const auto dst_size = std::filesystem::file_size(to);
            if (src_size != dst_size)
            {
                std::error_code rm_ec;
                std::filesystem::remove(to, rm_ec);
                throw std::runtime_error("Cross-volume move size mismatch");
            }
            std::filesystem::remove(from);
        }

        auto pathToUtf8(const std::filesystem::path& path) -> std::string
        {
            auto u8 = path.generic_u8string();
            return {u8.begin(), u8.end()};
        }

        auto utf8ToPath(std::string_view text) -> std::filesystem::path
        {
            return std::filesystem::path(
                std::u8string_view(reinterpret_cast<const char8_t*>(text.data()), text.size()));
        }

        auto normalizePath(const std::filesystem::path& path) -> std::filesystem::path
        {
            std::error_code ec;
            auto abs = std::filesystem::absolute(path, ec);
            if (ec)
            {
                abs = path;
            }
            ec.clear();
            auto canon = std::filesystem::weakly_canonical(abs, ec);
            return ec ? abs.lexically_normal() : canon;
        }
    } // namespace
    auto DownloadEngine::addTracker(std::string_view gid, std::string_view url, int tier) -> bool
    {
#if defined(ARIA2_NEXT_ENABLE_BT)
        auto& item = impl_->find(gid);
        auto& task = item.request_.torrent_;
        if (!task)
            throw std::invalid_argument("Not a BitTorrent download");
        if (url.empty())
            throw std::invalid_argument("Tracker URL must not be empty");
        // Validate URL syntax upfront (reuses native tracker parser rules).
        static_cast<void>(
            bt::native::TrackerSession::validate(std::array<std::string, 1>{std::string(url)}));
        auto& trackers = task->status_.trackers_;
        if (std::ranges::find(trackers, url) != trackers.end())
            return false;
        trackers.emplace_back(url);
        task->tracker_tiers_.push_back(tier);
        if (task->add_tracker_)
            static_cast<void>(task->add_tracker_(url, tier));
        return true;
#else
        static_cast<void>(gid);
        static_cast<void>(url);
        static_cast<void>(tier);
        throw std::invalid_argument("BitTorrent is disabled");
#endif
    }

    auto DownloadEngine::removeTracker(std::string_view gid, std::string_view url) -> bool
    {
#if defined(ARIA2_NEXT_ENABLE_BT)
        auto& item = impl_->find(gid);
        auto& task = item.request_.torrent_;
        if (!task)
            throw std::invalid_argument("Not a BitTorrent download");
        auto& trackers = task->status_.trackers_;
        const auto it = std::ranges::find(trackers, url);
        if (it == trackers.end())
            return false;
        if (task->remove_tracker_ && !task->remove_tracker_(url))
            return false;
        const auto idx = static_cast<std::size_t>(it - trackers.begin());
        trackers.erase(it);
        if (idx < task->tracker_tiers_.size())
            task->tracker_tiers_.erase(task->tracker_tiers_.begin() +
                                       static_cast<std::ptrdiff_t>(idx));
        return true;
#else
        static_cast<void>(gid);
        static_cast<void>(url);
        throw std::invalid_argument("BitTorrent is disabled");
#endif
    }

    auto DownloadEngine::asyncCreateTorrent(bt::native::CreateTorrentOptions opts)
        -> boost::cobalt::promise<bt::native::CreateTorrentResult>
    {
#if defined(ARIA2_NEXT_ENABLE_BT)
        co_return co_await bt::native::asyncCreateTorrent(std::move(opts), impl_->pool);
#else
        static_cast<void>(opts);
        throw std::invalid_argument("BitTorrent is disabled");
#endif
    }

    auto DownloadEngine::asyncRelocate(std::string_view gid, std::optional<std::string> new_dir,
                                       std::optional<std::string> new_out)
        -> boost::cobalt::promise<void>
    {
        auto& item = impl_->find(gid);
        if (item.state_ != State::waiting && item.state_ != State::paused)
            throw std::invalid_argument("Expected a waiting or paused download");
        const bool has_dir = new_dir.has_value() && !new_dir->empty();
        const bool has_out = new_out.has_value() && !new_out->empty();
        if (!has_dir && !has_out)
            throw std::invalid_argument("Specify at least one of 'dir' or 'out'");
        if (item.request_.torrent_ && has_out)
            throw std::invalid_argument("Cannot change 'out' for a BitTorrent download");

        Impl::SourceEdit edit(*impl_, item);
        const std::string item_gid = item.gid_;
        const bool is_torrent = item.request_.torrent_ != nullptr;
        auto existing = co_await impl_->db.asyncFindByGid(item_gid);

        // Re-check after suspension in case state changed while querying SQLite.
        auto& live = impl_->find(item_gid);
        if (live.state_ != State::waiting && live.state_ != State::paused)
            throw std::invalid_argument("Task is no longer waiting or paused");

        if (!is_torrent)
        {
            std::filesystem::path old_dir = utf8ToPath(live.request_.options_.getView(PrefId::dir));
            if (old_dir.empty())
                old_dir = std::filesystem::current_path();
            std::filesystem::path target_dir = has_dir ? utf8ToPath(*new_dir) : old_dir;

            std::filesystem::path old_path;
            if (existing && !existing->primary_path_.empty())
            {
                old_path = utf8ToPath(existing->primary_path_);
            }
            else
            {
                std::lock_guard lock(live.runtime_.metadata_mutex_);
                if (!live.runtime_.output_path_.empty())
                    old_path = utf8ToPath(live.runtime_.output_path_);
                else if (const auto opt_out = live.request_.options_.getView(PrefId::out);
                         !opt_out.empty())
                {
                    auto p = utf8ToPath(opt_out);
                    old_path = p.is_absolute() ? p : (old_dir / p);
                }
            }

            std::filesystem::path out_rel;
            if (has_out)
            {
                out_rel = utf8ToPath(*new_out);
            }
            else if (!old_path.empty())
            {
                out_rel = old_path.filename();
            }
            else if (const auto opt_out = live.request_.options_.getView(PrefId::out);
                     !opt_out.empty())
            {
                out_rel = utf8ToPath(opt_out);
            }
            else
            {
                throw std::invalid_argument("Cannot determine target filename; specify 'out'");
            }

            const std::filesystem::path new_path =
                out_rel.is_absolute() ? out_rel : (target_dir / out_rel);
            const auto norm_new_path = normalizePath(new_path);
            const auto norm_new_dir =
                normalizePath(out_rel.is_absolute() ? new_path.parent_path() : target_dir);
            const auto norm_old_path =
                old_path.empty() ? std::filesystem::path{} : normalizePath(old_path);

            if (!norm_old_path.empty() && norm_old_path != norm_new_path)
            {
                co_await impl_->pool.asyncRun(
                    [norm_old_path, norm_new_path]
                    {
                        std::error_code ec;
                        const bool old_exists = std::filesystem::exists(norm_old_path, ec);
                        ec.clear();
                        const bool new_exists = std::filesystem::exists(norm_new_path, ec);
                        if (old_exists && new_exists)
                        {
                            throw std::runtime_error("Destination file already exists");
                        }
                        if (old_exists && !new_exists)
                        {
                            moveFileAcrossVolumes(norm_old_path, norm_new_path);
                        }
                    });
            }

            const std::string new_primary_str = pathToUtf8(norm_new_path);
            const std::string new_dir_str = pathToUtf8(norm_new_dir);
            const std::string new_out_str =
                out_rel.is_absolute() ? new_primary_str : pathToUtf8(out_rel);

            if (existing)
            {
                std::vector<std::pair<std::uint32_t, std::pair<std::string, std::string>>>
                    updated_files;
                updated_files.emplace_back(
                    0U, std::pair<std::string, std::string>{pathToUtf8(norm_new_path.filename()),
                                                            new_primary_str});
                co_await impl_->db.asyncRelocateTask(existing->task_id_, new_dir_str,
                                                     new_primary_str, std::move(updated_files));
            }

            auto& refreshed = impl_->find(item_gid);
            refreshed.request_.options_.put(PrefId::dir, new_dir_str);
            refreshed.request_.options_.put(PrefId::out, new_out_str);
            {
                std::lock_guard lock(refreshed.runtime_.metadata_mutex_);
                refreshed.runtime_.output_path_ = new_primary_str;
            }
            co_return;
        }

        // BitTorrent task: relocate base_dir and per-file paths.
        const auto norm_new_dir = normalizePath(utf8ToPath(*new_dir));
        const std::string new_dir_str = pathToUtf8(norm_new_dir);
        if (existing)
        {
            const auto norm_old_dir = existing->base_dir_.empty()
                                          ? std::filesystem::path{}
                                          : normalizePath(utf8ToPath(existing->base_dir_));
            std::vector<std::pair<std::filesystem::path, std::filesystem::path>> moves;
            std::vector<std::pair<std::uint32_t, std::pair<std::string, std::string>>>
                updated_files;
            std::string new_primary = existing->primary_path_;
            moves.reserve(existing->files_.size());
            updated_files.reserve(existing->files_.size());

            for (const auto& f : existing->files_)
            {
                const auto rel = utf8ToPath(f.rel_path_);
                const auto dst = normalizePath(norm_new_dir / rel);
                const auto src = normalizePath(utf8ToPath(f.abs_path_));
                if (src != dst)
                {
                    moves.emplace_back(src, dst);
                }
                const auto dst_str = pathToUtf8(dst);
                if (existing->primary_path_ == f.abs_path_)
                {
                    new_primary = dst_str;
                }
                updated_files.emplace_back(
                    f.file_index_, std::pair<std::string, std::string>{f.rel_path_, dst_str});
            }

            if (!moves.empty())
            {
                co_await impl_->pool.asyncRun(
                    [moves = std::move(moves)]
                    {
                        for (const auto& [src, dst] : moves)
                        {
                            std::error_code ec;
                            const bool old_exists = std::filesystem::exists(src, ec);
                            ec.clear();
                            const bool new_exists = std::filesystem::exists(dst, ec);
                            if (old_exists && new_exists)
                            {
                                throw std::runtime_error("Destination file already exists");
                            }
                        }
                        for (const auto& [src, dst] : moves)
                        {
                            std::error_code ec;
                            if (std::filesystem::exists(src, ec))
                            {
                                moveFileAcrossVolumes(src, dst);
                            }
                        }
                    });
            }
            if (new_primary == existing->primary_path_ && !norm_old_dir.empty() &&
                existing->primary_path_ == existing->base_dir_)
            {
                new_primary = new_dir_str;
            }
            co_await impl_->db.asyncRelocateTask(existing->task_id_, new_dir_str, new_primary,
                                                 std::move(updated_files));
        }

        auto& refreshed = impl_->find(item_gid);
        refreshed.request_.options_.put(PrefId::dir, new_dir_str);
    }
    void DownloadEngine::setOptions(std::string_view gid, option::OptionStore opts)
    {
        if (gid.empty())
        {
#if defined(ARIA2_NEXT_ENABLE_BT)
            checkDiscoveryPolicy(opts, impl_->opts);
#endif
            auto changed = [&](PrefId id) { return opts.getInt64(id) != impl_->opts.getInt64(id); };
            if (!bt_session_ && changed(PrefId::max_overall_download_limit))
                impl_->limiter.setGlobalDownloadLimit(
                    opts.getInt64(PrefId::max_overall_download_limit));
            if (changed(PrefId::max_overall_upload_limit))
                impl_->limiter.setGlobalUploadLimit(
                    opts.getInt64(PrefId::max_overall_upload_limit));
            for (auto [id, proto] : {
                     std::pair{PrefId::max_http_download_limit, ProtocolBucket::http},
                     std::pair{ PrefId::max_ftp_download_limit,  ProtocolBucket::ftp},
                     std::pair{  PrefId::max_bt_download_limit,   ProtocolBucket::bt}
            })
                if (changed(id))
                    impl_->limiter.setProtocolDownloadLimit(proto, opts.getInt64(id));
            impl_->opts = std::move(opts);
#if defined(ARIA2_NEXT_ENABLE_BT)
            if (bt_session_ || impl_->demand.torrents || impl_->demand.native.listener_.port())
                impl_->allocateRates(bt_session_.get());
#endif
            rpc_defaults_.reset();
        }
        else
        {
            auto& item = impl_->find(gid);
            invalidateReplacement(item);
            if (item.state_ == State::finished)
                throw std::invalid_argument("Task has finished");
            if (item.request_.torrent_)
            {
                for (auto key :
                     {PrefId::dir, PrefId::index_out, PrefId::select_file, PrefId::all_proxy,
                      PrefId::http_proxy, PrefId::https_proxy, PrefId::bt_udp_socks_proxy,
                      PrefId::bt_tracker, PrefId::bt_exclude_tracker, PrefId::bt_require_crypto,
                      PrefId::bt_force_encryption, PrefId::bt_min_crypto_level, PrefId::bt_backend})
                {
                    if (opts.getView(key) != item.request_.options_.getView(key))
                        throw std::invalid_argument(
                            "Re-add the torrent to change paths or network policy");
                }
            }
#if defined(ARIA2_NEXT_ENABLE_BT)
            if (item.request_.torrent_)
                checkDiscoveryPolicy(opts, impl_->opts);
            if (const auto& task = item.request_.torrent_;
                task && task->native_ &&
                (!nativePolicy(opts, *task) ||
                 (opts.getView(PrefId::seed_time) !=
                      item.request_.options_.getView(PrefId::seed_time) &&
                  magnetPortConflict(*task, opts, bt_session_ || impl_->demand.legacy_active))))
                throw std::invalid_argument("Re-add the torrent to change native backend policy");
#endif
            const bool new_eta = opts.getBool(PrefId::enable_eta_tail_split);
            bool only_eta_changed =
                (new_eta != item.request_.options_.getBool(PrefId::enable_eta_tail_split));
            if (only_eta_changed)
            {
                for (const auto& spec : option::allOptionSpecs())
                {
                    if (spec.id_ == PrefId::enable_eta_tail_split)
                        continue;
                    if (opts.getView(spec.id_) != item.request_.options_.getView(spec.id_))
                    {
                        only_eta_changed = false;
                        break;
                    }
                }
            }
            item.runtime_.eta_tail_split_.store(new_eta, std::memory_order_relaxed);
            if (item.state_ == State::active && !only_eta_changed)
            {
                control(gid, TaskAction::pause);
                item.requeue_ = true;
            }
            item.request_.options_ = std::move(opts);
        }
        impl_->wake.cancel();
    }
    auto DownloadEngine::asyncPersistGlobalOptions(
        std::vector<std::pair<std::string, std::string>> updates) -> boost::cobalt::promise<void>
    {
        if (updates.empty() || impl_->opts.getBool(PrefId::no_conf))
            co_return;
        for (auto& [key, val] : updates)
            impl_->pending_conf_updates_[std::move(key)] = std::move(val);
        if (impl_->conf_write_in_flight_)
            co_return;
        impl_->conf_write_in_flight_ = true;
        struct Guard
        {
                bool& flag_;
                ~Guard() noexcept { flag_ = false; }
        } guard{impl_->conf_write_in_flight_};

        const std::string target_utf8 = impl_->opts.isDefinedLocal(PrefId::conf_path)
                                            ? std::string(impl_->opts.getView(PrefId::conf_path))
                                            : pal::modernConfigFilePath();
        const std::filesystem::path target_path(std::u8string_view(
            reinterpret_cast<const char8_t*>(target_utf8.data()), target_utf8.size()));
        constexpr std::uint64_t max_conf_bytes = 4ULL * 1024U * 1024U;

        while (!impl_->pending_conf_updates_.empty())
        {
            std::vector<std::pair<std::string, std::string>> batch;
            batch.reserve(impl_->pending_conf_updates_.size());
            for (auto& [key, val] : impl_->pending_conf_updates_)
                batch.emplace_back(std::move(key), std::move(val));
            impl_->pending_conf_updates_.clear();

            const auto existing_bytes =
                co_await util::asyncReadFile(impl_->pool, target_path, max_conf_bytes);
            std::string_view existing;
            if (existing_bytes.has_value())
            {
                existing = {reinterpret_cast<const char*>(existing_bytes->data()),
                            existing_bytes->size()};
            }
            const std::string merged = option::mergeConfigFileUpdates(existing, batch);
            const auto raw = std::as_bytes(std::span(merged));
            co_await util::asyncWriteFileAtomic(impl_->pool, target_path, {raw.begin(), raw.end()});
        }
    }
    std::size_t DownloadEngine::move(std::string_view gid, std::int64_t pos, std::string_view how)
    {
        auto& item = impl_->find(gid);
        auto& q = impl_->waiting.order;
        auto it = std::ranges::find(q, &item);
        if (it == q.end())
            throw std::invalid_argument("Task is not waiting");
        auto end = static_cast<std::int64_t>(q.size() - 1);
        std::int64_t base = 0;
        if (how == "POS_CUR")
            base = it - q.begin();
        else if (how == "POS_END")
            base = end;
        else if (how != "POS_SET")
            throw std::invalid_argument("Invalid position mode");
        pos = base + std::clamp(pos, -base, end - base);
        q.erase(it);
        q.insert(q.begin() + pos, &item);
        return static_cast<std::size_t>(pos);
    }
    void DownloadEngine::clearResults(std::string_view gid)
    {
        auto& history = impl_->results.history;
        if (!gid.empty())
        {
            auto& item = impl_->find(gid);
            if (item.state_ != State::finished)
                throw std::invalid_argument("Task is not stopped");
            std::erase(history, &item);
            item.hidden_ = true;
        }
        else
        {
            for (auto* item : history)
                item->hidden_ = true;
            history.clear();
        }
        impl_->wake.cancel();
    }
    boost::cobalt::promise<void> DownloadEngine::persist()
    {
        auto path = impl_->opts.getView(PrefId::save_session);
        if (path.empty())
            throw std::invalid_argument("No session file configured");
        co_await saveSession(impl_->items, impl_->waiting.order, impl_->results.archive,
                             impl_->pool, std::string(path));
    }
    std::string DownloadEngine::control(std::string_view gid, TaskAction action)
    {
        auto& item = impl_->find(gid);
        invalidateReplacement(item);
        if (action == TaskAction::resume)
        {
            if (item.pending_ == TaskAction::pause)
                item.requeue_ = true;
            else if (item.state_ == State::paused)
                impl_->waiting.resume(item);
            else
                throw std::invalid_argument("Task is not paused");
        }
        else if (item.request_.torrent_ && item.state_ == State::active &&
                 item.pending_ == TaskAction::pause && action == TaskAction::remove)
        {
            // The handle is already draining. Wait for the same acknowledgement
            // and discard a queued resume instead of resurrecting the torrent.
            item.requeue_ = false;
            item.pending_ = TaskAction::remove;
        }
        else if (item.state_ == State::active && !item.finishing_ && !item.pending_)
        {
            item.pending_ = action;
            // Queue the flag before Cobalt forwards cancellation to the same executor.
            boost::asio::dispatch(*item.executor_,
                                  [flag = item.runtime_.stopping_] { *flag = true; });
            if (item.job_)
                interrupt(item);
        }
        else if (item.state_ == State::waiting ||
                 (item.state_ == State::paused && action == TaskAction::remove))
        {
            if (action == TaskAction::pause)
                impl_->waiting.pause(item);
            else
            {
                impl_->waiting.remove(item);
                if (auto& task = item.request_.torrent_; task && task->db_id_)
                    impl_->deleted.push_back(task->db_id_);
                releaseTorrent(item);
                item.result_.exit_code_ = ExitCode::removed;
                impl_->recordResult(item, false);
            }
            impl_->emit(action == TaskAction::pause ? "aria2.onDownloadPause"
                                                    : "aria2.onDownloadStop",
                        item);
        }
        else
            throw std::invalid_argument("Task cannot be changed in its current state");
        impl_->wake.cancel();
        return item.gid_;
    }
    auto DownloadEngine::enqueue(option::DownloadRequest req) -> std::string
    {
        auto& [opts, pool, db, limiter, stop, items, waiting, gids, active_paths, stats, cookies,
               wake, listener, results, deleted, adding, pending_conf_updates, conf_write_in_flight,
               demand] = *impl_;
        std::string first_gid;
        auto add = [&](std::vector<std::string> sources)
        {
            auto gid = util::toLowerAscii(req.options_.getView(PrefId::gid));
            const bool explicit_gid = !gid.empty();
            if (!explicit_gid)
            {
                do
                {
                    gid = generateGid();
                }
                while (gids.contains(gid) || gid == "0000000000000000");
            }
            if (gid.size() != 16 || !util::isValidHex(gid) || gid == "0000000000000000" ||
                !gids.insert(gid).second)
                throw std::invalid_argument("Invalid or duplicate download GID");
            auto& item = items.emplace_back();
            item.request_ = {std::move(sources), req.options_, req.torrent_};
            item.gid_ = gid;
            item.runtime_.explicit_gid_ = explicit_gid;
            item.request_.options_.put(PrefId::gid, gid);
            auto integrity = req.options_.getView(PrefId::metalink_integrity);
            auto size = util::parseInt64(integrity.substr(0, integrity.find(' ')));
            if (size && *size >= 0)
                item.runtime_.total_ = static_cast<uint64_t>(*size);
            item.runtime_.stop_ = &stop;
            item.runtime_.stats_ = &stats;
            item.runtime_.cookies_ = &cookies;
            item.runtime_.active_paths_ = active_paths.get();
            if (req.torrent_)
            {
                item.runtime_.total_ = req.torrent_->status_.total_;
                item.runtime_.bytes_ = req.torrent_->status_.completed_;
                item.runtime_.output_path_ = req.torrent_->status_.name_;
            }
            if (first_gid.empty())
                first_gid = gid;
            waiting.add(item);
        };
        if (!req.torrent_ && req.options_.getBool(PrefId::parameterized_uri))
        {
            req.uris_ = option::expandParameterizedUris(req.uris_);
        }
        if (req.uris_.empty() && !req.torrent_)
            throw std::invalid_argument("Empty URI group");
        if (!req.torrent_ && req.options_.getBool(PrefId::force_sequential))
        {
            for (auto& uri : req.uris_)
                add({std::move(uri)});
        }
        else
            add(std::move(req.uris_));
        wake.cancel();
        return first_gid;
    }
    auto DownloadEngine::addTorrent(std::string bytes, option::OptionStore opts,
                                    std::vector<std::string> web_seeds, std::string origin,
                                    std::string parent) -> boost::cobalt::promise<std::string>
    {
#if defined(ARIA2_NEXT_ENABLE_BT)
        checkDiscoveryPolicy(opts, impl_->opts);
        if (bytes.size() > 10000000)
            throw bt::Error(ExitCode::bittorrent_parse_error, "Torrent exceeds metadata limit");
        for (auto key :
             {PrefId::bt_require_crypto, PrefId::bt_force_encryption, PrefId::bt_min_crypto_level,
              PrefId::interface_addr, PrefId::listen_port, PrefId::disable_ipv6})
        {
            if (opts.getView(key) != impl_->opts.getView(key))
                throw bt::Error(ExitCode::option_error,
                                "BitTorrent network policy must match the shared session");
        }
        std::shared_ptr<bt::Task> task;
        const bool shared_lpd = impl_->opts.getBool(PrefId::bt_enable_lpd);
        const bool upload =
            origin.empty() && parent.empty() && opts.getBool(PrefId::rpc_save_upload_metadata);
        co_await impl_->pool.asyncRun(
            [&]
            {
                std::string digest;
                if (upload)
                {
                    auto hash = checksum::DigestEngine::create("sha-1");
                    if (!hash)
                        throw std::runtime_error("SHA-1 unavailable");
                    hash->update(std::as_bytes(std::span(bytes)));
                    digest = hash->finalizeHex();
                }
                task = bt::load(opts, origin, bytes, web_seeds);
                prepareNative(*task, opts);
                if (!task->native_ && opts.getBool(PrefId::bt_enable_lpd) != shared_lpd)
                    throw bt::Error(ExitCode::option_error,
                                    "LPD must match the shared libtorrent session");
                checkDiscoveryBinding(*task, opts);
                if (upload)
                    origin = bt::saveMetadata(opts, digest, bytes);
            });
        if (impl_->stop || (!parent.empty() && impl_->find(parent).pending_))
            co_return std::string{};
        if (!parent.empty())
        {
            opts.put(PrefId::gid, "");
            opts.put(PrefId::out, "");
            opts.put(PrefId::pause,
                     impl_->opts.getBool(PrefId::enable_rpc) && opts.getBool(PrefId::pause_metadata)
                         ? "true"
                         : "false");
        }
        for (const auto& existing : impl_->items)
            if (existing.state_ != State::finished && existing.gid_ != parent &&
                existing.request_.torrent_)
            {
                const auto& other = existing.request_.torrent_->status_;
                if (task->status_.hash_ == other.hash_ ||
                    (!other.hash_v2_.empty() && other.hash_v2_ == task->status_.hash_v2_))
                    throw bt::Error(ExitCode::duplicate_info_hash, "Duplicate torrent info-hash");
            }
        auto id = util::toLowerAscii(opts.getView(PrefId::gid));
        if (!id.empty() && (id.size() != 16 || !util::isValidHex(id) || id == "0000000000000000" ||
                            impl_->gids.contains(id)))
            throw std::invalid_argument("Invalid or duplicate download GID");
        const auto hash = task->status_.hash_;
        if (!impl_->adding.insert(hash).second)
            throw bt::Error(ExitCode::duplicate_info_hash, "Torrent being added");
        struct Guard
        {
                Impl& impl;
                const std::string& hash;
                ~Guard() { impl.adding.erase(hash); }
        } guard{*impl_, hash};
        const bool localFile = bytes.empty() && !origin.empty() && !origin.starts_with("magnet:");
        std::optional<storage::ResumeRecord> prior;
        if (!id.empty())
            prior = co_await impl_->db.asyncFindByGid(id);
        else if (localFile)
        {
            std::string key;
            co_await impl_->pool.asyncRun([&] { key = btKey(task->status_, opts); });
            prior = co_await impl_->db.asyncFindByPrimaryPath(std::move(key));
        }
        if (prior)
        {
            if (!localFile)
                throw bt::Error(ExitCode::duplicate_download, "GID already stored");
            co_await impl_->pool.asyncRun([&] { task = restoreBt(*prior, opts, task); });
            checkDiscoveryBinding(*task, opts);
        }
        else
        {
            if (id.empty())
                do
                {
                    id = generateGid();
                }
                while (impl_->gids.contains(id) || id == "0000000000000000");
            opts.put(PrefId::gid, id);
            // Decide on the engine executor, before the first checkpoint. Restored
            // tasks retain the owner chosen from their checkpoint instead.
            if (task->native_ &&
                magnetPortConflict(*task, opts, bt_session_ || impl_->demand.legacy_active))
            {
                task->native_ = false;
                task->native_file_.reset();
                task->skipped_trackers_.clear();
                checkDiscoveryBinding(*task, opts);
            }
            co_await saveBt(*task, opts,
                            opts.getBool(PrefId::pause) ? storage::PersistedTaskState::paused
                                                        : storage::PersistedTaskState::waiting,
                            impl_->pool, impl_->db);
        }
        if (impl_->stop || (!parent.empty() && impl_->find(parent).pending_))
        {
            if (!prior)
                co_await impl_->db.asyncDeleteTask(task->db_id_);
            co_return std::string{};
        }
        std::vector<std::string> uris;
        if (!origin.empty())
            uris.push_back(std::move(origin));
        auto gid = enqueue({std::move(uris), std::move(opts), std::move(task)});
        impl_->items.back().following_ = std::move(parent);
        co_return gid;
#else
        throw std::invalid_argument("BitTorrent disabled");
        co_return std::string{};
#endif
    }
    void DownloadEngine::queryTorrent(std::string_view gid, bool peers) const
    {
#if defined(ARIA2_NEXT_ENABLE_BT)
        const auto& item = impl_->find(gid);
        if (bt_session_ && item.request_.torrent_ && !item.request_.torrent_->native_ &&
            item.state_ == State::active)
            bt_session_->query(*item.request_.torrent_, peers);
#else
        (void)gid;
        (void)peers;
#endif
    }
    auto DownloadEngine::addMetalink(std::string document, option::OptionStore opts,
                                     std::string parent)
        -> boost::cobalt::promise<std::vector<std::string>>
    {
        std::vector<option::DownloadRequest> requests;
        co_await impl_->pool.asyncRun([&] { requests = metalink::parse(document, opts); });
        std::vector<std::string> gids;
        if (impl_->stop || (!parent.empty() && impl_->find(parent).pending_))
            co_return gids;
        for (auto& req : requests)
            gids.push_back(enqueue(std::move(req)));
        co_return gids;
    }
    auto DownloadEngine::asyncRun(std::vector<std::string> uris) -> boost::cobalt::promise<ExitCode>
    {
        auto& [opts, pool, db, limiter, stop, items, waiting, gids, active_paths, stats, cookies,
               wake, listener, results, deleted, adding, pending_conf_updates, conf_write_in_flight,
               demand] = *impl_;
        if (!opts.isBlank(PrefId::server_stat_if))
        {
            auto data = co_await util::asyncReadFile(
                pool, util::pathFromUtf8(opts.getView(PrefId::server_stat_if)));
            if (data && !data->empty())
                stats.load({reinterpret_cast<const char*>(data->data()), data->size()},
                           opts.getInt64(PrefId::server_stat_timeout));
        }
        if (!opts.isBlank(PrefId::load_cookies))
            co_await cookies.asyncLoadFromFile(pool,
                                               std::string(opts.getView(PrefId::load_cookies)));
        auto local = std::string(opts.getView(PrefId::metalink_file));
        if (local.empty() && uris.size() == 1 && uris.front().find("://") == std::string::npos &&
            (uris.front().ends_with(".meta4") || uris.front().ends_with(".metalink")))
        {
            local = std::move(uris.front());
            uris.clear();
        }
        if (local == "-")
        {
            std::string document;
            co_await pool.asyncRun(
                [&]
                {
                    std::array<char, 65536> buffer;
                    while (std::cin.read(buffer.data(), buffer.size()) || std::cin.gcount())
                    {
                        auto n = static_cast<size_t>(std::cin.gcount());
                        if (document.size() + n > util::default_max_whole_file_bytes)
                            throw std::invalid_argument("Metalink document too large");
                        document.append(buffer.data(), n);
                    }
                    if (std::cin.bad())
                        throw std::runtime_error("Cannot read Metalink from stdin");
                });
            co_await addMetalink(std::move(document), opts);
        }
        else if (!local.empty())
        {
            auto bytes = co_await util::asyncReadFile(pool, util::pathFromUtf8(local));
            if (!bytes)
                throw std::invalid_argument("Cannot read Metalink file");
            co_await addMetalink(
                std::string(reinterpret_cast<const char*>(bytes->data()), bytes->size()), opts);
        }
        try
        {
            if (!opts.isBlank(PrefId::torrent_file))
                co_await addTorrent({}, opts, {}, std::string(opts.getView(PrefId::torrent_file)));
            std::vector<std::string> direct;
            for (auto& uri : uris)
            {
                if (torrentUri(uri))
                    co_await addTorrent({}, opts, {}, std::move(uri));
                else
                    direct.push_back(std::move(uri));
            }
            if (!direct.empty())
                enqueue({std::move(direct), opts, {}});
        }
        catch (const bt::Error& ex)
        {
            A2_LOG_ERROR("{}", ex.what());
            co_return ex.code_;
        }
        auto globals = std::make_shared<option::OptionStore>(opts);
        globals->put(PrefId::out, "");
        globals->put(PrefId::gid, "");
        std::optional<option::InputFileReader> reader;
        if (!opts.isBlank(PrefId::input_file))
            reader.emplace(std::string(opts.getView(PrefId::input_file)), globals, stop);
        auto loadOne = [&]() -> boost::cobalt::promise<void>
        {
            auto request = co_await reader->asyncNext(pool);
            if (request)
            {
                auto paused = request->options_.getBool(PrefId::pause);
                std::string gid;
#if defined(ARIA2_NEXT_ENABLE_BT)
                if (request->uris_.size() == 1 && request->uris_.front().starts_with("bt-resume:"))
                {
                    auto id = std::string(request->options_.getView(PrefId::gid));
                    auto saved = co_await db.asyncFindByGid(id);
                    if (!saved || saved->protocol_ != "bt" ||
                        request->uris_.front() !=
                            "bt-resume:" + id + ":" + saved->options_.at("hash"))
                        throw std::invalid_argument("Missing or mismatched BitTorrent checkpoint");
                    co_await pool.asyncRun(
                        [&] { request->torrent_ = restoreBt(*saved, request->options_); });
                    checkDiscoveryBinding(*request->torrent_, request->options_);
                    checkDiscoveryPolicy(request->options_, opts);
                    request->uris_.clear();
                    if (!request->torrent_->location_.empty())
                        request->uris_.push_back(request->torrent_->location_);
                    gid = enqueue(std::move(*request));
                }
                else
#endif
                    if (request->uris_.size() == 1 && torrentUri(request->uris_.front()))
                    gid = co_await addTorrent({}, std::move(request->options_), {},
                                              std::move(request->uris_.front()));
                else
                    gid = enqueue(std::move(*request));
                if (paused)
                {
                    for (auto it = items.rbegin(); it != items.rend(); ++it)
                    {
                        co_await hook(*it, PrefId::on_download_pause, pool);
                        if (it->gid_ == gid)
                            break;
                    }
                }
            }
            else
                reader.reset();
        };
        if (!opts.getBool(PrefId::deferred_input))
            while (reader && (!stop || (!opts.isBlank(PrefId::save_session) &&
                                        opts.getView(PrefId::input_file) != "-")))
                co_await loadOne();
        std::uint64_t retired_bytes = 0;
        std::vector<Item*> active_items;
        std::map<Item*, std::uint64_t> paused_wire_bytes;
        std::size_t active = 0;
        std::size_t detached = 0;
        ExitCode last_error = ExitCode::finished;
        bool interrupted = false;
        auto limit = static_cast<std::size_t>(
            std::max<std::int64_t>(1, opts.getInt64(PrefId::max_concurrent_downloads)));
        DownloadIoPool io_pool(static_cast<std::size_t>(opts.getInt64(PrefId::io_threads)), limit);
        std::vector<std::shared_ptr<protocol::http::HttpConnectionPool>> http_pools;
        auto http_resources = std::make_shared<protocol::http::HttpPoolResources>();
#ifdef ARIA2_NEXT_HAVE_HTTP3
        AltSvcWriter alt_writer(*http_resources->alt_svc_, db);
        bool alt_svc_loaded = false;
#endif
        auto tls_sessions = std::make_shared<net::TlsSessionCacheRegistry>();
        std::vector<std::shared_ptr<net::DnsChannelPool>> dns_pools;
        auto target = limit;

#if defined(ARIA2_NEXT_ENABLE_BT)
        std::once_flag init;
        std::shared_ptr<bt::Session> startup;
        auto runTorrent = [&](Item& item, const option::OptionStore& options, bool& consuming,
                              bool listening) -> boost::cobalt::task<void>
        {
            auto& task = item.request_.torrent_;
            auto& st = task->status_;
            item.result_ = {};
            if (task->cached_metadata_)
            {
                item.runtime_.bytes_ = st.completed_;
                item.result_.total_bytes_ = item.result_.downloaded_bytes_ = st.total_;
                co_return;
            }
            auto cancelled = [&] { return item.pending_.has_value() || stop.load(); };
            auto finishMetadata = [&]() -> boost::cobalt::task<void>
            {
                auto& result = item.result_;
                auto& runtime = item.runtime_;
                co_await pool.asyncRun(
                    [&]
                    {
                        bt::exportMetadata(*task);
                        if (options.getBool(PrefId::bt_save_metadata))
                            bt::saveMetadata(options, st.hash_, task->metadata_);
                    });
                runtime.bytes_ = result.total_bytes_ = result.downloaded_bytes_ =
                    task->metadata_.size();
                runtime.total_ = result.total_bytes_;
                if (!cancelled() && !options.getBool(PrefId::bt_metadata_only))
                {
                    auto child = co_await addTorrent(std::move(task->metadata_), options, {},
                                                     task->location_, item.gid_);
                    if (!child.empty())
                        item.followed_by_.push_back(std::move(child));
                }
            };
            if (task->native_ && (st.metadata_ || task->pending_content_layers_))
            {
                co_await runNativeMetadata(item, options, demand.native, pool, db, stop);
                if (cancelled() || item.result_.exit_code_ != ExitCode::finished)
                    co_return;
                if (st.metadata_)
                {
                    co_await finishMetadata();
                    co_return;
                }
                // Content now owns a fully validated layout. Reserve paths and
                // checkpoint it under the existing GID before opening any file.
            }
            std::vector<std::string> names;
            const bool resume = task->planned_;
            auto global = opts;
            if (!task->native_ && !bt_session_ && demand.native.listener_.port())
            {
                const auto ports =
                    util::parseIntSegments(global.getView(PrefId::listen_port), {1, 65535});
                if (!ports || ports->size() != 1)
                    throw bt::Error(ExitCode::option_error,
                                    "BT requires one contiguous listen port range");
                auto [first, last] = ports->front();
                const auto taken = demand.native.listener_.port();
                if (first == last && first == taken && !demand.native.listener_.yieldPort())
                    throw bt::Error(ExitCode::network_problem,
                                    "BT listen port reserved by native seeding");
                if (first != last && taken >= first && taken <= last)
                {
                    if (first == taken)
                        ++first;
                    else
                        last = taken - 1;
                    global.put(PrefId::listen_port,
                               std::to_string(first) + "-" + std::to_string(last));
                }
            }
            if (!task->native_ && !bt_session_)
                co_await demand.native.dht_.reserveLegacy(global);
            co_await pool.asyncRun(
                [&]
                {
                    names = reserveTorrent(st, options, *active_paths, resume);
                    if (task->native_)
                        return;
                    try
                    {
                        std::call_once(init,
                                       [&] { startup = std::make_shared<bt::Session>(global); });
                    }
                    catch (...)
                    {
                        if (!resume)
                            active_paths->releaseGroup(item.gid_);
                        throw;
                    }
                });
            if (!resume)
            {
                task->release_ = [paths = active_paths, gid = item.gid_]
                { paths->releaseGroup(gid); };
                task->planned_ = true;
                for (std::size_t i = 0; i < names.size(); ++i)
                    st.files_[i].path_ = std::move(names[i]);
            }
            if (!st.restored_ && !resume)
                co_await saveBt(*task, options, storage::PersistedTaskState::active, pool, db);
            else if (!task->native_)
                co_await db.asyncMarkActive(task->db_id_);
            if (!task->native_ && !bt_session_)
            {
                bt_session_ = std::move(startup);
                auto exec = boost::cobalt::this_thread::get_executor();
                if (demand.mappings)
                    bt_session_->observeListen(
                        [service = demand.mappings.get()](bool udp, std::uint16_t port,
                                                          std::string local)
                        {
                            service->bound(udp ? bt::upnp::Source::legacyUdp
                                               : bt::upnp::Source::legacyTcp,
                                           port, std::move(local));
                        });
                bt_session_->notify(
                    [weak = std::weak_ptr(bt_session_), exec]
                    {
                        boost::asio::post(exec,
                                          [weak]
                                          {
                                              if (auto session = weak.lock())
                                                  session->poll();
                                          });
                    });
                bt_session_->poll();
                impl_->allocateRates(bt_session_.get());
            }
            if (cancelled())
            {
                item.result_.exit_code_ = ExitCode::in_progress;
                co_return;
            }
            auto& runtime = item.runtime_;
            if (!st.files_.empty())
            {
                auto selected = std::ranges::find(st.files_, true, &bt::File::selected_);
                if (selected == st.files_.end())
                    throw bt::Error(ExitCode::option_error, "No torrent files selected");
                runtime.output_path_ = selected->path_;
            }
            if (options.getView(PrefId::bt_backend) == "native")
                A2_LOG_INFO("[{}] BT backend {}", item.gid_,
                            task->native_ ? "native" : "libtorrent");
            auto completed = [&]() -> boost::cobalt::promise<void>
            {
                if (consuming)
                {
                    consuming = false;
                    if (task->native_)
                        --demand.native_count;
                    --demand.torrents;
                    impl_->allocateRates(bt_session_.get());
                }
                if (!task->notified_)
                {
                    task->notified_ = true;
                    if (!task->local_completion_ ||
                        options.getBool(PrefId::bt_enable_hook_after_hash_check))
                    {
                        impl_->emit("aria2.onBtDownloadComplete", item);
                        co_await hook(item, PrefId::on_bt_download_complete, pool);
                    }
                }
            };
            auto detach = [&]
            {
                if (options.getBool(PrefId::bt_detach_seed_only) && !task->detached_)
                {
                    task->detached_ = true;
                    ++detached;
                    wake.cancel();
                }
            };
            auto* mappings = (st.metadata_ || options.getBool(PrefId::hash_check_only))
                                 ? nullptr
                                 : demand.mappings.get();
            const bool tcp = !task->native_ || listening;
            const bool udp = !st.private_ && options.getBool(PrefId::enable_dht);
            if (mappings)
                mappings->interest(task->native_, tcp, udp, true);
            boost::scope::scope_exit releaseMappings(
                [&]
                {
                    if (mappings)
                        mappings->interest(task->native_, tcp, udp, false);
                });
            if (task->native_)
            {
                const NativeEvents events{completed, detach, listening};
                co_await runNative(item, options, demand.native, pool, db, stop,
                                   resume || st.restored_, events);
                co_return;
            }
            boost::asio::steady_timer event(boost::cobalt::this_thread::get_executor());
            task->wake_ = [&] { event.cancel(); };
            struct ResetWake
            {
                    bt::Task& task;
                    ~ResetWake() { task.wake_ = {}; }
            } reset{*task};
            const auto baseline = runtime.received_.load();
            auto timeout = std::chrono::seconds(options.getInt64(PrefId::bt_stop_timeout));
            auto last = Clock::now();
            bool stopping = false, timed_out = false;
            const auto interval =
                std::chrono::seconds(options.getInt64(PrefId::auto_save_interval));
            auto next =
                interval.count() && !st.metadata_ ? last + interval : Clock::time_point::max();
            const SeedPolicy policy(options);
            bt_session_->start(task, options);
            for (;;)
            {
                if (runtime.bytes_ != static_cast<std::uint64_t>(st.completed_))
                    last = Clock::now();
                runtime.total_ = st.total_;
                runtime.bytes_ = st.completed_;
                runtime.received_ = std::max(runtime.received_.load(),
                                             baseline + static_cast<std::uint64_t>(st.received_));
                if (!task->checkpoint_error_.empty())
                {
                    A2_LOG_ERROR("[{}] BT checkpoint: {}", item.gid_, task->checkpoint_error_);
                    item.result_.error_message_ = std::exchange(task->checkpoint_error_, {});
                }
                if (task->checkpoint_)
                {
                    if (item.pending_ == TaskAction::remove)
                        task->checkpoint_.reset();
                    else
                    {
                        using Saved = storage::PersistedTaskState;
                        auto state = task->checkpoint_paused_ ? Saved::paused
                                     : st.seeding_            ? Saved::seeding
                                                              : Saved::active;
                        try
                        {
                            co_await saveBt(*task, options, state, pool, db);
                            item.result_.error_message_.clear();
                        }
                        catch (const std::exception& ex)
                        {
                            item.result_.error_message_ = ex.what();
                            A2_LOG_ERROR("[{}] BT checkpoint: {}", item.gid_, ex.what());
                        }
                    }
                    // Removal, a second save or a control request may have arrived during commit.
                    continue;
                }
                if (task->finished_)
                    break;
                auto due = next;
                if (!stopping && !cancelled() && st.seeding_)
                {
                    if (consuming || !task->notified_)
                    {
                        co_await completed();
                        continue;
                    }
                    if (policy.reached(*task))
                    {
                        stopping = true;
                        bt_session_->stop(*task, true);
                    }
                    else
                    {
                        detach();
                        due = std::min(due, policy.deadline(*task));
                    }
                }
                if (!st.seeding_ && timeout.count())
                    due = std::min(due, last + timeout);
                if (!stopping && (cancelled() || (!st.seeding_ && timeout.count() &&
                                                  Clock::now() - last >= timeout)))
                {
                    timed_out = !cancelled();
                    stopping = true;
                    bt_session_->stop(*task);
                }
                if (!stopping && Clock::now() >= next)
                {
                    bt_session_->checkpoint(*task);
                    next = Clock::now() + interval;
                    continue;
                }
                event.expires_at(stopping ? Clock::time_point::max() : due);
                (void)co_await boost::cobalt::as_tuple(event.async_wait(boost::cobalt::use_op));
            }
            auto& result = item.result_;
            result.exit_code_ = timed_out ? ExitCode::time_out : task->result_;
            if (timed_out || !task->error_.empty())
                result.error_message_ = timed_out ? "BitTorrent download stalled" : task->error_;
            result.output_path_ = runtime.output_path_;
            result.total_bytes_ = st.total_;
            result.downloaded_bytes_ = st.completed_;
            if (result.exit_code_ != ExitCode::finished || cancelled())
                co_return;
            if (!st.metadata_)
                co_return;
            co_await finishMetadata();
        };
#endif
        auto run = [&](Item& item, std::size_t thread_index) -> boost::cobalt::promise<void>
        {
#if defined(ARIA2_NEXT_ENABLE_BT)
            bool consuming = true;
            auto& count = item.request_.torrent_ ? demand.torrents : demand.direct;
            const bool is_native = item.request_.torrent_ && item.request_.torrent_->native_;
            const bool legacy = item.request_.torrent_ && !is_native;
            bool listening = false, required = false;
            if (is_native)
                ++demand.native_count;
            if (legacy)
                ++demand.legacy_active;
            if (++count == 1 || demand.native_count)
                impl_->allocateRates(bt_session_.get());
#endif
            try
            {
                co_await hook(item, PrefId::on_download_start, pool);
                const auto attempt_options = item.request_.options_;
#if defined(ARIA2_NEXT_ENABLE_BT)
                if (item.request_.torrent_)
                {
                    if (is_native && !item.request_.torrent_->status_.metadata_ &&
                        !attempt_options.getBool(PrefId::hash_check_only))
                    {
                        required = SeedPolicy(attempt_options).limit_ != 0;
                        listening = openNativePort(attempt_options, demand.native,
                                                   bt_session_ || demand.legacy_active);
                    }
                    impl_->allocateUploads(bt_session_.get());
                    co_await runTorrent(item, attempt_options, consuming, listening);
                }
                else
#endif
                {
                    StreamDownloadTask task(item.request_.uris_, attempt_options, pool, db, limiter,
                                            stop, &item.runtime_);
                    if (thread_index == 0)
                        item.result_ = co_await task.asyncRun();
                    else
                        item.result_ = co_await boost::cobalt::spawn(
                            io_pool.executor(thread_index), task.asyncRun(),
                            boost::asio::bind_allocator(
                                std::allocator<void>{},
                                boost::asio::bind_executor(io_pool.executor(0),
                                                           boost::cobalt::use_op)));
                    if (!item.pending_ && !stop && item.result_.exit_code_ == ExitCode::finished &&
                        !item.result_.manifest_uri_.empty())
                    {
                        auto doc = std::move(item.result_.manifest_body_);
                        if (attempt_options.getView(item.result_.torrent_manifest_
                                                        ? PrefId::follow_torrent
                                                        : PrefId::follow_metalink) != "mem")
                        {
                            auto bytes = co_await util::asyncReadFile(
                                pool, util::pathFromUtf8(item.result_.output_path_));
                            if (!bytes)
                                throw std::runtime_error("Cannot read downloaded metadata");
                            doc.assign(bytes->begin() == bytes->end()
                                           ? ""
                                           : reinterpret_cast<const char*>(bytes->data()),
                                       bytes->size());
                        }
                        auto child = attempt_options;
                        child.put(PrefId::gid, "");
                        child.put(PrefId::checksum, "");
                        if (item.result_.torrent_manifest_)
                        {
                            auto id = co_await addTorrent(std::move(doc), std::move(child), {},
                                                          item.result_.manifest_uri_, item.gid_);
                            if (!id.empty())
                                item.followed_by_.push_back(std::move(id));
                        }
                        else
                        {
                            child.put(PrefId::metalink_base_uri, item.result_.manifest_uri_);
                            item.followed_by_ =
                                co_await addMetalink(std::move(doc), std::move(child), item.gid_);
                        }
                    }
                }
            }
            catch (const bt::Error& ex)
            {
                item.result_.exit_code_ = ex.code_;
                item.result_.error_message_ = ex.what();
            }
            catch (const std::exception& ex)
            {
                item.result_.exit_code_ = stop ? ExitCode::in_progress : ExitCode::unknown_error;
                item.result_.error_message_ = ex.what();
            }
            if (!item.request_.torrent_ && !item.runtime_.replacement_origin_.empty() &&
                !item.pending_ && !stop && item.result_.exit_code_ != ExitCode::finished &&
                item.result_.exit_code_ != ExitCode::in_progress)
            {
                item.result_.error_message_ =
                    "Updated download link failed. Check the link and checkpoint before resuming.";
                item.pending_ = TaskAction::pause;
            }
            item.finishing_ = true;
#if defined(ARIA2_NEXT_ENABLE_BT)
            if (listening)
                co_await demand.native.listener_.close(required);
            if (legacy)
                --demand.legacy_active;
            if (consuming && is_native)
                --demand.native_count;
            if (consuming && (--count == 0 || is_native || demand.native_count))
                impl_->allocateRates(bt_session_.get());
            else if (listening || legacy)
                impl_->allocateUploads(bt_session_.get());
#endif
            if (auto& task = item.request_.torrent_; task)
            {
                if (std::exchange(task->detached_, false))
                    --detached;
                task->seeded_ = task->seedDuration();
                task->status_.seeding_ = false;
                task->status_.peers_.clear();
                task->status_.connections_ = task->status_.upload_speed_ = 0;
            }
            if (item.pending_ == TaskAction::pause)
            {
                co_await boost::asio::this_coro::reset_cancellation_state();
                co_await hook(item, PrefId::on_download_pause, pool);
            }
            // A remove may have superseded the pause while the hook ran.
            if (item.pending_ == TaskAction::pause)
            {
                if (!item.request_.torrent_ && !item.runtime_.output_path_.empty())
                    item.request_.options_.put(PrefId::out, item.runtime_.output_path_);
                item.runtime_.explicit_gid_ = true;
                item.pending_.reset();
                std::erase(active_items, &item);
                const auto paused_recv = item.runtime_.received_.load(std::memory_order_relaxed);
                retired_bytes += paused_recv;
                paused_wire_bytes[&item] = paused_recv;
                // Keep bytes received since the last sample out of the next rate window.
                item.rate_ = 0;
                item.previous_wire_ = paused_recv;
                waiting.pause(item);
                impl_->emit("aria2.onDownloadPause", item);
                if (std::exchange(item.requeue_, false))
                    waiting.resume(item);
                if (!item.request_.torrent_)
                {
                    item.runtime_.http_pool_.reset();
                    item.runtime_.tls_sessions_.reset();
                    item.runtime_.dns_pool_.reset();
                    io_pool.release(thread_index);
                }
                --active;
                wake.cancel();
                co_return;
            }
            if (item.pending_ == TaskAction::remove)
                item.result_.exit_code_ = ExitCode::removed;
            if (auto& task = item.request_.torrent_;
                task && task->db_id_ &&
                (item.result_.exit_code_ == ExitCode::removed ||
                 (item.result_.exit_code_ == ExitCode::finished &&
                  !item.request_.options_.getBool(PrefId::force_save))))
                deleted.push_back(task->db_id_);
            releaseTorrent(item);
            auto code = item.result_.exit_code_;
            const bool failed = code != ExitCode::finished && code != ExitCode::removed &&
                                code != ExitCode::in_progress;
            if (code == ExitCode::in_progress)
                interrupted = true;
            else if (failed)
            {
                last_error = code;
                A2_LOG_ERROR("[{}] {}", item.gid_, item.result_.error_message_);
            }
            co_await boost::asio::this_coro::reset_cancellation_state();
            co_await hook(item,
                          code == ExitCode::finished ? PrefId::on_download_complete
                          : (code == ExitCode::in_progress || code == ExitCode::removed)
                              ? PrefId::on_download_stop
                              : PrefId::on_download_error,
                          pool);
            std::erase(active_items, &item);
            retired_bytes += item.runtime_.received_.load(std::memory_order_relaxed);
            item.rate_ = 0;
            item.state_ = State::finished;
            impl_->recordResult(item, failed);
            impl_->emit(code == ExitCode::finished ? "aria2.onDownloadComplete"
                        : code == ExitCode::removed || code == ExitCode::in_progress
                            ? "aria2.onDownloadStop"
                            : "aria2.onDownloadError",
                        item);
            if (!item.request_.torrent_)
            {
                item.runtime_.http_pool_.reset();
                item.runtime_.tls_sessions_.reset();
                item.runtime_.dns_pool_.reset();
                io_pool.release(thread_index);
            }
            --active;
            wake.cancel();
        };
        auto last_save = Clock::now(), last_display = last_save, last_summary = last_save;
        auto save_interval = std::chrono::seconds(opts.getInt64(PrefId::save_session_interval));
        auto session = std::string(opts.getView(PrefId::save_session));
        bool cancelled = false;
        auto prune = [&]
        {
            for (auto it = items.begin(); it != items.end();)
            {
                releaseFinishedJob(*it);
                if (!it->hidden_ || it->job_)
                {
                    ++it;
                    continue;
                }
                if (const auto pit = paused_wire_bytes.find(&*it); pit != paused_wire_bytes.end())
                {
                    paused_wire_bytes.erase(pit);
                }
                if (!it->archived_)
                    gids.erase(it->gid_);
                it = items.erase(it);
            }
        };
        std::exception_ptr failure;
        auto cleanup = [&]() -> boost::cobalt::promise<void>
        {
            while (!deleted.empty())
            {
                auto id = deleted.back();
                deleted.pop_back();
                try
                {
                    co_await db.asyncDeleteTask(id);
                }
                catch (const std::exception& ex)
                {
                    A2_LOG_ERROR("Cannot remove BT checkpoint: {}", ex.what());
                }
            }
        };
        std::uint64_t previous_bytes = 0;
        const auto watch_pid = static_cast<std::uint64_t>(
            std::max<std::int64_t>(0, opts.getInt64(PrefId::stop_with_process)));
        auto last_watch = Clock::time_point::min();
        auto check_watched_process = [&](Clock::time_point now)
        {
            if (watch_pid == 0U || stop)
                return;
            if (last_watch != Clock::time_point::min() &&
                now - last_watch < std::chrono::seconds(1))
                return;
            last_watch = now;
            if (!pal::isProcessAlive(watch_pid))
            {
                A2_LOG_NOTICE("Watched process {} exited; shutting down", watch_pid);
                stop = true;
                for (auto& item : items)
                    if (item.state_ == State::active && item.job_)
                        interrupt(item);
            }
        };
        try
        {
            while (active ||
                   (!stop && (reader || waiting.runnable || opts.getBool(PrefId::enable_rpc))))
            {
                check_watched_process(Clock::now());
                limit = static_cast<std::size_t>(opts.getInt64(PrefId::max_concurrent_downloads));
                if (!opts.getBool(PrefId::optimize_concurrent_downloads))
                    target = limit;
                if (!deleted.empty())
                    co_await cleanup();
                prune();
                while (!stop && active - detached < target)
                {
                    auto* item = waiting.take();
                    if (!item)
                    {
                        if (!reader)
                            break;
                        co_await loadOne();
                        continue;
                    }
                    auto thread_index = item->request_.torrent_ ? 0 : io_pool.acquire();
                    item->state_ = State::active;
                    item->executor_ = io_pool.executor(thread_index);
                    if (!item->request_.torrent_)
                    {
#ifdef ARIA2_NEXT_HAVE_HTTP3
                        if (!alt_svc_loaded &&
                            item->request_.options_.getBool(PrefId::enable_http3))
                        {
                            alt_svc_loaded = true;
                            co_await alt_writer.start();
                        }
#endif
                        if (http_pools.size() <= thread_index)
                            http_pools.resize(thread_index + 1);
                        if (!http_pools[thread_index])
                            http_pools[thread_index] =
                                protocol::http::createHttpConnectionPool(http_resources);
                        item->runtime_.http_pool_ = http_pools[thread_index];
                        item->runtime_.tls_sessions_ = tls_sessions;
                        if (dns_pools.size() <= thread_index)
                        {
                            dns_pools.resize(thread_index + 1);
                        }
                        auto& dns_pool = dns_pools.at(thread_index);
                        if (!dns_pool)
                        {
                            dns_pool = net::makeDnsChannelPool(io_pool.executor(thread_index));
                        }
                        item->runtime_.dns_pool_ = dns_pool;
                    }
                    item->runtime_.stopping_ = std::make_shared<bool>(false);
                    item->runtime_.eta_tail_split_.store(
                        item->request_.options_.getBool(PrefId::enable_eta_tail_split),
                        std::memory_order_relaxed);
                    item->finishing_ = false;
                    if (const auto pit = paused_wire_bytes.find(item);
                        pit != paused_wire_bytes.end())
                    {
                        retired_bytes -= std::min(retired_bytes, pit->second);
                        paused_wire_bytes.erase(pit);
                    }
                    active_items.push_back(item);
                    impl_->emit("aria2.onDownloadStart", *item);
                    ++active;
                    item->job_.emplace(run(*item, thread_index));
                }
                if (!active)
                {
                    if (!stop && opts.getBool(PrefId::enable_rpc) && !waiting.runnable && !reader)
                    {
                        if (watch_pid > 0U)
                            wake.expires_after(std::chrono::seconds(1));
                        else
                            wake.expires_at(Clock::time_point::max());
                        (void)co_await boost::cobalt::as_tuple(
                            wake.async_wait(boost::cobalt::use_op));
                        check_watched_process(Clock::now());
                    }
                    continue;
                }
                if (stop && !cancelled)
                {
                    cancelled = true;
                    for (auto& item : items)
                        if (item.state_ == State::active && item.job_)
                            interrupt(item);
                }
                const bool need_1hz = (!opts.getBool(PrefId::quiet) &&
                                       (opts.getBool(PrefId::show_console_readout) ||
                                        opts.getInt64(PrefId::summary_interval) > 0)) ||
                                      opts.getBool(PrefId::optimize_concurrent_downloads)
#if defined(ARIA2_NEXT_ENABLE_BT)
                                      || demand.torrents > 0 || demand.native.listener_.port() != 0
#endif
                    ;
                auto next_due = Clock::time_point::max();
                if (need_1hz)
                    next_due = std::min(next_due, last_display + std::chrono::seconds(1));
                if (!session.empty() && save_interval.count() > 0)
                    next_due = std::min(next_due, last_save + save_interval);
                if (watch_pid > 0U)
                {
                    const auto watch_due = last_watch == Clock::time_point::min()
                                               ? Clock::now()
                                               : (last_watch + std::chrono::seconds(1));
                    next_due = std::min(next_due, watch_due);
                }
                wake.expires_at(next_due);
                (void)co_await boost::cobalt::as_tuple(wake.async_wait(boost::cobalt::use_op));
                auto now = Clock::now();
                check_watched_process(now);
                if (need_1hz && now - last_display >= std::chrono::seconds(1))
                {
#if defined(ARIA2_NEXT_ENABLE_BT)
                    if (bt_session_)
                        bt_session_->update();
#endif
                    std::uint64_t bytes = retired_bytes;
#if defined(ARIA2_NEXT_ENABLE_BT)
                    bool has_seeding = false;
#endif
                    const double dt = std::chrono::duration<double>(now - last_display).count();
                    for (auto* item_ptr : active_items)
                    {
                        auto& item = *item_ptr;
                        const auto received =
                            item.runtime_.received_.load(std::memory_order_relaxed);
                        bytes += received;
                        item.rate_ = static_cast<double>(received - item.previous_wire_) / dt;
                        item.previous_wire_ = received;
#if defined(ARIA2_NEXT_ENABLE_BT)
                        const auto& task = item.request_.torrent_;
                        if (task && task->status_.seeding_)
                            has_seeding = true;
                        if (demand.torrents)
                            (task ? demand.bt_rate : demand.direct_rate) += item.rate_;
                        if (task && task->sample_peers_)
                            task->sample_peers_(now);
#endif
                    }
#if defined(ARIA2_NEXT_ENABLE_BT)
                    impl_->updateSeedPressure(now, has_seeding);
                    if (demand.torrents)
                        impl_->allocateRates(bt_session_.get(), true);
                    if ((demand.native.listener_.port() || demand.native_count) &&
                        demand.legacy_active)
                        impl_->allocateUploads(bt_session_.get());
#endif
                    auto speed = static_cast<double>(bytes - previous_bytes) / dt;
                    previous_bytes = bytes;
                    last_display = now;
                    if (opts.getBool(PrefId::optimize_concurrent_downloads) && speed > 0)
                    {
                        target = static_cast<std::size_t>(std::clamp(
                            opts.getDouble(PrefId::optimize_concurrent_downloads_coeffa) +
                                opts.getDouble(PrefId::optimize_concurrent_downloads_coeffb) *
                                    std::log10(speed * 8 / 1e6),
                            1.0, static_cast<double>(limit)));
                    }
                    const auto interval =
                        std::chrono::seconds(opts.getInt64(PrefId::summary_interval));
                    bool summary = interval.count() > 0 && now - last_summary >= interval;
                    if (summary)
                        last_summary = now;
                    if (!opts.getBool(PrefId::quiet) &&
                        (opts.getBool(PrefId::show_console_readout) || summary))
                    {
                        app::renderProgress(opts, snapshot(), active, waiting.runnable, speed,
                                            summary);
                    }
                }
                if (!session.empty() && save_interval.count() > 0 &&
                    now - last_save >= save_interval)
                {
                    co_await saveSession(items, waiting.order, results.archive, pool, session);
                    last_save = now;
                }
            }
        }
        catch (...)
        {
            failure = std::current_exception();
            stop = true;
            for (auto& item : items)
                if (item.state_ == State::active && item.job_)
                    interrupt(item);
        }
        prune();
        for (auto& item : items)
            if (!item.editing_sources_ && item.replacement_)
                invalidateReplacement(item);
        while (validations_ || std::ranges::any_of(items, &Item::editing_sources_))
        {
            wake.expires_at(Clock::time_point::max());
            (void)co_await boost::cobalt::as_tuple(wake.async_wait(boost::cobalt::use_op));
        }
        for (auto& item : items)
            if (item.job_)
                co_await std::move(*item.job_);
#ifdef ARIA2_NEXT_HAVE_HTTP3
        co_await alt_writer.finish();
#endif
        for (std::size_t i = 0; i < http_pools.size(); ++i)
        {
            auto pool_ptr = std::move(http_pools[i]);
            auto dns = i < dns_pools.size() ? std::move(dns_pools.at(i)) : nullptr;
            if (!pool_ptr)
                continue;
            if (i == 0)
            {
                protocol::http::clearHttpConnectionPool(*pool_ptr);
                if (dns)
                {
                    net::closeDnsChannelPool(*dns);
                }
            }
            else
            {
                auto clear_task =
                    [](std::allocator_arg_t, std::pmr::polymorphic_allocator<>,
                       std::shared_ptr<protocol::http::HttpConnectionPool> pool_to_clear,
                       std::shared_ptr<net::DnsChannelPool> dns_to_clear)
                    -> boost::cobalt::task<void>
                {
                    protocol::http::clearHttpConnectionPool(*pool_to_clear);
                    if (dns_to_clear)
                    {
                        net::closeDnsChannelPool(*dns_to_clear);
                    }
                    co_return;
                };
                co_await boost::cobalt::spawn(
                    io_pool.executor(i),
                    clear_task(std::allocator_arg, std::pmr::new_delete_resource(),
                               std::move(pool_ptr), std::move(dns)),
                    boost::asio::bind_allocator(
                        std::allocator<void>{},
                        boost::asio::bind_executor(io_pool.executor(0), boost::cobalt::use_op)));
            }
        }
        try
        {
            co_await cleanup();
            if (!failure)
                co_await saveSession(items, waiting.order, results.archive, pool, session);
        }
        catch (...)
        {
            failure = std::current_exception();
        }
#if defined(ARIA2_NEXT_ENABLE_BT)
        if (demand.mappings)
            co_await demand.mappings->shutdown();
        co_await demand.native.lpd_.shutdown();
        co_await demand.native.dht_.shutdown();
        if (bt_session_ || startup)
        {
            auto session_to_close = bt_session_ ? std::move(bt_session_) : std::move(startup);
            co_await pool.asyncRun([&] { session_to_close.reset(); });
        }
#endif
        if (failure)
            std::rethrow_exception(failure);
        if (!opts.isBlank(PrefId::server_stat_of))
        {
            auto text = stats.serialize();
            auto data = std::as_bytes(std::span(text));
            co_await util::asyncWriteFileAtomic(
                pool, util::pathFromUtf8(opts.getView(PrefId::server_stat_of)),
                {data.begin(), data.end()});
        }
        if (!opts.isBlank(PrefId::save_cookies))
            co_await cookies.asyncSaveToNetscapeFile(
                pool, std::string(opts.getView(PrefId::save_cookies)));
        if (!opts.getBool(PrefId::quiet) && opts.getView(PrefId::download_result) != "hide")
        {
            auto& out = opts.getBool(PrefId::stderr_redirect) ? std::cerr : std::cout;
            const bool full = opts.getView(PrefId::download_result) == "full";
            out << "GID               Status  Code  Path or URI\n";
            for (const auto& item : items)
            {
                if (item.state_ != State::finished && !full)
                    continue;
                auto code = item.result_.exit_code_;
                const auto status = item.state_ == State::paused    ? "PAUSED"
                                    : item.state_ == State::waiting ? "WAIT"
                                    : code == ExitCode::finished    ? "OK"
                                    : code == ExitCode::in_progress ? "INPR"
                                                                    : "ERR";
                std::string_view display = item.runtime_.output_path_;
                if (display.empty() && !item.request_.uris_.empty())
                {
                    display = item.request_.uris_.front();
                    if (!item.runtime_.replacement_origin_.empty())
                        display = display.substr(0, display.find_first_of("?#"));
                }
                out << item.gid_ << "  " << status << "  " << static_cast<int>(code) << "  "
                    << display << '\n';
                if (full)
                {
                    out << "  " << item.runtime_.bytes_.load() << " bytes";
                    if (item.runtime_.total_)
                        out << " / " << *item.runtime_.total_;
                    if (!item.result_.error_message_.empty())
                        out << "  " << item.result_.error_message_;
                    out << '\n';
                }
            }
        }
        interrupted |= std::ranges::any_of(items, [](const Item& item)
                                           { return item.state_ == State::paused; });
        if (opts.getBool(PrefId::enable_rpc) && stop)
        {
            for (const auto* item : results.history)
                results.rememberError(*item);
            if (results.error != ExitCode::finished)
                co_return results.error;
            co_return interrupted ? ExitCode::in_progress : ExitCode::finished;
        }
        co_return last_error != ExitCode::finished ? last_error
        : interrupted || stop                      ? ExitCode::in_progress
                                                   : ExitCode::finished;
    }
} // namespace aria2_next::core
