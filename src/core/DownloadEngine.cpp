#include "core/DownloadEngine.hpp"
#include "app/ConsoleProgress.hpp"
#include "core/DownloadIoPool.hpp"
#include "core/SessionFile.hpp"
#include "metalink/Metalink.hpp"
#include "option/InputFileReader.hpp"
#include "pal/HookProcess.hpp"
#include "util/AsyncFile.hpp"
#include "util/Log.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <deque>
#include <iomanip>
#include <iostream>
#include <list>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>

#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/result.hpp>
#include <boost/cobalt/spawn.hpp>
#include <boost/cobalt/this_thread.hpp>

namespace aria2_next::core
{
    namespace
    {
        using option::PrefId;
        using Clock = std::chrono::steady_clock;
        using State = DownloadState;
        using Item = DownloadItem;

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
            std::deque<Item*> waiting;
            std::set<std::string> gids;
            OutputReservations active_paths;
            segment::ServerStat stats;
            protocol::http::CookieStore cookies;
            boost::asio::steady_timer wake{boost::cobalt::this_thread::get_executor()};
            Listener listener;
            std::size_t finished_count = 0;
            Item& find(std::string_view gid)
            {
                if (gid.empty() || gid.size() > 16 || !util::isValidHex(gid))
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
        for (const auto& item : impl_->items)
        {
            if (item.hidden_)
                continue;
            std::lock_guard lock(item.runtime_.metadata_mutex_);
            result.push_back({item.gid_, item.state_, item.runtime_.total_,
                              item.runtime_.bytes_.load(), item.rate_, item.runtime_.output_path_,
                              item.result_.exit_code_, item.followed_by_});
        }
        // Match RPC queue order even after a position change.
        std::vector<DownloadSnapshot> ordered;
        std::map<std::string_view, std::size_t> positions;
        for (std::size_t i = 0; i < result.size(); ++i)
            if (result[i].state_ == State::waiting)
                positions.emplace(result[i].gid_, i);
        for (auto* item : impl_->waiting)
            ordered.push_back(result.at(positions.at(item->gid_)));
        for (auto& entry : result)
            if (entry.state_ != State::waiting)
                ordered.push_back(std::move(entry));
        return ordered;
    }
    std::size_t DownloadEngine::finishedCount() const noexcept { return impl_->finished_count; }
    void DownloadEngine::setListener(Listener listener) { impl_->listener = std::move(listener); }
    const option::OptionStore& DownloadEngine::options(std::string_view gid) const
    {
        return gid.empty() ? impl_->opts : impl_->find(gid).request_.options_;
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
    std::vector<std::string> DownloadEngine::sources(std::string_view gid) const
    {
        return impl_->find(gid).request_.uris_;
    }
    void DownloadEngine::setOptions(std::string_view gid, option::OptionStore opts)
    {
        if (gid.empty())
        {
            auto changed = [&](PrefId id) { return opts.getInt64(id) != impl_->opts.getInt64(id); };
            if (changed(PrefId::max_overall_download_limit))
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
            rpc_defaults_.reset();
        }
        else
        {
            auto& item = impl_->find(gid);
            if (item.state_ == State::finished)
                throw std::invalid_argument("Task has finished");
            if (item.state_ == State::active)
            {
                control(gid, TaskAction::pause);
                item.requeue_ = true;
            }
            item.request_.options_ = std::move(opts);
        }
        impl_->wake.cancel();
    }
    std::size_t DownloadEngine::move(std::string_view gid, std::int64_t pos, std::string_view how)
    {
        auto& item = impl_->find(gid);
        auto& q = impl_->waiting;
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
        auto hide = [](Item& item)
        {
            if (item.state_ != State::finished)
                throw std::invalid_argument("Task is not stopped");
            item.hidden_ = true;
        };
        impl_->wake.cancel();
        if (!gid.empty())
            hide(impl_->find(gid));
        else
            for (auto& item : impl_->items)
                if (item.state_ == State::finished)
                    hide(item);
    }
    boost::cobalt::promise<void> DownloadEngine::persist()
    {
        auto path = impl_->opts.getView(PrefId::save_session);
        if (path.empty())
            throw std::invalid_argument("No session file configured");
        co_await saveSession(impl_->items, impl_->pool, std::string(path));
    }
    std::string DownloadEngine::control(std::string_view gid, TaskAction action)
    {
        auto& item = impl_->find(gid);
        if (action == TaskAction::resume)
        {
            if (item.pending_ == TaskAction::pause)
                item.requeue_ = true;
            else if (item.state_ == State::paused)
            {
                item.state_ = State::waiting;
                impl_->waiting.push_back(&item);
            }
            else
                throw std::invalid_argument("Task is not paused");
        }
        else if (item.state_ == State::active && !item.finishing_ && !item.pending_)
        {
            item.pending_ = action;
            // Queue the flag before Cobalt forwards cancellation to the same executor.
            boost::asio::dispatch(*item.executor_,
                                  [flag = item.runtime_.stopping_] { *flag = true; });
            if (item.job_)
                item.job_->cancel();
        }
        else if (item.state_ == State::waiting ||
                 (item.state_ == State::paused && action == TaskAction::remove))
        {
            std::erase(impl_->waiting, &item);
            item.state_ = action == TaskAction::pause ? State::paused : State::finished;
            if (action == TaskAction::remove)
            {
                ++impl_->finished_count;
                item.result_.exit_code_ = ExitCode::removed;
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
               wake, listener, finished_count] = *impl_;
        std::string first_gid;
        auto add = [&](std::vector<std::string> sources)
        {
            auto gid = util::toLowerAscii(req.options_.getView(PrefId::gid));
            if (gid.empty())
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
            item.self_ = std::prev(items.end());
            item.request_ = {std::move(sources), req.options_};
            item.gid_ = gid;
            item.request_.options_.put(PrefId::gid, gid);
            auto integrity = req.options_.getView(PrefId::metalink_integrity);
            auto size = util::parseInt64(integrity.substr(0, integrity.find(' ')));
            if (size && *size >= 0)
                item.runtime_.total_ = static_cast<uint64_t>(*size);
            item.runtime_.stop_ = &stop;
            item.runtime_.stats_ = &stats;
            item.runtime_.cookies_ = &cookies;
            item.runtime_.active_paths_ = &active_paths;
            if (first_gid.empty())
                first_gid = gid;
            if (item.request_.options_.getBool(PrefId::pause))
            {
                item.state_ = State::paused;
            }
            else
                waiting.push_back(&item);
        };
        if (req.uris_.empty())
            throw std::invalid_argument("Empty URI group");
        if (req.options_.getBool(PrefId::force_sequential))
        {
            for (auto& uri : req.uris_)
                add({std::move(uri)});
        }
        else
            add(std::move(req.uris_));
        wake.cancel();
        return first_gid;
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
               wake, listener, finished_count] = *impl_;
        if (!opts.isBlank(PrefId::server_stat_if))
        {
            auto data = co_await util::asyncReadFile(
                pool, std::filesystem::u8path(opts.getView(PrefId::server_stat_if)));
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
            auto bytes = co_await util::asyncReadFile(pool, std::filesystem::u8path(local));
            if (!bytes)
                throw std::invalid_argument("Cannot read Metalink file");
            co_await addMetalink(
                std::string(reinterpret_cast<const char*>(bytes->data()), bytes->size()), opts);
        }
        if (!uris.empty())
            enqueue({std::move(uris), opts});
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
                auto gid = enqueue(std::move(*request));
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
        std::deque<std::list<Item>::iterator> history;
        std::deque<std::list<Item>::iterator> discard;
        std::uint64_t retired_bytes = 0;
        const auto max_history =
            static_cast<std::size_t>(opts.getInt64(PrefId::max_download_result));
        std::size_t active = 0;
        ExitCode last_error = ExitCode::finished;
        bool interrupted = false;
        auto limit = static_cast<std::size_t>(
            std::max<std::int64_t>(1, opts.getInt64(PrefId::max_concurrent_downloads)));
        DownloadIoPool io_pool(static_cast<std::size_t>(opts.getInt64(PrefId::io_threads)), limit);
        auto target = limit;

        auto run = [&](Item& item, std::size_t thread_index) -> boost::cobalt::promise<void>
        {
            try
            {
                co_await hook(item, PrefId::on_download_start, pool);
                const auto attempt_options = item.request_.options_;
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
                    if (attempt_options.getView(PrefId::follow_metalink) != "mem")
                    {
                        auto bytes = co_await util::asyncReadFile(
                            pool, std::filesystem::u8path(item.result_.output_path_));
                        if (!bytes)
                            throw std::runtime_error("Cannot read downloaded Metalink");
                        doc.assign(bytes->begin() == bytes->end()
                                       ? ""
                                       : reinterpret_cast<const char*>(bytes->data()),
                                   bytes->size());
                    }
                    auto child = attempt_options;
                    child.put(PrefId::gid, "");
                    child.put(PrefId::checksum, "");
                    child.put(PrefId::metalink_base_uri, item.result_.manifest_uri_);
                    item.followed_by_ =
                        co_await addMetalink(std::move(doc), std::move(child), item.gid_);
                }
            }
            catch (const std::exception& ex)
            {
                item.result_.exit_code_ = stop ? ExitCode::in_progress : ExitCode::unknown_error;
                item.result_.error_message_ = ex.what();
            }
            item.finishing_ = true;
            if (item.pending_ == TaskAction::pause)
            {
                co_await boost::asio::this_coro::reset_cancellation_state();
                co_await hook(item, PrefId::on_download_pause, pool);
                if (!item.runtime_.output_path_.empty())
                    item.request_.options_.put(PrefId::out, item.runtime_.output_path_);
                item.pending_.reset();
                item.state_ = State::paused;
                impl_->emit("aria2.onDownloadPause", item);
                if (item.requeue_)
                {
                    item.requeue_ = false;
                    item.state_ = State::waiting;
                    waiting.push_back(&item);
                }
                io_pool.release(thread_index);
                --active;
                wake.cancel();
                co_return;
            }
            if (item.pending_ == TaskAction::remove)
                item.result_.exit_code_ = ExitCode::removed;
            auto code = item.result_.exit_code_;
            if (code == ExitCode::in_progress)
                interrupted = true;
            else if (code != ExitCode::finished && code != ExitCode::removed)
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
            item.state_ = State::finished;
            ++finished_count;
            impl_->emit(code == ExitCode::finished ? "aria2.onDownloadComplete"
                        : code == ExitCode::removed || code == ExitCode::in_progress
                            ? "aria2.onDownloadStop"
                            : "aria2.onDownloadError",
                        item);
            if ((code == ExitCode::finished &&
                 !item.request_.options_.getBool(PrefId::force_save)) ||
                !opts.getBool(PrefId::keep_unfinished_download_result))
            {
                history.push_back(item.self_);
                while (history.size() > max_history)
                {
                    discard.push_back(history.front());
                    history.pop_front();
                }
            }
            io_pool.release(thread_index);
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
                if (!it->hidden_)
                {
                    ++it;
                    continue;
                }
                std::erase(history, it);
                std::erase(discard, it);
                retired_bytes += it->runtime_.received_;
                gids.erase(it->gid_);
                it = items.erase(it);
            }
            while (!discard.empty())
            {
                auto it = discard.front();
                discard.pop_front();
                retired_bytes += it->runtime_.received_;
                gids.erase(it->gid_);
                items.erase(it);
            }
        };
        std::exception_ptr failure;
        std::uint64_t previous_bytes = 0;
        try
        {
            while (active ||
                   (!stop && (reader || !waiting.empty() || opts.getBool(PrefId::enable_rpc))))
            {
                limit = static_cast<std::size_t>(opts.getInt64(PrefId::max_concurrent_downloads));
                if (!opts.getBool(PrefId::optimize_concurrent_downloads))
                    target = limit;
                prune();
                while (!stop && active < target)
                {
                    if (waiting.empty())
                    {
                        if (!reader)
                            break;
                        co_await loadOne();
                        continue;
                    }
                    auto* item = waiting.front();
                    waiting.pop_front();
                    auto thread_index = io_pool.acquire();
                    item->state_ = State::active;
                    item->executor_ = io_pool.executor(thread_index);
                    item->runtime_.stopping_ = std::make_shared<bool>(false);
                    item->finishing_ = false;
                    impl_->emit("aria2.onDownloadStart", *item);
                    ++active;
                    item->job_.emplace(run(*item, thread_index));
                }
                if (!active)
                {
                    if (!stop && opts.getBool(PrefId::enable_rpc) && waiting.empty() && !reader)
                    {
                        wake.expires_at(Clock::time_point::max());
                        (void)co_await boost::cobalt::as_tuple(
                            wake.async_wait(boost::cobalt::use_op));
                    }
                    continue;
                }
                if (stop && !cancelled)
                {
                    cancelled = true;
                    for (auto& item : items)
                        if (item.state_ == State::active && item.job_)
                            item.job_->cancel();
                }
                wake.expires_after(std::chrono::milliseconds(200));
                (void)co_await boost::cobalt::as_tuple(wake.async_wait(boost::cobalt::use_op));
                auto now = Clock::now();
                if (now - last_display >= std::chrono::seconds(1))
                {
                    std::uint64_t bytes = retired_bytes;
                    for (auto& item : items)
                    {
                        const auto received =
                            item.runtime_.received_.load(std::memory_order_relaxed);
                        bytes += received;
                        item.rate_ = static_cast<double>(received - item.previous_wire_) /
                                     std::chrono::duration<double>(now - last_display).count();
                        item.previous_wire_ = received;
                    }
                    auto speed = static_cast<double>(bytes - previous_bytes) /
                                 std::chrono::duration<double>(now - last_display).count();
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
                        app::renderProgress(opts, snapshot(), active, waiting.size(), speed,
                                            summary);
                    }
                }
                if (!session.empty() && save_interval.count() > 0 &&
                    now - last_save >= save_interval)
                {
                    co_await saveSession(items, pool, session);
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
                    item.job_->cancel();
        }
        prune();
        for (auto& item : items)
            if (item.job_)
                co_await std::move(*item.job_);
        if (failure)
            std::rethrow_exception(failure);
        co_await saveSession(items, pool, session);
        if (!opts.isBlank(PrefId::server_stat_of))
        {
            auto text = stats.serialize();
            auto data = std::as_bytes(std::span(text));
            co_await util::asyncWriteFileAtomic(
                pool, std::filesystem::u8path(opts.getView(PrefId::server_stat_of)),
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
                out << item.gid_ << "  " << status << "  " << static_cast<int>(code) << "  "
                    << (item.runtime_.output_path_.empty() ? item.request_.uris_.front()
                                                           : item.runtime_.output_path_)
                    << '\n';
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
        if (opts.getBool(PrefId::enable_rpc) && stop && !interrupted)
            co_return ExitCode::finished;
        co_return last_error != ExitCode::finished ? last_error
        : interrupted || stop                      ? ExitCode::in_progress
                                                   : ExitCode::finished;
    }
} // namespace aria2_next::core
