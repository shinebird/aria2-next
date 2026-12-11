#include "core/DownloadEngine.hpp"
#include "app/ConsoleProgress.hpp"
#include "core/DownloadIoPool.hpp"
#include "core/SessionFile.hpp"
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
        auto hook(Item& item, PrefId event, BlockingPool& pool) -> boost::cobalt::promise<void>
        {
            const auto& opts = item.request_.options_;
            auto cmd = opts.getView(event);
            if (cmd.empty() &&
                (event == PrefId::on_download_complete || event == PrefId::on_download_error))
                cmd = opts.getView(PrefId::on_download_stop);
            if (cmd.empty())
                co_return;
            try
            {
                co_await pool.asyncRun(
                    [&]
                    { pal::launchHook(std::string(cmd), item.gid_, item.runtime_.output_path_); });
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
    };
    DownloadEngine::DownloadEngine(const option::OptionStore& options, BlockingPool& pool,
                                   storage::ResumeDatabase& db, RateLimiter& limiter,
                                   std::atomic<bool>& stop)
        : impl_(std::make_unique<Impl>(options, pool, db, limiter, stop))
    {
    }
    DownloadEngine::~DownloadEngine() = default;
    void DownloadEngine::requestStop() noexcept { impl_->stop = true; }
    auto DownloadEngine::snapshot() const -> std::vector<DownloadSnapshot>
    {
        std::vector<DownloadSnapshot> result;
        for (const auto& item : impl_->items)
        {
            std::lock_guard lock(item.runtime_.metadata_mutex_);
            result.push_back({item.gid_, item.state_, item.runtime_.total_,
                              item.runtime_.bytes_.load(), item.rate_, item.runtime_.output_path_,
                              item.result_.exit_code_});
        }
        return result;
    }
    auto DownloadEngine::enqueue(option::DownloadRequest req) -> std::string
    {
        auto& [opts, pool, db, limiter, stop, items, waiting, gids, active_paths, stats, cookies] =
            *impl_;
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
        return first_gid;
    }
    auto DownloadEngine::asyncRun(std::vector<std::string> uris) -> boost::cobalt::promise<ExitCode>
    {
        auto& [opts, pool, db, limiter, stop, items, waiting, gids, active_paths, stats, cookies] =
            *impl_;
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
        boost::asio::steady_timer wake(boost::cobalt::this_thread::get_executor());
        auto run = [&](Item& item, std::size_t thread_index) -> boost::cobalt::promise<void>
        {
            try
            {
                co_await hook(item, PrefId::on_download_start, pool);
                StreamDownloadTask task(item.request_.uris_, item.request_.options_, pool, db,
                                        limiter, stop, &item.runtime_);
                if (thread_index == 0)
                    item.result_ = co_await task.asyncRun();
                else
                    item.result_ = co_await boost::cobalt::spawn(
                        io_pool.executor(thread_index), task.asyncRun(),
                        boost::asio::bind_allocator(
                            std::allocator<void>{},
                            boost::asio::bind_executor(io_pool.executor(0),
                                                       boost::cobalt::use_op)));
            }
            catch (const std::exception& ex)
            {
                item.result_.exit_code_ = stop ? ExitCode::in_progress : ExitCode::unknown_error;
                item.result_.error_message_ = ex.what();
            }
            auto code = item.result_.exit_code_;
            if (code == ExitCode::in_progress)
                interrupted = true;
            else if (code != ExitCode::finished)
            {
                last_error = code;
                A2_LOG_ERROR("[{}] {}", item.gid_, item.result_.error_message_);
            }
            co_await boost::asio::this_coro::reset_cancellation_state();
            co_await hook(item,
                          code == ExitCode::finished      ? PrefId::on_download_complete
                          : code == ExitCode::in_progress ? PrefId::on_download_stop
                                                          : PrefId::on_download_error,
                          pool);
            item.state_ = State::finished;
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
            while (active || (!stop && (reader || !waiting.empty())))
            {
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
                    ++active;
                    item->job_.emplace(run(*item, thread_index));
                }
                if (!active)
                    continue;
                wake.expires_after(std::chrono::milliseconds(200));
                (void)co_await boost::cobalt::as_tuple(wake.async_wait(boost::cobalt::use_op));
                auto now = Clock::now();
                if (stop && !cancelled)
                {
                    cancelled = true;
                    for (auto& item : items)
                        if (item.state_ == State::active && item.job_)
                            item.job_->cancel();
                }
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
        co_return last_error != ExitCode::finished ? last_error
        : interrupted || stop                      ? ExitCode::in_progress
                                                   : ExitCode::finished;
    }
} // namespace aria2_next::core
