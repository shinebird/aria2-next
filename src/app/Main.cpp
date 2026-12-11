#include "core/BlockingPool.hpp"
#include "core/DownloadEngine.hpp"
#include "core/ExitCode.hpp"
#include "core/RateLimiter.hpp"
#include "core/StreamDownloadTask.hpp"
#include "option/OptionParser.hpp"
#include "option/PrefId.hpp"
#include "pal/Platform.hpp"
#include "rpc/Rpc.hpp"
#include "storage/ResumeDatabase.hpp"
#include "util/Compiler.hpp"
#include "util/Log.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <string>
#include <vector>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/io/signal_set.hpp>
#include <boost/cobalt/main.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/result.hpp>
#include <boost/cobalt/spawn.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>

auto co_main(int argc, char* argv[]) -> boost::cobalt::main // NOLINT(readability-identifier-naming)
{
    using aria2_next::core::BlockingPool;
    using aria2_next::core::ExitCode;
    using aria2_next::core::ProtocolBucket;
    using aria2_next::core::RateLimiter;
    using aria2_next::core::StreamDownloadTask;
    using aria2_next::option::ImmediateAction;
    using aria2_next::option::PrefId;
    using aria2_next::storage::ResumeDatabase;

    // The signal watcher drains workers and persists the session before shutdown.
    co_await boost::asio::this_coro::reset_cancellation_state(boost::asio::disable_cancellation());
    aria2_next::pal::initializeConsole();
    auto utf8_args = aria2_next::pal::collectUtf8Arguments(argc, argv);

    auto outcome = aria2_next::option::processCommandLine(utf8_args,
                                                          /*standalone=*/true, std::cout,
                                                          {.argc_ = argc, .argv_ = argv});
    if (outcome.action_ != ImmediateAction::none)
    {
        co_return static_cast<int>(ExitCode::finished);
    }
    if (outcome.exit_code_ != ExitCode::finished)
    {
        if (!outcome.error_message_.empty())
        {
            std::cerr << outcome.error_message_ << '\n';
        }
        co_return static_cast<int>(outcome.exit_code_);
    }

    const auto& opts = outcome.options_;
    aria2_next::log::initialize({
        .log_file_ = opts.getView(PrefId::log),
        .file_level_ = aria2_next::log::parseLevel(opts.getView(PrefId::log_level)),
        .console_level_ = aria2_next::log::parseLevel(opts.getView(PrefId::console_log_level)),
        .use_color_ = opts.getBool(PrefId::enable_color),
        .quiet_ = opts.getBool(PrefId::quiet),
        .console_to_stderr_ = opts.getBool(PrefId::stderr_redirect),
    });

    if (outcome.positional_uris_.empty() && opts.isBlank(PrefId::input_file) &&
        opts.isBlank(PrefId::metalink_file) && !opts.getBool(PrefId::enable_rpc))
    {
        A2_LOG_NOTICE("No URI specified.");
        aria2_next::log::shutdown();
        co_return static_cast<int>(ExitCode::finished);
    }

    aria2_next::core::DownloadEngine* active_engine = nullptr;
    std::atomic<bool> stop_flag{false};
    boost::cobalt::io::signal_set signals{SIGINT, SIGTERM};
    auto signal_watcher = [&]() -> boost::cobalt::promise<void>
    {
        const auto [ec, sig_num] = co_await boost::cobalt::as_tuple(signals.wait());
        if (!ec)
        {
            A2_LOG_NOTICE("Received signal {}, flushing progress and shutting down...", sig_num);
            stop_flag.store(true, std::memory_order_relaxed);
            if (active_engine)
                active_engine->requestStop();
        }
    };
    auto signal_task = signal_watcher();
    boost::asio::steady_timer stop_timer(boost::cobalt::this_thread::get_executor());
    auto deadline = [&]() -> boost::cobalt::promise<void>
    {
        auto seconds = opts.getInt64(PrefId::stop);
        if (seconds <= 0)
            co_return;
        stop_timer.expires_after(std::chrono::seconds(seconds));
        auto [ec] = co_await boost::cobalt::as_tuple(stop_timer.async_wait(boost::cobalt::use_op));
        if (!ec)
        {
            stop_flag = true;
            if (active_engine)
                active_engine->requestStop();
        }
    };
    auto stop_task = deadline();
    ExitCode final_code = ExitCode::finished;

    try
    {
        BlockingPool blocking_pool(
            static_cast<std::size_t>(opts.getInt64(PrefId::blocking_threads)));
        ResumeDatabase resume_db(blocking_pool);
        co_await resume_db.asyncOpen(std::string(opts.getView(PrefId::resume_db)));

        RateLimiter rate_limiter;
        rate_limiter.setGlobalDownloadLimit(static_cast<std::uint64_t>(
            std::max<std::int64_t>(0, opts.getInt64(PrefId::max_overall_download_limit))));
        rate_limiter.setGlobalUploadLimit(static_cast<std::uint64_t>(
            std::max<std::int64_t>(0, opts.getInt64(PrefId::max_overall_upload_limit))));
        rate_limiter.setProtocolDownloadLimit(
            ProtocolBucket::http, static_cast<std::uint64_t>(std::max<std::int64_t>(
                                      0, opts.getInt64(PrefId::max_http_download_limit))));
        rate_limiter.setProtocolDownloadLimit(
            ProtocolBucket::ftp, static_cast<std::uint64_t>(std::max<std::int64_t>(
                                     0, opts.getInt64(PrefId::max_ftp_download_limit))));
        rate_limiter.setProtocolDownloadLimit(
            ProtocolBucket::bt, static_cast<std::uint64_t>(std::max<std::int64_t>(
                                    0, opts.getInt64(PrefId::max_bt_download_limit))));

        {
            aria2_next::core::DownloadEngine engine(opts, blocking_pool, resume_db, rate_limiter,
                                                    stop_flag);
            active_engine = &engine;
            struct Reset
            {
                    aria2_next::core::DownloadEngine*& pointer;
                    ~Reset() { pointer = nullptr; }
            } reset{active_engine};
            std::optional<aria2_next::rpc::Server> rpc;
            if (opts.getBool(PrefId::enable_rpc))
                rpc.emplace(engine).start();
            std::exception_ptr failure;
            try
            {
                final_code = co_await engine.asyncRun(std::move(outcome.positional_uris_));
            }
            catch (...)
            {
                failure = std::current_exception();
            }
            if (rpc)
                co_await rpc->asyncClose();
            if (failure)
                std::rethrow_exception(failure);
        }
        co_await resume_db.asyncClose();
    }
    catch (const std::invalid_argument& ex)
    {
        A2_LOG_ERROR("Invalid option: {}", ex.what());
        final_code = ExitCode::option_error;
    }
    catch (const std::exception& ex)
    {
        A2_LOG_ERROR("Download failed: {}", ex.what());
        final_code = ExitCode::unknown_error;
    }

    stop_timer.cancel();
    signals.cancel();
    co_await stop_task;
    co_await signal_task;
    aria2_next::log::shutdown();
    co_return static_cast<int>(final_code);
}
