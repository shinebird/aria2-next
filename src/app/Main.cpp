#include "core/BlockingPool.hpp"
#include "core/ExitCode.hpp"
#include "core/RateLimiter.hpp"
#include "core/StreamDownloadTask.hpp"
#include "option/OptionParser.hpp"
#include "option/PrefId.hpp"
#include "pal/Platform.hpp"
#include "storage/ResumeDatabase.hpp"
#include "util/Compiler.hpp"
#include "util/Log.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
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

    if (outcome.positional_uris_.empty() && !opts.getBool(PrefId::enable_rpc))
    {
        A2_LOG_NOTICE("No URI specified.");
        aria2_next::log::shutdown();
        co_return static_cast<int>(ExitCode::finished);
    }

    std::atomic<bool> stop_flag{false};
    boost::cobalt::io::signal_set signals{SIGINT, SIGTERM};
    auto signal_watcher = [&]() -> boost::cobalt::task<void>
    {
        const auto [ec, sig_num] = co_await boost::cobalt::as_tuple(signals.wait());
        if (!ec)
        {
            A2_LOG_NOTICE("Received signal {}, flushing progress and shutting down...", sig_num);
            stop_flag.store(true, std::memory_order_relaxed);
        }
    };
    boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), signal_watcher(),
                         [](std::exception_ptr) -> void {});

    ExitCode final_code = ExitCode::finished;

    try
    {
        BlockingPool blocking_pool;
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

        if (!outcome.positional_uris_.empty())
        {
            StreamDownloadTask task(outcome.positional_uris_, opts, blocking_pool, resume_db,
                                    rate_limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            final_code = res.exit_code_;
            if (!res.error_message_.empty())
            {
                A2_LOG_ERROR("{}", res.error_message_);
            }
        }
        else if (opts.getBool(PrefId::enable_rpc))
        {
            A2_LOG_NOTICE("RPC listener skeleton on port {} waiting for signal...",
                          opts.getInt64(PrefId::rpc_listen_port));
            while (!stop_flag.load(std::memory_order_relaxed))
            {
                boost::asio::steady_timer timer(boost::cobalt::this_thread::get_executor(),
                                                std::chrono::milliseconds(200));
                co_await timer.async_wait(boost::cobalt::use_op);
            }
        }

        co_await resume_db.asyncClose();
    }
    catch (const std::exception& ex)
    {
        A2_LOG_ERROR("Download failed: {}", ex.what());
        final_code = ExitCode::unknown_error;
    }

    signals.cancel();
    aria2_next::log::shutdown();
    co_return static_cast<int>(final_code);
}
