#include "core/ExitCode.hpp"
#include "option/OptionParser.hpp"
#include "option/PrefId.hpp"
#include "pal/Platform.hpp"
#include "util/Compiler.hpp"
#include "util/Log.hpp"

#include <csignal>
#include <iostream>

#include <boost/cobalt/io/signal_set.hpp>
#include <boost/cobalt/main.hpp>
#include <boost/cobalt/result.hpp>

auto co_main(int argc, char* argv[]) -> boost::cobalt::main // NOLINT(readability-identifier-naming)
{
    using aria2_next::core::ExitCode;
    using aria2_next::option::ImmediateAction;
    using aria2_next::option::PrefId;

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

    A2_LOG_NOTICE("aria2-next M0 runtime ready (uris={}, resume_db='{}', tls_split={}B/{})",
                  outcome.positional_uris_.size(), opts.getView(PrefId::resume_db),
                  opts.getInt64(PrefId::tls_split_client_hello),
                  opts.getView(PrefId::tls_split_mode));

    if (opts.getBool(PrefId::enable_rpc))
    {
        A2_LOG_NOTICE("Waiting for termination signal (RPC listener skeleton on port {})...",
                      opts.getInt64(PrefId::rpc_listen_port));
        boost::cobalt::io::signal_set signals{SIGINT, SIGTERM};
        const auto [ec, sig_num] = co_await boost::cobalt::as_tuple(signals.wait());
        if (!ec)
        {
            A2_LOG_NOTICE("Received signal {}, shutting down.", sig_num);
        }
    }

    aria2_next::log::shutdown();
    co_return static_cast<int>(ExitCode::finished);
}
