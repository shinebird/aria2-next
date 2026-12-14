#define BOOST_TEST_MODULE Aria2NextOptionTests

#include "option/OptionParser.hpp"
#include "core/ExitCode.hpp"
#include "option/OptionSpec.hpp"
#include "option/OptionStore.hpp"
#include "option/PrefId.hpp"

#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace
{
    using aria2_next::core::ExitCode;
    using aria2_next::option::ImmediateAction;
    using aria2_next::option::OptionStore;
    using aria2_next::option::PrefId;

    auto runCli(std::vector<std::string>& args, std::ostringstream& captured)
        -> aria2_next::option::ProcessOutcome
    {
        return aria2_next::option::processCommandLine(args, /*standalone=*/true, captured);
    }

    BOOST_AUTO_TEST_CASE(TaskOverridesPreserveInheritanceAndCopies)
    {
        auto base = std::make_shared<OptionStore>();
        base->put(PrefId::out, "inherited");
        base->put(PrefId::header, "A: one\n");
        OptionStore task(base);
        BOOST_CHECK(!task.isDefinedLocal(PrefId::out));
        task.put(PrefId::out, "");
        BOOST_CHECK(task.isDefinedLocal(PrefId::out));
        BOOST_CHECK(task.isBlank(PrefId::out));
        task.appendLine(PrefId::header, "B: two");
        auto copy = task;
        task.remove(PrefId::out);
        task.put(PrefId::header, "changed");
        BOOST_CHECK_EQUAL(task.getView(PrefId::out), "inherited");
        BOOST_CHECK(copy.isBlank(PrefId::out));
        BOOST_CHECK_EQUAL(copy.getView(PrefId::header), "A: one\nB: two\n");
        BOOST_CHECK_EQUAL(base->getView(PrefId::header), "A: one\n");
        task.setParent(nullptr);
        task.put(PrefId::out, "local");
        BOOST_CHECK_EQUAL(task.getView(PrefId::header), "changed");
        task.put(PrefId::count, "invalid");
        BOOST_CHECK(!task.isDefined(PrefId::count));
        OptionStore local;
        local.put(PrefId::out, "before");
        local.setParent(base);
        BOOST_CHECK_EQUAL(local.getView(PrefId::out), "before");
        local.remove(PrefId::out);
        BOOST_CHECK_EQUAL(local.getView(PrefId::out), "inherited");
    }

    BOOST_AUTO_TEST_CASE(UnitDefaultsMatchExplicitValues)
    {
        OptionStore defaults;
        aria2_next::option::applyDefaultValues(defaults);
        BOOST_CHECK_EQUAL(defaults.getInt64(PrefId::disk_cache), 16 * 1024 * 1024);
        BOOST_CHECK_EQUAL(defaults.getInt64(PrefId::min_split_size), 20 * 1024 * 1024);
        BOOST_CHECK_EQUAL(defaults.getInt64(PrefId::no_file_allocation_limit), 5 * 1024 * 1024);
        BOOST_CHECK_EQUAL(defaults.getInt64(PrefId::rpc_max_request_size), 2 * 1024 * 1024);
        BOOST_CHECK_EQUAL(defaults.getInt64(PrefId::piece_length), 1024 * 1024);
        BOOST_CHECK_EQUAL(defaults.getInt64(PrefId::bt_request_peer_speed_limit), 50 * 1024);
        BOOST_CHECK(defaults.getBool(PrefId::auto_file_renaming));

        std::vector<std::string> args{
            "aria2-next",
            "--no-conf",
            "--disk-cache=0",
            "--min-split-size=20M",
            "https://example.com/file",
        };
        std::ostringstream out;
        const auto outcome = runCli(args, out);
        BOOST_REQUIRE(outcome.exit_code_ == ExitCode::finished);
        BOOST_CHECK_EQUAL(outcome.options_.getInt64(PrefId::disk_cache), 0);
        BOOST_CHECK_EQUAL(outcome.options_.getView(PrefId::min_split_size),
                          defaults.getView(PrefId::min_split_size));
    }
} // namespace

BOOST_AUTO_TEST_CASE(optionalBooleanAndLastWinsTest)
{
    std::vector<std::string> args{
        "aria2-next",
        "--no-conf",
        "-c",
        "--check-integrity=false",
        "-x",
        "8",
        "-x32",
        "-s16",
        "https://example.com/archive.tar.zst",
    };
    std::ostringstream out;
    const auto outcome = runCli(args, out);

    BOOST_CHECK(outcome.exit_code_ == ExitCode::finished);
    BOOST_CHECK(outcome.options_.getBool(PrefId::continue_download));
    BOOST_CHECK(!outcome.options_.getBool(PrefId::check_integrity));
    BOOST_CHECK_EQUAL(outcome.options_.getInt64(PrefId::max_connection_per_server), 32);
    BOOST_CHECK_EQUAL(outcome.options_.getInt64(PrefId::split), 16);
    BOOST_REQUIRE_EQUAL(outcome.positional_uris_.size(), 1U);
    BOOST_CHECK_EQUAL(outcome.positional_uris_.at(0), "https://example.com/archive.tar.zst");
}

BOOST_AUTO_TEST_CASE(cumulativeAndCompositeOptionsTest)
{
    std::vector<std::string> args{
        "aria2-next",
        "--no-conf",
        "--header=Accept: application/octet-stream",
        "--header=X-Test: 42",
        "-O",
        "1=video/part1.mkv",
        "-O2=video/part2.mkv",
        "--dht-entry-point=router.bittorrent.com:6881",
        "--optimize-concurrent-downloads=8.5:20.0",
        "--select-file=1-3,7",
        "https://example.com/file.bin",
    };
    std::ostringstream out;
    const auto outcome = runCli(args, out);

    BOOST_CHECK(outcome.exit_code_ == ExitCode::finished);
    BOOST_CHECK_EQUAL(outcome.options_.getView(PrefId::header),
                      "Accept: application/octet-stream\nX-Test: 42\n");
    BOOST_CHECK_EQUAL(outcome.options_.getView(PrefId::index_out),
                      "1=video/part1.mkv\n2=video/part2.mkv\n");
    BOOST_CHECK_EQUAL(outcome.options_.getView(PrefId::dht_entry_point_host),
                      "router.bittorrent.com");
    BOOST_CHECK_EQUAL(outcome.options_.getInt64(PrefId::dht_entry_point_port), 6881);
    BOOST_CHECK(outcome.options_.getBool(PrefId::optimize_concurrent_downloads));
    BOOST_CHECK_CLOSE(outcome.options_.getDouble(PrefId::optimize_concurrent_downloads_coeffa), 8.5,
                      0.001);
    BOOST_CHECK_CLOSE(outcome.options_.getDouble(PrefId::optimize_concurrent_downloads_coeffb),
                      20.0, 0.001);
    BOOST_CHECK_EQUAL(outcome.options_.getView(PrefId::select_file), "1-3,7");
}

BOOST_AUTO_TEST_CASE(socks5AndModernExtensionOptionsTest)
{
    std::vector<std::string> args{
        "aria2-next",
        "--no-conf",
        "--all-proxy=socks5h://alice:pw@127.0.0.1:1080",
        "--http-proxy=127.0.0.1:7890",
        "--bt-udp-socks-proxy=127.0.0.1:1081",
        "--resume-db=D:/Downloads/custom_resume.db",
        "--tls-split-client-hello=64",
        "--tls-split-mode=record",
        "--ftp-security=explicit",
        "--max-http-download-limit=10M",
        "--max-bt-upload-limit=512K",
        "--rpc-secret=top_secret_token",
        "--enable-rpc",
    };
    std::ostringstream out;
    const auto outcome = runCli(args, out);

    BOOST_CHECK(outcome.exit_code_ == ExitCode::finished);
    BOOST_CHECK_EQUAL(outcome.options_.getView(PrefId::all_proxy),
                      "socks5h://alice:pw@127.0.0.1:1080/");
    BOOST_CHECK_EQUAL(outcome.options_.getView(PrefId::http_proxy), "http://127.0.0.1:7890/");
    BOOST_CHECK_EQUAL(outcome.options_.getView(PrefId::bt_udp_socks_proxy),
                      "socks5://127.0.0.1:1081/");
    BOOST_CHECK_EQUAL(outcome.options_.getView(PrefId::resume_db), "D:/Downloads/custom_resume.db");
    BOOST_CHECK_EQUAL(outcome.options_.getInt64(PrefId::tls_split_client_hello), 64);
    BOOST_CHECK_EQUAL(outcome.options_.getView(PrefId::tls_split_mode), "record");
    BOOST_CHECK_EQUAL(outcome.options_.getView(PrefId::ftp_security), "explicit");
    BOOST_CHECK_EQUAL(outcome.options_.getInt64(PrefId::max_http_download_limit),
                      10LL * 1024 * 1024);
    BOOST_CHECK_EQUAL(outcome.options_.getInt64(PrefId::max_bt_upload_limit), 512LL * 1024);
    BOOST_CHECK_EQUAL(outcome.options_.getView(PrefId::rpc_secret), "top_secret_token");

    // Verify in-place masking of --rpc-secret=...
    BOOST_CHECK_EQUAL(args.at(11), "--rpc-secret=****************");
}

BOOST_AUTO_TEST_CASE(unknownOptionSuggestionAndExitCodeTest)
{
    std::vector<std::string> args{
        "aria2-next",
        "--no-conf",
        "--contineu",
        "https://example.com/a.bin",
    };
    std::ostringstream out;
    const auto outcome = runCli(args, out);

    BOOST_CHECK(outcome.exit_code_ == ExitCode::option_error);
    BOOST_CHECK(outcome.error_message_.find("Did you mean:") != std::string::npos);
    BOOST_CHECK(outcome.error_message_.find("--continue") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(keyValueStreamAndStoreInheritanceTest)
{
    auto parent = std::make_shared<OptionStore>();
    aria2_next::option::applyDefaultValues(*parent);

    constexpr std::string_view conf_text = "# Global configuration\n"
                                           "split=12\n"
                                           "max-overall-download-limit=20M\n"
                                           "unknown-future-option=ignored\n";
    const auto conf_err = aria2_next::option::parseKeyValueStream(conf_text, *parent);
    BOOST_CHECK(!conf_err.has_value());

    OptionStore child(parent);
    constexpr std::string_view indented_task_opts = "  out=linux.iso\n"
                                                    "\tsplit=4\n";
    const auto task_err = aria2_next::option::parseKeyValueStream(
        indented_task_opts, child, aria2_next::option::perm::initial);
    BOOST_CHECK(!task_err.has_value());

    BOOST_CHECK_EQUAL(parent->getInt64(PrefId::split), 12);
    BOOST_CHECK_EQUAL(child.getInt64(PrefId::split), 4);
    BOOST_CHECK_EQUAL(child.getView(PrefId::out), "linux.iso");
    BOOST_CHECK_EQUAL(child.getInt64(PrefId::max_overall_download_limit), 20LL * 1024 * 1024);
}

BOOST_AUTO_TEST_CASE(versionAndHelpRenderingTest)
{
    {
        std::vector<std::string> args{"aria2-next", "-v"};
        std::ostringstream out;
        const auto outcome = runCli(args, out);
        BOOST_CHECK(outcome.exit_code_ == ExitCode::finished);
        BOOST_CHECK(outcome.action_ == ImmediateAction::printed_version);
        BOOST_CHECK(out.str().find("aria2-next version") != std::string::npos);
    }
    {
        std::vector<std::string> args{"aria2-next", "--help=--tls-split-client-hello"};
        std::ostringstream out;
        const auto outcome = runCli(args, out);
        BOOST_CHECK(outcome.exit_code_ == ExitCode::finished);
        BOOST_CHECK(outcome.action_ == ImmediateAction::printed_help);
        BOOST_CHECK(out.str().find("--tls-split-client-hello") != std::string::npos);
    }
}
