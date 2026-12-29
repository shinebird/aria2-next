#define BOOST_TEST_MODULE Aria2NextOptionTests

#include "option/OptionParser.hpp"
#include "core/ExitCode.hpp"
#include "option/OptionSpec.hpp"
#include "option/OptionStore.hpp"
#include "option/PrefId.hpp"
#include "option/UriExpander.hpp"
#include "util/StringUtil.hpp"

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
        BOOST_REQUIRE_MESSAGE(outcome.exit_code_ == ExitCode::finished, outcome.error_message_);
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

BOOST_AUTO_TEST_CASE(parameterizedUriExpanderTest)
{
    using aria2_next::option::expandParameterizedUri;
    using aria2_next::option::expandParameterizedUris;

    const auto brace = expandParameterizedUri("https://example.com/{a,b,c}.bin");
    BOOST_REQUIRE_EQUAL(brace.size(), 3U);
    BOOST_CHECK_EQUAL(brace[0], "https://example.com/a.bin");
    BOOST_CHECK_EQUAL(brace[1], "https://example.com/b.bin");
    BOOST_CHECK_EQUAL(brace[2], "https://example.com/c.bin");

    const auto padded = expandParameterizedUri("https://example.com/f[01-05:2].bin");
    BOOST_REQUIRE_EQUAL(padded.size(), 3U);
    BOOST_CHECK_EQUAL(padded[0], "https://example.com/f01.bin");
    BOOST_CHECK_EQUAL(padded[1], "https://example.com/f03.bin");
    BOOST_CHECK_EQUAL(padded[2], "https://example.com/f05.bin");

    const auto mixed = expandParameterizedUri("https://example.com/f[5-10:5].bin");
    BOOST_REQUIRE_EQUAL(mixed.size(), 2U);
    BOOST_CHECK_EQUAL(mixed[0], "https://example.com/f5.bin");
    BOOST_CHECK_EQUAL(mixed[1], "https://example.com/f10.bin");

    const auto desc = expandParameterizedUri("https://example.com/f[05-01:2].bin");
    BOOST_REQUIRE_EQUAL(desc.size(), 3U);
    BOOST_CHECK_EQUAL(desc[0], "https://example.com/f05.bin");
    BOOST_CHECK_EQUAL(desc[1], "https://example.com/f03.bin");
    BOOST_CHECK_EQUAL(desc[2], "https://example.com/f01.bin");

    const auto alpha = expandParameterizedUri("https://example.com/[a-c].bin");
    BOOST_REQUIRE_EQUAL(alpha.size(), 3U);
    BOOST_CHECK_EQUAL(alpha[0], "https://example.com/a.bin");
    BOOST_CHECK_EQUAL(alpha[1], "https://example.com/b.bin");
    BOOST_CHECK_EQUAL(alpha[2], "https://example.com/c.bin");

    const auto product = expandParameterizedUri("https://{s1,s2}/[0-1]");
    BOOST_REQUIRE_EQUAL(product.size(), 4U);
    BOOST_CHECK_EQUAL(product[0], "https://s1/0");
    BOOST_CHECK_EQUAL(product[1], "https://s1/1");
    BOOST_CHECK_EQUAL(product[2], "https://s2/0");
    BOOST_CHECK_EQUAL(product[3], "https://s2/1");

    const auto ipv6 = expandParameterizedUri("http://[::1]:8080/{x,y}");
    BOOST_REQUIRE_EQUAL(ipv6.size(), 2U);
    BOOST_CHECK_EQUAL(ipv6[0], "http://[::1]:8080/x");
    BOOST_CHECK_EQUAL(ipv6[1], "http://[::1]:8080/y");

    const auto unclosed = expandParameterizedUri("http://example.com/{abc");
    BOOST_REQUIRE_EQUAL(unclosed.size(), 1U);
    BOOST_CHECK_EQUAL(unclosed[0], "http://example.com/{abc");

    BOOST_CHECK_THROW(static_cast<void>(expandParameterizedUris({"http://example.com/[0-9]"}, 5U)),
                      std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(legacyCompatibilityOptionsAcceptedTest)
{
    std::vector<std::string> args{
        "aria2-next",
        "--no-conf",
        "--daemon=false",
        "--rlimit-nofile=1024",
        "--event-poll=iocp",
        "--enable-mmap=false",
        "--max-mmap-limit=10M",
        "--dscp=0",
        "--startup-idle-time=10",
        "--enable-http-pipelining=false",
        "--max-http-pipelining=2",
        "--no-want-digest-header=true",
        "--piece-length=1M",
        "--allow-piece-length-change=true",
        "--always-resume=true",
        "--max-resume-failure-tries=0",
        "--realtime-chunk-checksum=true",
        "--enable-async-dns6=false",
        "--bt-keep-alive-interval=60",
        "--bt-remove-unselected-file=true",
        "--bt-request-peer-speed-limit=100K",
        "--peer-agent=aria2-next-test/1.0",
        "https://example.com/file.bin",
    };
    std::ostringstream out;
    const auto outcome = runCli(args, out);
    BOOST_REQUIRE_MESSAGE(outcome.exit_code_ == ExitCode::finished, outcome.error_message_);
    BOOST_CHECK_EQUAL(outcome.options_.getInt64(PrefId::bt_keep_alive_interval), 60);
    BOOST_CHECK(outcome.options_.getBool(PrefId::bt_remove_unselected_file));
    BOOST_CHECK_EQUAL(outcome.options_.getInt64(PrefId::bt_request_peer_speed_limit), 100LL * 1024);
    BOOST_CHECK_EQUAL(outcome.options_.getView(PrefId::peer_agent), "aria2-next-test/1.0");
}

#if defined(ARIA2_NEXT_ENABLE_BT)
BOOST_AUTO_TEST_CASE(holePunchAnonymousAndI2pOptionsParse)
{
    std::vector<std::string> args{
        "aria2-next",
        "--no-conf",
        "--bt-enable-holepunch=false",
        "--bt-anonymous-mode=true",
        "--i2p-sam-proxy=127.0.0.1:7656",
        "https://example.com/file.bin",
    };
    std::ostringstream out;
    const auto outcome = runCli(args, out);
    BOOST_REQUIRE_MESSAGE(outcome.exit_code_ == ExitCode::finished, outcome.error_message_);
    BOOST_CHECK(!outcome.options_.getBool(PrefId::bt_enable_holepunch));
    BOOST_CHECK(outcome.options_.getBool(PrefId::bt_anonymous_mode));
    BOOST_CHECK_EQUAL(outcome.options_.getView(PrefId::i2p_sam_proxy), "127.0.0.1:7656");
}
#endif

BOOST_AUTO_TEST_CASE(mergeConfigFileUpdatesPreservesFormattingAndRejectsInjection)
{
    using aria2_next::option::mergeConfigFileUpdates;
    using Pair = std::pair<std::string, std::string>;
    const std::string original = "\xEF\xBB\xBF"
                                 "# user header comment\r\n"
                                 "\r\n"
                                 "dir=D:/Old\r\n"
                                 "max-concurrent-downloads=2\r\n"
                                 "max-concurrent-downloads=4\r\n"
                                 "continue=true\r\n";
    const std::vector<Pair> updates{
        {                     "dir", "D:/New"},
        {"max-concurrent-downloads",      "8"},
        {"max-overall-upload-limit",   "512K"},
        {"max-overall-upload-limit",     "1M"},
    };
    const std::string merged = mergeConfigFileUpdates(original, updates);
    const std::string expected = "\xEF\xBB\xBF"
                                 "# user header comment\r\n"
                                 "\r\n"
                                 "dir=D:/New\r\n"
                                 "max-concurrent-downloads=2\r\n"
                                 "max-concurrent-downloads=8\r\n"
                                 "continue=true\r\n"
                                 "max-overall-upload-limit=1M\r\n";
    BOOST_CHECK_EQUAL(merged, expected);

    // Empty existing file creates a clean LF file
    const std::vector<Pair> fresh_updates{
        {"max-overall-download-limit", "2M"}
    };
    BOOST_CHECK_EQUAL(mergeConfigFileUpdates("", fresh_updates), "max-overall-download-limit=2M\n");

    // Reject CR/LF or '=' in key/value
    BOOST_CHECK_THROW(static_cast<void>(mergeConfigFileUpdates("",
                                                               std::vector<Pair>{
                                                                   {"a\nb", "1"}
    })),
                      std::invalid_argument);
    BOOST_CHECK_THROW(static_cast<void>(mergeConfigFileUpdates("",
                                                               std::vector<Pair>{
                                                                   {"a", "1\r\n2"}
    })),
                      std::invalid_argument);
    BOOST_CHECK_THROW(static_cast<void>(mergeConfigFileUpdates("",
                                                               std::vector<Pair>{
                                                                   {"a=b", "1"}
    })),
                      std::invalid_argument);
    BOOST_CHECK_THROW(static_cast<void>(mergeConfigFileUpdates("",
                                                               std::vector<Pair>{
                                                                   {"", "1"}
    })),
                      std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(stringUtilEveAndScalarTest)
{
    using aria2_next::util::iequalsAscii;
    using aria2_next::util::isValidHex;
    using aria2_next::util::toLowerAscii;
    using aria2_next::util::trim;
    using aria2_next::util::trimLeft;
    using aria2_next::util::trimRight;

    // trim / trimLeft / trimRight across empty, all-ws, no-ws, short, and >=256 B paths.
    BOOST_CHECK_EQUAL(trim(""), "");
    BOOST_CHECK_EQUAL(trim("   \t\r\n  "), "");
    BOOST_CHECK_EQUAL(trim("abc"), "abc");
    BOOST_CHECK_EQUAL(trim(" \t hello world \r\n"), "hello world");
    BOOST_CHECK_EQUAL(trimLeft("  \tabc  "), "abc  ");
    BOOST_CHECK_EQUAL(trimRight("  abc\r\n "), "  abc");
    const std::string long_ws = std::string(140U, ' ') + "payload" + std::string(140U, '\t');
    BOOST_CHECK_EQUAL(trim(long_ws), "payload");
    const std::string long_all_ws(300U, ' ');
    BOOST_CHECK_EQUAL(trim(long_all_ws), "");

    // toLowerAscii (scalar + resize_and_overwrite) preserves non-ASCII bytes.
    BOOST_CHECK_EQUAL(toLowerAscii(""), "");
    BOOST_CHECK_EQUAL(toLowerAscii("AbC-123_XYZ!"), "abc-123_xyz!");
    const std::string utf8 = "HTTP/\xC3\xA9"
                             "XYZ";
    BOOST_CHECK_EQUAL(toLowerAscii(utf8), "http/\xC3\xA9xyz");

    // iequalsAscii below and above the 32 B EVE threshold, including tail mismatches.
    BOOST_CHECK(iequalsAscii("", ""));
    BOOST_CHECK(iequalsAscii("HostName", "hostname"));
    BOOST_CHECK(!iequalsAscii("HostName", "hostnamx"));
    BOOST_CHECK(!iequalsAscii("abc", "abcd"));
    for (const std::size_t len : {31U, 32U, 33U, 64U, 128U, 257U})
    {
        std::string a(len, 'a');
        std::string b(len, 'a');
        for (std::size_t i = 0U; i < len; ++i)
        {
            const char ch = static_cast<char>('a' + (i % 26U));
            a[i] = ch;
            b[i] = (i % 3U == 0U) ? static_cast<char>(ch - 32) : ch;
        }
        BOOST_CHECK(iequalsAscii(a, b));
        b.back() = (b.back() == 'Z' || b.back() == 'z') ? 'a' : 'z';
        BOOST_CHECK(!iequalsAscii(a, b));
    }

    // isValidHex below and above the 32 B EVE threshold (SHA-1=40, SHA-256=64, SHA-512=128).
    BOOST_CHECK(!isValidHex(""));
    BOOST_CHECK(!isValidHex("abc"));
    BOOST_CHECK(isValidHex("0123456789abcdefABCDEF"));
    BOOST_CHECK(!isValidHex("0123456789abcdeg"));
    for (const std::size_t len : {30U, 32U, 40U, 64U, 96U, 128U})
    {
        std::string h(len, '0');
        for (std::size_t i = 0U; i < len; ++i)
        {
            static constexpr char kHex[] = "0123456789abcdefABCDEF";
            h[i] = kHex[i % 22U];
        }
        BOOST_CHECK(isValidHex(h));
        h.back() = 'g';
        BOOST_CHECK(!isValidHex(h));
        h.back() = '@'; // 0x40: right below 'A', must reject
        BOOST_CHECK(!isValidHex(h));
        h.back() = static_cast<char>(0xE1); // high-bit byte: must reject
        BOOST_CHECK(!isValidHex(h));
    }
}
