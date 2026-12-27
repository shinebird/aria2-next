#include "option/HelpTags.hpp"
#include "option/OptionSpec.hpp"
#include "option/PrefId.hpp"
#include "pal/Platform.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>

namespace aria2_next::option
{
    namespace
    {
        constexpr std::int64_t one_kib = 1024LL;
        constexpr std::int64_t sixteen_mib = 16LL * 1024LL * 1024LL;
        constexpr std::int64_t one_gib = 1024LL * 1024LL * 1024LL;
        constexpr std::int64_t one_mi_count = 1048576LL;
        constexpr std::int64_t max_i32 = std::numeric_limits<std::int32_t>::max();
        constexpr std::int64_t max_u16 = std::numeric_limits<std::uint16_t>::max();
        constexpr std::int64_t min_unpriv_port = 1024LL;
        constexpr std::int64_t max_timeout_sec = 600LL;
        constexpr std::int64_t max_short_timeout_sec = 60LL;
        constexpr std::int64_t max_bt_timeout_sec = 120LL;
        constexpr std::int64_t max_pipelining = 8LL;
        constexpr std::int64_t max_client_hello_split = 1024LL;

        constexpr std::uint16_t task_rw =
            perm::initial | perm::change_global | perm::change_reserved;
        constexpr std::uint16_t task_dynamic =
            perm::initial | perm::change_active | perm::change_global | perm::change_reserved;

        constexpr std::array<std::string_view, 5> log_level_values{"debug", "info", "notice",
                                                                   "warn", "error"};
        constexpr std::array<std::string_view, 3> download_result_values{"default", "full", "hide"};
        constexpr std::array<std::string_view, 6> event_poll_values{"iocp",  "epoll", "kqueue",
                                                                    "libuv", "poll",  "select"};
        constexpr std::array<std::string_view, 4> file_alloc_values{"none", "prealloc", "trunc",
                                                                    "falloc"};
        constexpr std::array<std::string_view, 3> tls_version_values{"TLSv1.1", "TLSv1.2",
                                                                     "TLSv1.3"};
        constexpr std::array<std::string_view, 4> piece_selector_values{"default", "inorder",
                                                                        "random", "geom"};
        constexpr std::array<std::string_view, 3> uri_selector_values{"inorder", "feedback",
                                                                      "adaptive"};
        constexpr std::array<std::string_view, 2> ftp_type_values{"binary", "ascii"};
        constexpr std::array<std::string_view, 2> proxy_method_values{"get", "tunnel"};
        constexpr std::array<std::string_view, 2> bt_crypto_values{"plain", "arc4"};
        constexpr std::array<std::string_view, 3> bt_seed_choking_values{
            "round_robin", "fastest_upload", "anti_leech"};
#if defined(ARIA2_NEXT_ENABLE_BT_LIBTORRENT)
        constexpr std::array<std::string_view, 2> bt_backend_values{"libtorrent", "native"};
#else
        constexpr std::array<std::string_view, 1> bt_backend_values{"native"};
#endif
        constexpr std::array<std::string_view, 3> follow_mode_values{"true", "mem", "false"};
        constexpr std::array<std::string_view, 4> metalink_proto_values{"http", "https", "ftp",
                                                                        "none"};
        constexpr std::array<std::string_view, 3> ssh_digest_values{"sha-256", "sha-1", "md5"};
        constexpr std::array<std::string_view, 2> tls_split_mode_values{"tcp", "record"};
        constexpr std::array<std::string_view, 3> ftp_security_values{"none", "explicit",
                                                                      "implicit"};

        constexpr std::array option_specs = std::to_array<OptionSpec>({
            {.id_ = PrefId::metalink_integrity,
             .name_ = "metalink-integrity",
             .validator_ = ValidatorKind::string_any,
             .flags_ = perm::hidden | perm::initial},
            // CLI meta
            {
             .id_ = PrefId::version,
             .name_ = "version",
             .short_name_ = 'v',
             .arg_kind_ = ArgKind::no_arg,
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::basic,
             .description_ = "Print version number, enabled features, and license notice.",
             },
            {
             .id_ = PrefId::help,
             .name_ = "help",
             .short_name_ = 'h',
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::string_any,
             .default_value_ = "#basic",
             .help_tags_ = tag::basic | tag::help,
             .value_hint_ = "#TAG|KEYWORD",
             .description_ =
                    "Show usage summary filtered by #tag (such as #all, #http) or option keyword.", },

            // General / Engine / Console / Session
            {
             .id_ = PrefId::allow_overwrite,
             .name_ = "allow-overwrite",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced | tag::file,
             .flags_ = task_rw,
             .description_ =
                    "Overwrite existing target file from scratch when no resume entry exists.", },
            {
             .id_ = PrefId::allow_piece_length_change,
             .name_ = "allow-piece-length-change",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced,
             .flags_ = task_rw,
             .description_ = "Permit continuing a download when configured piece length differs "
                                "from saved state.", },
            {
             .id_ = PrefId::always_resume,
             .name_ = "always-resume",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::advanced | tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ = "Abort instead of restarting from offset zero if a server refuses "
                                "partial resume.", },
            {
             .id_ = PrefId::async_dns,
             .name_ = "async-dns",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::advanced,
             .flags_ = task_rw,
             .description_ = "Enable asynchronous c-ares DNS resolution.",
             },
            {
             .id_ = PrefId::async_dns_server,
             .name_ = "async-dns-server",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::advanced,
             .value_hint_ = "IP[,IP...]",
             .description_ = "Comma-separated list of DNS resolver IP addresses used by c-ares.",
             },
            {
             .id_ = PrefId::auto_file_renaming,
             .name_ = "auto-file-renaming",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::advanced | tag::file,
             .flags_ = task_rw,
             .description_ =
                    "Append .1..9999 before extension when destination file already exists.", },
            {
             .id_ = PrefId::auto_save_interval,
             .name_ = "auto-save-interval",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "60",
             .min_int_ = 0,
             .max_int_ = max_timeout_sec,
             .help_tags_ = tag::advanced,
             .description_ = "Interval in seconds between automatic resume database checkpoints "
                                "(0 disables).", },
            {
             .id_ = PrefId::check_integrity,
             .name_ = "check-integrity",
             .short_name_ = 'V',
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ =
                    tag::basic | tag::bittorrent | tag::metalink | tag::file | tag::checksum,
             .flags_ = task_rw,
             .description_ = "Validate file integrity using piece hashes or whole-file digest.",
             },
            {
             .id_ = PrefId::conditional_get,
             .name_ = "conditional-get",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced | tag::http,
             .flags_ = task_rw,
             .description_ =
                    "Download only when remote file is newer than the existing local file.", },
            {
             .id_ = PrefId::conf_path,
             .name_ = "conf-path",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::advanced,
             .value_hint_ = "PATH",
             .description_ = "Override configuration file location.",
             },
            {
             .id_ = PrefId::continue_download,
             .name_ = "continue",
             .short_name_ = 'c',
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::basic | tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ = "Resume a partially downloaded file using the resume database or "
                                "legacy .aria2 file.", },
            {
             .id_ = PrefId::daemon,
             .name_ = "daemon",
             .short_name_ = 'D',
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced,
             .description_ = "Run detached in the background (POSIX daemon mode).",
             },
            {
             .id_ = PrefId::disk_cache,
             .name_ = "disk-cache",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "16M",
             .min_int_ = 0,
             .help_tags_ = tag::advanced,
             .value_hint_ = "SIZE",
             .description_ = "In-memory disk write cache capacity in bytes (supports K/M "
                                "suffix, 0 disables).", },
            {
             .id_ = PrefId::console_log_level,
             .name_ = "console-log-level",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "notice",
             .allowed_values_ = log_level_values,
             .help_tags_ = tag::advanced,
             .description_ = "Minimum severity threshold printed to console output.",
             },
            {
             .id_ = PrefId::deferred_input,
             .name_ = "deferred-input",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced,
             .description_ =
                    "Read entries from --input-file incrementally as download slots open.", },
            {
             .id_ = PrefId::dir,
             .name_ = "dir",
             .short_name_ = 'd',
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::basic | tag::file,
             .flags_ = task_rw,
             .value_hint_ = "DIR",
             .description_ = "Destination directory where downloaded files are stored.",
             },
            {
             .id_ = PrefId::disable_ipv6,
             .name_ = "disable-ipv6",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced,
             .description_ = "Disable IPv6 name resolution and socket connections.",
             },
            {
             .id_ = PrefId::dns_timeout,
             .name_ = "dns-timeout",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "30",
             .min_int_ = 1,
             .max_int_ = max_short_timeout_sec,
             .flags_ = perm::hidden,
             },
            {
             .id_ = PrefId::download_result,
             .name_ = "download-result",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "default",
             .allowed_values_ = download_result_values,
             .help_tags_ = tag::advanced,
             .flags_ = perm::change_global,
             .description_ = "Format of the final download result summary table.",
             },
            {
             .id_ = PrefId::enable_async_dns6,
             .name_ = "enable-async-dns6",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .help_tags_ = tag::advanced | tag::deprecated,
             .flags_ = task_rw | perm::deprecated | perm::deprecated_noop,
             .description_ = "Deprecated option kept for CLI compatibility; IPv6 DNS follows "
                                "--disable-ipv6.", },
            {
             .id_ = PrefId::enable_color,
             .name_ = "enable-color",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::advanced,
             .description_ = "Enable ANSI color sequences in terminal output.",
             },
            {
             .id_ = PrefId::enable_mmap,
             .name_ = "enable-mmap",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced | tag::experimental,
             .flags_ = task_rw,
             .description_ = "Accept memory-mapped file I/O hint (compatibility option).",
             },
            {
             .id_ = PrefId::enable_rpc,
             .name_ = "enable-rpc",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::rpc,
             .description_ = "Start JSON-RPC / XML-RPC / WebSocket control server.",
             },
            {
             .id_ = PrefId::event_poll,
             .name_ = "event-poll",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "iocp",
             .allowed_values_ = event_poll_values,
             .help_tags_ = tag::advanced,
             .description_ = "I/O polling backend hint (kept for compatibility; Boost.Asio "
                                "selects native backend).", },
            {
             .id_ = PrefId::file_allocation,
             .name_ = "file-allocation",
             .short_name_ = 'a',
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "prealloc",
             .allowed_values_ = file_alloc_values,
             .help_tags_ = tag::basic | tag::file,
             .flags_ = task_rw,
             .description_ = "Disk space pre-allocation strategy before downloading.",
             },
            {
             .id_ = PrefId::force_save,
             .name_ = "force-save",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced,
             .flags_ = task_dynamic,
             .description_ = "Persist finished or removed tasks when writing --save-session.",
             },
            {
             .id_ = PrefId::save_not_found,
             .name_ = "save-not-found",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::advanced,
             .flags_ = task_dynamic,
             .description_ =
                    "Include downloads that failed with resource-not-found in --save-session.", },
            {
             .id_ = PrefId::force_sequential,
             .name_ = "force-sequential",
             .short_name_ = 'Z',
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::basic,
             .description_ =
                    "Treat multiple command-line URIs as separate downloads rather than mirrors.", },
            {
             .id_ = PrefId::gid,
             .name_ = "gid",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::advanced,
             .flags_ = perm::initial,
             .value_hint_ = "HEX16",
             .description_ =
                    "Assign explicit 16-character hexadecimal GID to a newly added download.", },
            {
             .id_ = PrefId::hash_check_only,
             .name_ = "hash-check-only",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ =
                    tag::advanced | tag::bittorrent | tag::metalink | tag::file | tag::checksum,
             .flags_ = task_rw,
             .description_ =
                    "Stop immediately after hash verification without transferring missing data.", },
            {
             .id_ = PrefId::human_readable,
             .name_ = "human-readable",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::advanced,
             .description_ =
                    "Format byte sizes and transfer rates using human-friendly KiB/MiB/GiB units.", },
            {
             .id_ = PrefId::input_file,
             .name_ = "input-file",
             .short_name_ = 'i',
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::basic,
             .flags_ = perm::accept_stdin,
             .value_hint_ = "FILE|-",
             .description_ = "Read download URIs and per-task indented options from FILE (or "
                                "'-' for stdin).", },
            {
             .id_ = PrefId::interface_addr,
             .name_ = "interface",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::advanced,
             .value_hint_ = "IFACE|IP",
             .description_ =
                    "Bind outgoing sockets to the given network interface, IP address, or host.", },
            {
             .id_ = PrefId::keep_unfinished_download_result,
             .name_ = "keep-unfinished-download-result",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::advanced,
             .flags_ = perm::change_global,
             .description_ =
                    "Keep unfinished downloads for session saving after result eviction.", },
            {
             .id_ = PrefId::log,
             .name_ = "log",
             .short_name_ = 'l',
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::basic,
             .flags_ = perm::change_global,
             .value_hint_ = "FILE|-",
             .description_ = "Write diagnostic log output to FILE (or '-' for standard output).",
             },
            {
             .id_ = PrefId::log_level,
             .name_ = "log-level",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "debug",
             .allowed_values_ = log_level_values,
             .help_tags_ = tag::advanced,
             .flags_ = perm::change_global,
             .description_ = "Minimum severity threshold written to the --log file.",
             },
            {
             .id_ = PrefId::max_concurrent_downloads,
             .name_ = "max-concurrent-downloads",
             .short_name_ = 'j',
             .validator_ = ValidatorKind::integer,
             .default_value_ = "5",
             .min_int_ = 1,
             .help_tags_ = tag::basic,
             .flags_ = perm::change_global,
             .description_ = "Maximum number of parallel active download tasks.",
             },
            {
             .id_ = PrefId::max_connection_per_server,
             .name_ = "max-connection-per-server",
             .short_name_ = 'x',
             .validator_ = ValidatorKind::integer,
             .default_value_ = "1",
             .min_int_ = 1,
             .help_tags_ = tag::basic | tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ =
                    "Maximum simultaneous connections opened to a single host per download.", },
            {
             .id_ = PrefId::max_download_limit,
             .name_ = "max-download-limit",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::bittorrent | tag::ftp | tag::http,
             .flags_ = task_dynamic,
             .value_hint_ = "SPEED",
             .description_ = "Per-task download rate cap in bytes/sec (0 means unlimited).",
             },
            {
             .id_ = PrefId::max_download_result,
             .name_ = "max-download-result",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "1000",
             .min_int_ = 0,
             .help_tags_ = tag::advanced,
             .flags_ = perm::change_global,
             .description_ =
                    "Maximum number of stopped results visible in RPC and download reports.", },
            {
             .id_ = PrefId::max_mmap_limit,
             .name_ = "max-mmap-limit",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "9223372036854775807",
             .min_int_ = 0,
             .help_tags_ = tag::advanced,
             .flags_ = task_rw,
             .value_hint_ = "SIZE",
             .description_ = "Maximum file size eligible for --enable-mmap.",
             },
            {
             .id_ = PrefId::max_overall_download_limit,
             .name_ = "max-overall-download-limit",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::bittorrent | tag::ftp | tag::http,
             .flags_ = perm::change_global,
             .value_hint_ = "SPEED",
             .description_ = "Global download rate cap shared across all protocols in bytes/sec "
                                "(0 unlimited).", },
            {
             .id_ = PrefId::max_resume_failure_tries,
             .name_ = "max-resume-failure-tries",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::advanced | tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ = "Number of URIs allowed to fail resume before restarting from byte "
                                "zero when --always-resume=false.", },
            {
             .id_ = PrefId::min_split_size,
             .name_ = "min-split-size",
             .short_name_ = 'k',
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "20M",
             .min_int_ = one_kib,
             .max_int_ = one_gib,
             .help_tags_ = tag::basic | tag::ftp | tag::http,
             .flags_ = task_rw,
             .value_hint_ = "SIZE",
             .description_ =
                    "Minimum remaining byte span required before splitting a segment further.", },
            {
             .id_ = PrefId::min_tls_version,
             .name_ = "min-tls-version",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "TLSv1.2",
             .allowed_values_ = tls_version_values,
             .help_tags_ = tag::advanced | tag::https,
             .description_ = "Minimum TLS protocol version permitted for encrypted connections.",
             },
            {
             .id_ = PrefId::multiple_interface,
             .name_ = "multiple-interface",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::advanced,
             .value_hint_ = "IFACE[,IFACE...]",
             .description_ =
                    "Comma-separated list of local network interfaces rotated across connections.", },
            {
             .id_ = PrefId::no_conf,
             .name_ = "no-conf",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced,
             .description_ = "Skip loading any configuration file.",
             },
            {
             .id_ = PrefId::no_file_allocation_limit,
             .name_ = "no-file-allocation-limit",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "5M",
             .min_int_ = 0,
             .help_tags_ = tag::advanced | tag::file,
             .flags_ = task_rw,
             .value_hint_ = "SIZE",
             .description_ = "Skip disk space pre-allocation for files smaller than SIZE bytes.",
             },
            {
             .id_ = PrefId::on_download_complete,
             .name_ = "on-download-complete",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::advanced | tag::hook,
             .value_hint_ = "COMMAND",
             .description_ =
                    "Executable invoked when a download finishes (including seeding completion).", },
            {
             .id_ = PrefId::on_download_error,
             .name_ = "on-download-error",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::advanced | tag::hook,
             .value_hint_ = "COMMAND",
             .description_ = "Executable invoked when a download aborts due to an error.",
             },
            {
             .id_ = PrefId::on_download_pause,
             .name_ = "on-download-pause",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::advanced | tag::hook,
             .value_hint_ = "COMMAND",
             .description_ = "Executable invoked when an active download is paused.",
             },
            {
             .id_ = PrefId::on_download_start,
             .name_ = "on-download-start",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::advanced | tag::hook,
             .value_hint_ = "COMMAND",
             .description_ = "Executable invoked when a queued download transitions to active.",
             },
            {
             .id_ = PrefId::on_download_stop,
             .name_ = "on-download-stop",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::advanced | tag::hook,
             .value_hint_ = "COMMAND",
             .description_ = "Executable invoked when a download is stopped by user action.",
             },
            {
             .id_ = PrefId::optimize_concurrent_downloads,
             .name_ = "optimize-concurrent-downloads",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::optimize_concurrent,
             .default_value_ = "false",
             .aux_pref_first_ = PrefId::optimize_concurrent_downloads_coeffa,
             .aux_pref_second_ = PrefId::optimize_concurrent_downloads_coeffb,
             .help_tags_ = tag::advanced,
             .flags_ = perm::change_global,
             .value_hint_ = "true|false|A:B",
             .description_ =
                    "Dynamically tune active download concurrency from observed throughput.", },
            {
             .id_ = PrefId::optimize_concurrent_downloads_coeffa,
             .name_ = "optimize-concurrent-downloads-coeffA",
             .validator_ = ValidatorKind::float_number,
             .default_value_ = "5.0",
             .flags_ = perm::hidden,
             },
            {
             .id_ = PrefId::optimize_concurrent_downloads_coeffb,
             .name_ = "optimize-concurrent-downloads-coeffB",
             .validator_ = ValidatorKind::float_number,
             .default_value_ = "25.0",
             .flags_ = perm::hidden,
             },
            {
             .id_ = PrefId::parameterized_uri,
             .name_ = "parameterized-uri",
             .short_name_ = 'P',
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced,
             .flags_ = perm::initial | perm::change_global,
             .description_ =
                    "Expand brace sets {a,b} and numeric ranges [00-10:2] in input URIs.", },
            {
             .id_ = PrefId::pause,
             .name_ = "pause",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced | tag::rpc,
             .flags_ = perm::initial,
             .description_ = "Enqueue newly added downloads in paused state.",
             },
            {
             .id_ = PrefId::pause_metadata,
             .name_ = "pause-metadata",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced | tag::rpc,
             .flags_ = task_rw,
             .description_ =
                    "Pause follow-up downloads spawned from magnet, torrent, or metalink metadata.", },
            {
             .id_ = PrefId::quiet,
             .name_ = "quiet",
             .short_name_ = 'q',
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced,
             .description_ = "Suppress console progress and log output.",
             },
            {
             .id_ = PrefId::realtime_chunk_checksum,
             .name_ = "realtime-chunk-checksum",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::metalink | tag::checksum,
             .flags_ = task_rw,
             .description_ =
                    "Verify piece digests on the fly as segments finish when chunk hashes exist.", },
            {
             .id_ = PrefId::remove_control_file,
             .name_ = "remove-control-file",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced,
             .flags_ = task_rw,
             .description_ = "Import legacy .aria2 progress into resume.db and remove the "
                                ".aria2 file before resuming.", },
            {
             .id_ = PrefId::save_session,
             .name_ = "save-session",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::advanced,
             .flags_ = perm::change_global,
             .value_hint_ = "FILE",
             .description_ = "Serialize unfinished and errored tasks to FILE on exit.",
             },
            {
             .id_ = PrefId::save_session_interval,
             .name_ = "save-session-interval",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::advanced,
             .description_ =
                    "Interval in seconds between periodic --save-session writes (0 only on exit).", },
            {
             .id_ = PrefId::dscp,
             .name_ = "dscp",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::advanced,
             .description_ =
                    "Set Differentiated Services Code Point (DSCP) on outgoing IP packets.", },
            {
             .id_ = PrefId::rlimit_nofile,
             .name_ = "rlimit-nofile",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "1024",
             .min_int_ = 1,
             .help_tags_ = tag::advanced,
             .description_ = "Raise open file descriptor soft limit on POSIX platforms.",
             },
            {
             .id_ = PrefId::select_least_used_host,
             .name_ = "select-least-used-host",
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .flags_ = perm::hidden,
             },
            {
             .id_ = PrefId::show_console_readout,
             .name_ = "show-console-readout",
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::advanced,
             .description_ = "Render live progress readout line on terminal stdout.",
             },
            {
             .id_ = PrefId::socket_recv_buffer_size,
             .name_ = "socket-recv-buffer-size",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "0",
             .min_int_ = 0,
             .max_int_ = sixteen_mib,
             .help_tags_ = tag::advanced,
             .value_hint_ = "SIZE",
             .description_ =
                    "Configure SO_RCVBUF size in bytes on download sockets (0 uses OS default).", },
            {
             .id_ = PrefId::stderr_redirect,
             .name_ = "stderr",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced,
             .description_ = "Redirect console output messages from stdout to stderr.",
             },
            {
             .id_ = PrefId::stop,
             .name_ = "stop",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "0",
             .min_int_ = 0,
             .max_int_ = max_i32,
             .help_tags_ = tag::advanced,
             .description_ =
                    "Automatically shut down application after SEC seconds (0 disables).", },
            {
             .id_ = PrefId::stop_with_process,
             .name_ = "stop-with-process",
             .validator_ = ValidatorKind::integer,
             .min_int_ = 0,
             .help_tags_ = tag::advanced,
             .value_hint_ = "PID",
             .description_ = "Terminate automatically when the specified process ID exits.",
             },
            {
             .id_ = PrefId::summary_interval,
             .name_ = "summary-interval",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "60",
             .min_int_ = 0,
             .max_int_ = max_i32,
             .help_tags_ = tag::advanced,
             .description_ =
                    "Interval in seconds between periodic progress summary blocks (0 disables).", },
            {
             .id_ = PrefId::truncate_console_readout,
             .name_ = "truncate-console-readout",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::advanced,
             .description_ = "Truncate live progress readout line to fit terminal width.",
             },

        // RPC
#if defined(ARIA2_NEXT_ENABLE_WEBUI)
            {
             .id_ = PrefId::enable_webui,
             .name_ = "enable-webui",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::rpc,
             .description_ = "Serve the embedded Vue WebUI at /ui/ on the RPC HTTP server.",
             },
#endif
#if defined(ARIA2_NEXT_ENABLE_WEBUI_DIR)
            {
             .id_ = PrefId::webui_dir,
             .name_ = "webui-dir",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::rpc,
             .value_hint_ = "DIR",
             .description_ = "Override embedded WebUI files from a local directory (dev only).",
             },
#endif
            {
             .id_ = PrefId::rpc_allow_origin_all,
             .name_ = "rpc-allow-origin-all",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::rpc,
             .description_ = "Emit Access-Control-Allow-Origin: * header in RPC HTTP responses.",
             },
            {
             .id_ = PrefId::rpc_certificate,
             .name_ = "rpc-certificate",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::rpc,
             .flags_ = perm::must_exist,
             .value_hint_ = "FILE",
             .description_ =
                    "PEM/PKCS12 server certificate file for TLS-secured RPC (--rpc-secure).", },
            {
             .id_ = PrefId::rpc_listen_all,
             .name_ = "rpc-listen-all",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::rpc,
             .description_ =
                    "Bind RPC server to all network interfaces instead of loopback only.", },
            {
             .id_ = PrefId::rpc_listen_port,
             .name_ = "rpc-listen-port",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "6800",
             .min_int_ = min_unpriv_port,
             .max_int_ = max_u16,
             .help_tags_ = tag::rpc,
             .description_ = "TCP port number on which the RPC server listens.",
             },
            {
             .id_ = PrefId::rpc_max_request_size,
             .name_ = "rpc-max-request-size",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "2M",
             .min_int_ = 0,
             .help_tags_ = tag::rpc,
             .value_hint_ = "SIZE",
             .description_ = "Maximum accepted HTTP/WebSocket RPC request body size in bytes.",
             },
            {
             .id_ = PrefId::rpc_private_key,
             .name_ = "rpc-private-key",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::rpc,
             .flags_ = perm::must_exist,
             .value_hint_ = "FILE",
             .description_ = "PEM private key file paired with --rpc-certificate.",
             },
            {
             .id_ = PrefId::rpc_save_upload_metadata,
             .name_ = "rpc-save-upload-metadata",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::rpc,
             .flags_ = perm::initial | perm::change_global,
             .description_ = "Persist torrent or metalink metadata uploaded via RPC into --dir.",
             },
            {
             .id_ = PrefId::rpc_secret,
             .name_ = "rpc-secret",
             .validator_ = ValidatorKind::string_non_empty,
             .help_tags_ = tag::rpc,
             .flags_ = perm::erase_argv,
             .value_hint_ = "TOKEN",
             .description_ =
                    "Shared secret authorization token required in RPC calls as token:TOKEN.", },
            {
             .id_ = PrefId::rpc_secure,
             .name_ = "rpc-secure",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::rpc,
             .description_ = "Serve RPC endpoints over TLS (HTTPS and WSS).",
             },
            {
             .id_ = PrefId::rpc_user,
             .name_ = "rpc-user",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::rpc | tag::deprecated,
             .flags_ = perm::deprecated | perm::erase_argv,
             .description_ = "Deprecated RPC Basic-Auth username; prefer --rpc-secret.",
             },
            {
             .id_ = PrefId::rpc_passwd,
             .name_ = "rpc-passwd",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::rpc | tag::deprecated,
             .flags_ = perm::deprecated | perm::erase_argv,
             .description_ = "Deprecated RPC Basic-Auth password; prefer --rpc-secret.",
             },

            // HTTP / FTP shared
            {
             .id_ = PrefId::checksum,
             .name_ = "checksum",
             .validator_ = ValidatorKind::checksum,
             .help_tags_ = tag::ftp | tag::http | tag::checksum,
             .flags_ = perm::initial | perm::change_reserved,
             .value_hint_ = "TYPE=DIGEST",
             .description_ = "Expected whole-file hash digest (e.g. sha-256=HEX).",
             },
            {
             .id_ = PrefId::connect_timeout,
             .name_ = "connect-timeout",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "60",
             .min_int_ = 1,
             .max_int_ = max_timeout_sec,
             .help_tags_ = tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ = "Timeout in seconds while establishing a TCP/TLS connection.",
             },
            {
             .id_ = PrefId::dry_run,
             .name_ = "dry-run",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::ftp | tag::http,
             .flags_ = perm::initial | perm::change_global,
             .description_ = "Probe remote resource headers without writing file data to disk.",
             },
            {
             .id_ = PrefId::lowest_speed_limit,
             .name_ = "lowest-speed-limit",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::ftp | tag::http,
             .flags_ = task_rw,
             .value_hint_ = "SPEED",
             .description_ =
                    "Drop connection when transfer speed falls at or below SPEED bytes/sec.", },
            {
             .id_ = PrefId::max_file_not_found,
             .name_ = "max-file-not-found",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ =
                    "Fail download after receiving file-not-found responses N times (0 immediate).", },
            {
             .id_ = PrefId::max_tries,
             .name_ = "max-tries",
             .short_name_ = 'm',
             .validator_ = ValidatorKind::integer,
             .default_value_ = "5",
             .min_int_ = 0,
             .help_tags_ = tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ =
                    "Maximum retry attempts per URI upon transient errors (0 means unlimited).", },
            {
             .id_ = PrefId::no_netrc,
             .name_ = "no-netrc",
             .short_name_ = 'n',
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ = "Disable automatic credential lookup from .netrc.",
             },
            {
             .id_ = PrefId::out,
             .name_ = "out",
             .short_name_ = 'o',
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::basic | tag::ftp | tag::http | tag::file,
             .flags_ = perm::initial | perm::change_reserved,
             .value_hint_ = "FILE",
             .description_ =
                    "Output filename relative to --dir for single-file HTTP/FTP/SFTP downloads.", },
            {
             .id_ = PrefId::piece_length,
             .name_ = "piece-length",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "1M",
             .min_int_ = one_kib,
             .max_int_ = one_gib,
             .help_tags_ = tag::advanced | tag::ftp | tag::http,
             .flags_ = perm::initial | perm::change_global,
             .value_hint_ = "SIZE",
             .description_ = "Unit piece granularity for HTTP/FTP/SFTP range scheduling.",
             },
            {
             .id_ = PrefId::remote_time,
             .name_ = "remote-time",
             .short_name_ = 'R',
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ = "Apply remote Last-Modified / MDTM timestamp to downloaded file.",
             },
            {
             .id_ = PrefId::retry_wait,
             .name_ = "retry-wait",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "0",
             .min_int_ = 0,
             .max_int_ = max_timeout_sec,
             .help_tags_ = tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ = "Backoff delay in seconds before retrying a failed request.",
             },
            {
             .id_ = PrefId::reuse_uri,
             .name_ = "reuse-uri",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ =
                    "Recycle already-used URIs when all candidate mirrors are exhausted.", },
            {
             .id_ = PrefId::server_stat_if,
             .name_ = "server-stat-if",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::ftp | tag::http,
             .value_hint_ = "FILE",
             .description_ = "Load historical host throughput profile from FILE at startup.",
             },
            {
             .id_ = PrefId::server_stat_of,
             .name_ = "server-stat-of",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::ftp | tag::http,
             .flags_ = perm::change_global,
             .value_hint_ = "FILE",
             .description_ = "Save observed host throughput profile to FILE on exit.",
             },
            {
             .id_ = PrefId::server_stat_timeout,
             .name_ = "server-stat-timeout",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "86400",
             .min_int_ = 0,
             .max_int_ = max_i32,
             .help_tags_ = tag::ftp | tag::http,
             .description_ =
                    "Expiration age in seconds for entries loaded from --server-stat-if.", },
            {
             .id_ = PrefId::split,
             .name_ = "split",
             .short_name_ = 's',
             .validator_ = ValidatorKind::integer,
             .default_value_ = "5",
             .min_int_ = 1,
             .help_tags_ = tag::basic | tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ = "Download a single resource using up to N concurrent connections.",
             },
            {
             .id_ = PrefId::startup_idle_time,
             .name_ = "startup-idle-time",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "10",
             .min_int_ = 1,
             .max_int_ = max_short_timeout_sec,
             .help_tags_ = tag::advanced,
             .flags_ = perm::initial,
             .description_ = "Idle seconds before shutdown when no tasks remain (kept for "
                                "compatibility).", },
            {
             .id_ = PrefId::stream_piece_selector,
             .name_ = "stream-piece-selector",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "default",
             .allowed_values_ = piece_selector_values,
             .help_tags_ = tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ = "Piece selection algorithm for HTTP/FTP/SFTP segmented downloads.",
             },
            {
             .id_ = PrefId::timeout,
             .name_ = "timeout",
             .short_name_ = 't',
             .validator_ = ValidatorKind::integer,
             .default_value_ = "60",
             .min_int_ = 1,
             .max_int_ = max_timeout_sec,
             .help_tags_ = tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ =
                    "Read/write inactivity timeout in seconds on established connections.", },
            {
             .id_ = PrefId::uri_selector,
             .name_ = "uri-selector",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "feedback",
             .allowed_values_ = uri_selector_values,
             .help_tags_ = tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ = "Mirror URI selection algorithm when multiple URLs are supplied.",
             },

            // HTTP specific
            {
             .id_ = PrefId::ca_certificate,
             .name_ = "ca-certificate",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::http | tag::https,
             .value_hint_ = "FILE",
             .description_ = "Trusted CA bundle PEM file used to verify peer TLS certificates.",
             },
            {
             .id_ = PrefId::certificate,
             .name_ = "certificate",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::http | tag::https,
             .flags_ = perm::must_exist,
             .value_hint_ = "FILE",
             .description_ =
                    "Client certificate file presented during mutual-TLS authentication.", },
            {
             .id_ = PrefId::check_certificate,
             .name_ = "check-certificate",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::http | tag::https,
             .description_ = "Verify server TLS certificate chain and hostname.",
             },
            {
             .id_ = PrefId::content_disposition_default_utf8,
             .name_ = "content-disposition-default-utf8",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::advanced | tag::http,
             .flags_ = task_rw,
             .description_ = "Decode unquoted Content-Disposition filename parameters as UTF-8 "
                                "instead of ISO-8859-1.", },
            {
             .id_ = PrefId::enable_http_keep_alive,
             .name_ = "enable-http-keep-alive",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::http,
             .flags_ = task_rw,
             .description_ = "Enable persistent HTTP/1.1 keep-alive connections.",
             },
            {
             .id_ = PrefId::enable_http_pipelining,
             .name_ = "enable-http-pipelining",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::http,
             .flags_ = task_rw,
             .description_ = "Enable HTTP/1.1 request pipelining.",
             },
            {
             .id_ = PrefId::enable_http2,
             .name_ = "enable-http2",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::http,
             .flags_ = task_rw,
             .description_ = "Negotiate HTTP/2 (h2) over TLS via ALPN when supported.",
             },
            {
             .id_ = PrefId::enable_http3,
             .name_ = "enable-http3",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::http,
             .flags_ = task_rw,
             .description_ = "Upgrade HTTPS requests to HTTP/3 (h3) over QUIC when advertised "
                                "via Alt-Svc, falling back to HTTP/2 or HTTP/1.1 on failure.", },
            {
             .id_ = PrefId::header,
             .name_ = "header",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::http,
             .flags_ = task_rw | perm::cumulative,
             .value_hint_ = "HEADER",
             .description_ =
                    "Append custom HTTP request header line (may be specified multiple times).", },
            {
             .id_ = PrefId::http_accept_gzip,
             .name_ = "http-accept-gzip",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::http,
             .flags_ = task_rw,
             .description_ =
#if defined(ARIA2_NEXT_HAVE_BROTLI) && defined(ARIA2_NEXT_HAVE_ZSTD)
                    "Send Accept-Encoding: gzip, deflate, br, zstd and transparently decompress "
                    "responses.",
#elif defined(ARIA2_NEXT_HAVE_BROTLI)
                    "Send Accept-Encoding: gzip, deflate, br and transparently decompress "
                    "responses.",
#elif defined(ARIA2_NEXT_HAVE_ZSTD)
                    "Send Accept-Encoding: gzip, deflate, zstd and transparently decompress "
                    "responses.",
#else
                    "Send Accept-Encoding: gzip, deflate and transparently decompress responses.",
#endif
             },
            {
             .id_ = PrefId::http_auth_challenge,
             .name_ = "http-auth-challenge",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::http,
             .flags_ = task_rw,
             .description_ =
                    "Send HTTP credentials only after receiving a 401 WWW-Authenticate challenge.", },
            {
             .id_ = PrefId::http_no_cache,
             .name_ = "http-no-cache",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::http,
             .flags_ = task_rw,
             .description_ = "Send Cache-Control: no-cache and Pragma: no-cache headers.",
             },
            {
             .id_ = PrefId::http_passwd,
             .name_ = "http-passwd",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::basic | tag::http,
             .flags_ = task_rw | perm::erase_argv,
             .description_ = "Default HTTP authentication password.",
             },
            {
             .id_ = PrefId::http_user,
             .name_ = "http-user",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::basic | tag::http,
             .flags_ = task_rw | perm::erase_argv,
             .description_ = "Default HTTP authentication username.",
             },
            {
             .id_ = PrefId::load_cookies,
             .name_ = "load-cookies",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::basic | tag::http | tag::cookie,
             .value_hint_ = "FILE",
             .description_ =
                    "Load cookies from Netscape/Mozilla text file or SQLite cookie database.", },
            {
             .id_ = PrefId::max_http_pipelining,
             .name_ = "max-http-pipelining",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "2",
             .min_int_ = 1,
             .max_int_ = max_pipelining,
             .help_tags_ = tag::http,
             .flags_ = perm::initial | perm::change_global,
             .description_ = "Maximum pipelined HTTP/1.1 requests (kept for compatibility).",
             },
            {
             .id_ = PrefId::private_key,
             .name_ = "private-key",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::http | tag::https,
             .value_hint_ = "FILE",
             .description_ = "Client private key PEM file paired with --certificate.",
             },
            {
             .id_ = PrefId::referer,
             .name_ = "referer",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::http,
             .flags_ = task_rw,
             .value_hint_ = "URI|*",
             .description_ = "Set HTTP Referer header ('*' uses the request URI itself).",
             },
            {
             .id_ = PrefId::save_cookies,
             .name_ = "save-cookies",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::http | tag::cookie,
             .flags_ = perm::change_global,
             .value_hint_ = "FILE",
             .description_ = "Save session and persistent cookies in Netscape format to FILE.",
             },
            {
             .id_ = PrefId::use_head,
             .name_ = "use-head",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::http,
             .flags_ = task_rw,
             .description_ = "Issue an initial HTTP HEAD probe before GET requests.",
             },
            {
             .id_ = PrefId::no_want_digest_header,
             .name_ = "no-want-digest-header",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::http,
             .flags_ = task_rw,
             .description_ = "Omit RFC 3230 Want-Digest header from outgoing HTTP requests.",
             },
            {
             .id_ = PrefId::user_agent,
             .name_ = "user-agent",
             .short_name_ = 'U',
             .validator_ = ValidatorKind::string_any,
             .default_value_ = "aria2-next/0.1.0",
             .help_tags_ = tag::http,
             .flags_ = task_rw,
             .description_ = "Set User-Agent string sent in HTTP/HTTPS requests.",
             },

            // FTP / SFTP specific
            {
             .id_ = PrefId::ftp_passwd,
             .name_ = "ftp-passwd",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::basic | tag::ftp,
             .flags_ = task_rw | perm::erase_argv,
             .description_ = "Default FTP/FTPS/SFTP password.",
             },
            {
             .id_ = PrefId::ftp_pasv,
             .name_ = "ftp-pasv",
             .short_name_ = 'p',
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::ftp,
             .flags_ = task_rw,
             .description_ = "Use passive data mode (EPSV/PASV) instead of active mode "
                                "(EPRT/PORT) in FTP/FTPS.", },
            {
             .id_ = PrefId::ftp_reuse_connection,
             .name_ = "ftp-reuse-connection",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::ftp,
             .flags_ = task_rw,
             .description_ = "Reuse authenticated FTP/FTPS control connections across segments.",
             },
            {
             .id_ = PrefId::ftp_type,
             .name_ = "ftp-type",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "binary",
             .allowed_values_ = ftp_type_values,
             .help_tags_ = tag::ftp,
             .flags_ = task_rw,
             .description_ = "FTP transfer representation type (binary TYPE I or ascii TYPE A).",
             },
            {
             .id_ = PrefId::ftp_user,
             .name_ = "ftp-user",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::basic | tag::ftp,
             .flags_ = task_rw | perm::erase_argv,
             .description_ = "Default FTP/FTPS/SFTP username.",
             },
            {
             .id_ = PrefId::ssh_host_key_md,
             .name_ = "ssh-host-key-md",
             .validator_ = ValidatorKind::checksum,
             .allowed_values_ = ssh_digest_values,
             .help_tags_ = tag::ftp,
             .flags_ = task_rw,
             .value_hint_ = "TYPE=DIGEST",
             .description_ =
                    "Expected SFTP server host key fingerprint (sha-256, sha-1, or md5).", },
            {
             .id_ = PrefId::netrc_path,
             .name_ = "netrc-path",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::advanced | tag::ftp | tag::http,
             .value_hint_ = "FILE",
             .description_ = "Path to the .netrc credentials file.",
             },

            // Proxy options (with SOCKS5 / SOCKS5h and BT UDP SOCKS5 support)
            {
             .id_ = PrefId::http_proxy,
             .name_ = "http-proxy",
             .validator_ = ValidatorKind::http_or_socks_proxy,
             .help_tags_ = tag::http,
             .flags_ = task_rw,
             .value_hint_ = "[http://|https://|socks5://|socks5h://][USER:PASS@]HOST[:PORT]",
             .description_ = "Proxy server for HTTP requests (pass empty string \"\" to clear).",
             },
            {
             .id_ = PrefId::http_proxy_passwd,
             .name_ = "http-proxy-passwd",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::http,
             .flags_ = task_rw | perm::erase_argv,
             .description_ = "Password for --http-proxy authentication.",
             },
            {
             .id_ = PrefId::http_proxy_user,
             .name_ = "http-proxy-user",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::http,
             .flags_ = task_rw | perm::erase_argv,
             .description_ = "Username for --http-proxy authentication.",
             },
            {
             .id_ = PrefId::https_proxy,
             .name_ = "https-proxy",
             .validator_ = ValidatorKind::http_or_socks_proxy,
             .help_tags_ = tag::http | tag::https,
             .flags_ = task_rw,
             .value_hint_ = "[http://|https://|socks5://|socks5h://][USER:PASS@]HOST[:PORT]",
             .description_ =
                    "Proxy server for HTTPS requests (pass empty string \"\" to clear).", },
            {
             .id_ = PrefId::https_proxy_passwd,
             .name_ = "https-proxy-passwd",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::http | tag::https,
             .flags_ = task_rw | perm::erase_argv,
             .description_ = "Password for --https-proxy authentication.",
             },
            {
             .id_ = PrefId::https_proxy_user,
             .name_ = "https-proxy-user",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::http | tag::https,
             .flags_ = task_rw | perm::erase_argv,
             .description_ = "Username for --https-proxy authentication.",
             },
            {
             .id_ = PrefId::ftp_proxy,
             .name_ = "ftp-proxy",
             .validator_ = ValidatorKind::http_or_socks_proxy,
             .help_tags_ = tag::ftp,
             .flags_ = task_rw,
             .value_hint_ = "[http://|https://|socks5://|socks5h://][USER:PASS@]HOST[:PORT]",
             .description_ =
                    "Proxy server for FTP/FTPS/SFTP connections (pass empty string \"\" to clear).", },
            {
             .id_ = PrefId::ftp_proxy_passwd,
             .name_ = "ftp-proxy-passwd",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::ftp,
             .flags_ = task_rw | perm::erase_argv,
             .description_ = "Password for --ftp-proxy authentication.",
             },
            {
             .id_ = PrefId::ftp_proxy_user,
             .name_ = "ftp-proxy-user",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::ftp,
             .flags_ = task_rw | perm::erase_argv,
             .description_ = "Username for --ftp-proxy authentication.",
             },
            {
             .id_ = PrefId::bt_udp_socks_proxy,
             .name_ = "bt-udp-socks-proxy",
             .validator_ = ValidatorKind::socks_proxy,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .value_hint_ = "[socks5://|socks5h://][USER:PASS@]HOST[:PORT]",
             .description_ =
                    "SOCKS5 UDP Associate proxy used for BitTorrent DHT and UDP trackers.", },
            {
             .id_ = PrefId::bt_udp_socks_proxy_passwd,
             .name_ = "bt-udp-socks-proxy-passwd",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw | perm::erase_argv,
             .description_ = "Password for --bt-udp-socks-proxy authentication.",
             },
            {
             .id_ = PrefId::bt_udp_socks_proxy_user,
             .name_ = "bt-udp-socks-proxy-user",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw | perm::erase_argv,
             .description_ = "Username for --bt-udp-socks-proxy authentication.",
             },
            {
             .id_ = PrefId::all_proxy,
             .name_ = "all-proxy",
             .validator_ = ValidatorKind::http_or_socks_proxy,
             .help_tags_ = tag::ftp | tag::http | tag::https,
             .flags_ = task_rw,
             .value_hint_ = "[http://|https://|socks5://|socks5h://][USER:PASS@]HOST[:PORT]",
             .description_ =
                    "Fallback proxy server for all protocols unless overridden per protocol.", },
            {
             .id_ = PrefId::all_proxy_passwd,
             .name_ = "all-proxy-passwd",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::ftp | tag::http | tag::https,
             .flags_ = task_rw | perm::erase_argv,
             .description_ = "Password for --all-proxy authentication.",
             },
            {
             .id_ = PrefId::all_proxy_user,
             .name_ = "all-proxy-user",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::ftp | tag::http | tag::https,
             .flags_ = task_rw | perm::erase_argv,
             .description_ = "Username for --all-proxy authentication.",
             },
            {
             .id_ = PrefId::no_proxy,
             .name_ = "no-proxy",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::ftp | tag::http | tag::https,
             .flags_ = task_rw,
             .value_hint_ = "HOST,DOMAIN,CIDR",
             .description_ = "Comma-separated list of hosts, domain suffixes, or CIDR blocks "
                                "that bypass proxies.", },
            {
             .id_ = PrefId::proxy_method,
             .name_ = "proxy-method",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "get",
             .allowed_values_ = proxy_method_values,
             .help_tags_ = tag::ftp | tag::http,
             .flags_ = task_rw,
             .description_ = "HTTP proxy request method ('get' or 'tunnel' CONNECT; HTTPS "
                                "always uses tunnel).", },

            // BitTorrent / Metalink shared
            {
             .id_ = PrefId::select_file,
             .name_ = "select-file",
             .validator_ = ValidatorKind::int_range_segments,
             .min_int_ = 1,
             .max_int_ = one_mi_count,
             .help_tags_ = tag::bittorrent | tag::metalink,
             .flags_ = perm::initial | perm::change_reserved,
             .value_hint_ = "INDEX...",
             .description_ = "Select 1-based file index list or ranges (e.g. 1-5,8) to download "
                                "in multi-file tasks.", },
            {
             .id_ = PrefId::show_files,
             .name_ = "show-files",
             .short_name_ = 'S',
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::basic | tag::bittorrent | tag::metalink,
             .description_ =
                    "Print file table of given .torrent or .metalink and exit without downloading.", },

            // BitTorrent specific
            {
             .id_ = PrefId::bt_detach_seed_only,
             .name_ = "bt-detach-seed-only",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::bittorrent,
             .description_ =
                    "Exclude pure seeding tasks when counting --max-concurrent-downloads slots.", },
            {
             .id_ = PrefId::bt_enable_hook_after_hash_check,
             .name_ = "bt-enable-hook-after-hash-check",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ = "Fire download-complete hook even when a torrent finishes solely "
                                "via local hash check.", },
#if defined(ARIA2_NEXT_ENABLE_BT)
            {
             .id_ = PrefId::enable_eta_tail_split,
             .name_ = "enable-eta-tail-split",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::advanced | tag::http | tag::ftp,
             .flags_ = task_rw,
             .description_ = "Enable ETA-aware dynamic tail-splitting of slow active segments "
                                "(applies to all stream-piece-selector modes).", },
            {
             .id_ = PrefId::bt_enable_upnp,
             .name_ = "bt-enable-upnp",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .allowed_values_ = {},
             .help_tags_ = tag::bittorrent,
             .flags_ = 0U,
             .value_hint_ = {},
             .description_ = "Request temporary IPv4 UPnP mappings for BT TCP and DHT UDP "
                                "listeners at startup.", },
            {
             .id_ = PrefId::bt_seed_buffer_guard,
             .name_ = "bt-seed-buffer-guard",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = perm::initial | perm::change_global,
             .description_ = "Pause new seeding connections and shed idle seed peers when "
                                "system socket buffers are under pressure.", },
            {
             .id_ = PrefId::bt_seed_max_time_wait,
             .name_ = "bt-seed-max-time-wait",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "12000",
             .min_int_ = 0,
             .max_int_ = max_i32,
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = perm::initial | perm::change_global,
             .value_hint_ = "COUNT",
             .description_ =
                    "Critical TCP TIME_WAIT count for seeding buffer guard (0 disables).", },
            {
             .id_ = PrefId::bt_seed_max_nonpaged_mib,
             .name_ = "bt-seed-max-nonpaged-mib",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "0",
             .min_int_ = 0,
             .max_int_ = max_i32,
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = perm::initial | perm::change_global,
             .value_hint_ = "MIB",
             .description_ = "Non-paged pool ceiling in MiB for seeding buffer guard "
                                "(0 uses Windows registry NonPagedPoolSize if configured).", },
            {
             .id_ = PrefId::bt_seed_max_tcp_fail_rate,
             .name_ = "bt-seed-max-tcp-fail-rate",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "0",
             .min_int_ = 0,
             .max_int_ = max_i32,
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = perm::initial | perm::change_global,
             .value_hint_ = "COUNT",
             .description_ = "Critical TCP connection failure delta per 10s window "
                                "for seeding buffer guard (0 disables).", },
            {
             .id_ = PrefId::bt_seed_min_avail_mem_mib,
             .name_ = "bt-seed-min-avail-mem-mib",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "0",
             .min_int_ = 0,
             .max_int_ = max_i32,
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = perm::initial | perm::change_global,
             .value_hint_ = "MIB",
             .description_ = "Minimum available physical memory in MiB before seeding buffer "
                                "guard triggers (0 disables).", },
            {
             .id_ = PrefId::bt_super_seeding,
             .name_ = "bt-super-seeding",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ = "Enable BEP 16 super-seeding (initial seeding) mode on the "
                                "native BitTorrent backend.", },
            {
             .id_ = PrefId::bt_enable_peer_priority,
             .name_ = "bt-enable-peer-priority",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = task_rw,
             .description_ = "Enable BEP 40 canonical peer priority ordering on the "
                                "native BitTorrent backend.", },
            {
             .id_ = PrefId::bt_enable_smart_ban,
             .name_ = "bt-enable-smart-ban",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = task_rw,
             .description_ = "Enable block-level Smart Ban on hash failure in the "
                                "native BitTorrent backend.", },
            {
             .id_ = PrefId::bt_enable_holepunch,
             .name_ = "bt-enable-holepunch",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = task_rw,
             .description_ = "Enable BEP 55 ut_holepunch NAT traversal on public torrents "
                                "with the native BitTorrent backend.", },
            {
             .id_ = PrefId::bt_anonymous_mode,
             .name_ = "bt-anonymous-mode",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = perm::initial,
             .description_ = "Enable strict anonymous mode (suppress peer_agent/listen_port, "
                                "disable UPnP/LPD/DHT/holepunch/direct uTP, require proxy).", },
            {
             .id_ = PrefId::i2p_sam_proxy,
             .name_ = "i2p-sam-proxy",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = perm::initial,
             .value_hint_ = "HOST[:PORT]",
             .description_ = "I2P SAMv3 bridge endpoint (default port 7656) for .i2p tracker "
                                "connections.", },
            {
             .id_ = PrefId::bt_enable_fast_ext,
             .name_ = "bt-enable-fast-ext",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = task_rw,
             .description_ = "Enable BEP 6 Fast Extension (have_all, have_none, suggest_piece, "
                                "allowed_fast) on the native BitTorrent backend.", },
            {
             .id_ = PrefId::bt_enable_tit_for_tat,
             .name_ = "bt-enable-tit-for-tat",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = task_rw,
             .description_ = "Enable Tit-for-Tat, Optimistic Unchoke, and Anti-snubbing "
                                "scheduling on the native BitTorrent backend.", },
            {
             .id_ = PrefId::bt_sequential_download,
             .name_ = "bt-sequential-download",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ = "Download BitTorrent pieces strictly in ascending sequential order "
                                "(useful for media streaming).", },
            {
             .id_ = PrefId::bt_enable_endgame,
             .name_ = "bt-enable-endgame",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = task_rw,
             .description_ = "Enable endgame duplicate block requests for the last remaining "
                                "pieces on the native BitTorrent backend.", },
            {
             .id_ = PrefId::bt_file_priority,
             .name_ = "bt-file-priority",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::bittorrent,
             .flags_ = perm::initial | perm::change_reserved,
             .value_hint_ = "INDEX=PRIORITY[,...]",
             .description_ = "Set per-file download priority (low/normal/high/top or 0-3) "
                                "for multi-file torrents on the native backend.", },
            {
             .id_ = PrefId::bt_max_global_unchoked,
             .name_ = "bt-max-global-unchoked",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "16",
             .min_int_ = 0,
             .max_int_ = 1024,
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = perm::initial | perm::change_global,
             .value_hint_ = "NUM",
             .description_ = "Maximum cross-task unchoked upload peer slots across all native "
                                "BitTorrent transfers (0 for unlimited).", },
            {
             .id_ = PrefId::bt_dht_enforce_bep42,
             .name_ = "bt-dht-enforce-bep42",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = perm::initial,
             .description_ = "Enforce BEP 42 CRC32C node ID validation for global-scope DHT "
                                "peers on the native BitTorrent backend.", },
            {
             .id_ = PrefId::bt_ip_filter,
             .name_ = "bt-ip-filter",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = perm::initial | perm::change_global,
             .value_hint_ = "PATH_OR_CIDRS",
             .description_ = "Path to an ipfilter.dat file or comma-separated IPv4/IPv6 CIDR "
                                "ranges to block on the native BitTorrent backend.", },
            {
             .id_ = PrefId::bt_seed_cache_size,
             .name_ = "bt-seed-cache-size",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "16M",
             .min_int_ = 0,
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = perm::initial | perm::change_global,
             .value_hint_ = "SIZE",
             .description_ = "Shared LRU read cache budget per seeding torrent (0 to disable).",
             },
            {
             .id_ = PrefId::bt_seed_choking_algorithm,
             .name_ = "bt-seed-choking-algorithm",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "round_robin",
             .allowed_values_ = bt_seed_choking_values,
             .help_tags_ = tag::bittorrent | tag::advanced,
             .flags_ = perm::initial | perm::change_global,
             .value_hint_ = "ALGO",
             .description_ =
                    "Choking algorithm used while seeding (round_robin, fastest_upload, "
                    "anti_leech).", },
#endif
            {
             .id_ = PrefId::bt_enable_lpd,
             .name_ = "bt-enable-lpd",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ = "Enable BitTorrent Local Peer Discovery (BEP 14).",
             },
            {
             .id_ = PrefId::bt_exclude_tracker,
             .name_ = "bt-exclude-tracker",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .value_hint_ = "URI[,URI...]|*",
             .description_ =
                    "Comma-separated tracker URIs to remove ('*' removes all embedded trackers).", },
            {
             .id_ = PrefId::bt_external_ip,
             .name_ = "bt-external-ip",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .value_hint_ = "IP",
             .description_ = "External IP address reported to BitTorrent trackers and DHT.",
             },
            {
             .id_ = PrefId::bt_force_encryption,
             .name_ = "bt-force-encryption",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ =
                    "Require full MSE/PE RC4 stream encryption and reject unencrypted peers.", },
            {
             .id_ = PrefId::bt_keep_alive_interval,
             .name_ = "bt-keep-alive-interval",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "120",
             .min_int_ = 1,
             .max_int_ = max_bt_timeout_sec,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ = "Interval in seconds between BitTorrent keep-alive frames.",
             },
            {
             .id_ = PrefId::bt_hash_check_seed,
             .name_ = "bt-hash-check-seed",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::bittorrent | tag::checksum,
             .flags_ = task_rw,
             .description_ =
                    "Enter seeding mode after a full hash check confirms all pieces are complete.", },
            {
             .id_ = PrefId::bt_load_saved_metadata,
             .name_ = "bt-load-saved-metadata",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ = "Load previously saved <infohash>.torrent from disk before "
                                "fetching magnet metadata.", },
            {
             .id_ = PrefId::bt_lpd_interface,
             .name_ = "bt-lpd-interface",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::bittorrent,
             .value_hint_ = "IFACE|IP",
             .description_ =
                    "Network interface or IP address used for Local Peer Discovery multicast.", },
            {
             .id_ = PrefId::bt_max_open_files,
             .name_ = "bt-max-open-files",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "100",
             .min_int_ = 1,
             .help_tags_ = tag::bittorrent,
             .flags_ = perm::change_global,
             .description_ =
                    "Maximum number of files simultaneously kept open by the BitTorrent file pool.", },
            {
             .id_ = PrefId::bt_max_peers,
             .name_ = "bt-max-peers",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "55",
             .min_int_ = 0,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_dynamic,
             .description_ = "Maximum connected peers per torrent (0 means unlimited).",
             },
            {
             .id_ = PrefId::bt_metadata_only,
             .name_ = "bt-metadata-only",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ =
                    "Download magnet metadata only without transferring torrent payload files.", },
            {
             .id_ = PrefId::bt_min_crypto_level,
             .name_ = "bt-min-crypto-level",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "plain",
             .allowed_values_ = bt_crypto_values,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ =
                    "Minimum BitTorrent MSE encryption level ('plain' header or 'arc4' payload).", },
            {
             .id_ = PrefId::bt_prioritize_piece,
             .name_ = "bt-prioritize-piece",
             .validator_ = ValidatorKind::prioritize_piece,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .value_hint_ = "head[=SIZE],tail[=SIZE]",
             .description_ =
                    "Prioritize initial and/or trailing pieces of each file for media preview.", },
            {
             .id_ = PrefId::bt_remove_unselected_file,
             .name_ = "bt-remove-unselected-file",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::bittorrent,
             .flags_ = task_dynamic,
             .description_ = "Delete unselected files from disk when a selective BitTorrent "
                                "download completes.", },
            {
             .id_ = PrefId::bt_request_peer_speed_limit,
             .name_ = "bt-request-peer-speed-limit",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "50K",
             .min_int_ = 0,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_dynamic,
             .value_hint_ = "SPEED",
             .description_ =
                    "Request additional peers when torrent download rate is below SPEED bytes/sec.", },
            {
             .id_ = PrefId::bt_require_crypto,
             .name_ = "bt-require-crypto",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ =
                    "Require BitTorrent MSE handshake and reject legacy unencrypted handshakes.", },
            {
             .id_ = PrefId::bt_request_timeout,
             .name_ = "bt-request-timeout",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "60",
             .min_int_ = 1,
             .max_int_ = max_timeout_sec,
             .flags_ = perm::hidden,
             },
            {
             .id_ = PrefId::bt_seed_unverified,
             .name_ = "bt-seed-unverified",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ =
                    "Start seeding immediately using saved piece state without re-hashing files.", },
            {
             .id_ = PrefId::bt_save_metadata,
             .name_ = "bt-save-metadata",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ = "Save fetched magnet metadata as <infohash>.torrent inside --dir.",
             },
            {
             .id_ = PrefId::bt_backend,
             .name_ = "bt-backend",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "native",
             .allowed_values_ = bt_backend_values,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ =
#if defined(ARIA2_NEXT_ENABLE_BT_LIBTORRENT)
                    "Select the BitTorrent backend (defaults to native; falls back to "
                    "libtorrent for unsupported tasks when available).",
#else
                    "Select the BitTorrent backend (this build only includes native).",
#endif
             },
            {
             .id_ = PrefId::bt_stop_timeout,
             .name_ = "bt-stop-timeout",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ = "Stop torrent if download rate stays at 0 for SEC consecutive "
                                "seconds (0 disables).", },
            {
             .id_ = PrefId::bt_timeout,
             .name_ = "bt-timeout",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "180",
             .min_int_ = 1,
             .max_int_ = max_timeout_sec,
             .flags_ = perm::hidden,
             },
            {
             .id_ = PrefId::bt_tracker,
             .name_ = "bt-tracker",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .value_hint_ = "URI[,URI...]",
             .description_ = "Comma-separated list of extra BitTorrent tracker announce URIs.",
             },
            {
             .id_ = PrefId::bt_tracker_connect_timeout,
             .name_ = "bt-tracker-connect-timeout",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "60",
             .min_int_ = 1,
             .max_int_ = max_timeout_sec,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ = "Connect timeout in seconds when contacting HTTP/HTTPS trackers.",
             },
            {
             .id_ = PrefId::bt_tracker_interval,
             .name_ = "bt-tracker-interval",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ =
                    "Override tracker announce interval in seconds (0 honors tracker response).", },
            {
             .id_ = PrefId::bt_tracker_timeout,
             .name_ = "bt-tracker-timeout",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "60",
             .min_int_ = 1,
             .max_int_ = max_timeout_sec,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ = "Response timeout in seconds for tracker requests.",
             },
            {
             .id_ = PrefId::dht_entry_point,
             .name_ = "dht-entry-point",
             .validator_ = ValidatorKind::host_port,
             .aux_pref_first_ = PrefId::dht_entry_point_host,
             .aux_pref_second_ = PrefId::dht_entry_point_port,
             .help_tags_ = tag::bittorrent,
             .value_hint_ = "HOST:PORT",
             .description_ = "Bootstrap node endpoint for IPv4 BitTorrent DHT network.",
             },
            {
             .id_ = PrefId::dht_entry_point_host,
             .name_ = "dht-entry-point-host",
             .flags_ = perm::hidden,
             },
            {
             .id_ = PrefId::dht_entry_point_port,
             .name_ = "dht-entry-point-port",
             .flags_ = perm::hidden,
             },
            {
             .id_ = PrefId::dht_entry_point6,
             .name_ = "dht-entry-point6",
             .validator_ = ValidatorKind::host_port,
             .aux_pref_first_ = PrefId::dht_entry_point_host6,
             .aux_pref_second_ = PrefId::dht_entry_point_port6,
             .help_tags_ = tag::bittorrent,
             .value_hint_ = "HOST:PORT",
             .description_ = "Bootstrap node endpoint for IPv6 BitTorrent DHT network.",
             },
            {
             .id_ = PrefId::dht_entry_point_host6,
             .name_ = "dht-entry-point-host6",
             .flags_ = perm::hidden,
             },
            {
             .id_ = PrefId::dht_entry_point_port6,
             .name_ = "dht-entry-point-port6",
             .flags_ = perm::hidden,
             },
            {
             .id_ = PrefId::dht_file_path,
             .name_ = "dht-file-path",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::bittorrent,
             .value_hint_ = "FILE",
             .description_ = "File path used to persist IPv4 DHT routing table state.",
             },
            {
             .id_ = PrefId::dht_file_path6,
             .name_ = "dht-file-path6",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::bittorrent,
             .value_hint_ = "FILE",
             .description_ = "File path used to persist IPv6 DHT routing table state.",
             },
            {
             .id_ = PrefId::dht_listen_addr,
             .name_ = "dht-listen-addr",
             .help_tags_ = tag::basic | tag::bittorrent,
             .flags_ = perm::hidden,
             },
            {
             .id_ = PrefId::dht_listen_addr6,
             .name_ = "dht-listen-addr6",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::basic | tag::bittorrent,
             .value_hint_ = "ADDR",
             .description_ = "Local IPv6 interface address bound for IPv6 DHT UDP socket.",
             },
            {
             .id_ = PrefId::dht_listen_port,
             .name_ = "dht-listen-port",
             .validator_ = ValidatorKind::int_range_segments,
             .default_value_ = "6881-6999",
             .min_int_ = min_unpriv_port,
             .max_int_ = max_u16,
             .help_tags_ = tag::basic | tag::bittorrent,
             .value_hint_ = "PORT...",
             .description_ = "UDP port or range tried when binding the DHT listener.",
             },
            {
             .id_ = PrefId::dht_message_timeout,
             .name_ = "dht-message-timeout",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "10",
             .min_int_ = 1,
             .max_int_ = max_short_timeout_sec,
             .help_tags_ = tag::bittorrent,
             .description_ = "Timeout in seconds for individual DHT RPC queries.",
             },
            {
             .id_ = PrefId::enable_dht,
             .name_ = "enable-dht",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::basic | tag::bittorrent,
             .description_ = "Enable IPv4 mainline DHT peer discovery.",
             },
            {
             .id_ = PrefId::enable_dht6,
             .name_ = "enable-dht6",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "false",
             .help_tags_ = tag::basic | tag::bittorrent,
             .description_ = "Enable IPv6 mainline DHT peer discovery.",
             },
            {
             .id_ = PrefId::enable_peer_exchange,
             .name_ = "enable-peer-exchange",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ =
                    "Enable BitTorrent Peer Exchange (ut_pex) extension for public torrents.", },
            {
             .id_ = PrefId::follow_torrent,
             .name_ = "follow-torrent",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "true",
             .allowed_values_ = follow_mode_values,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .description_ = "Automatically start torrent content download when a .torrent file "
                                "is fetched ('true', 'mem', 'false').", },
            {
             .id_ = PrefId::index_out,
             .name_ = "index-out",
             .short_name_ = 'O',
             .validator_ = ValidatorKind::index_out,
             .help_tags_ = tag::bittorrent,
             .flags_ = perm::initial | perm::change_reserved | perm::cumulative,
             .value_hint_ = "INDEX=PATH",
             .description_ =
                    "Remap output path of 1-based file INDEX in multi-file torrent (repeatable).", },
            {
             .id_ = PrefId::listen_port,
             .name_ = "listen-port",
             .validator_ = ValidatorKind::int_range_segments,
             .default_value_ = "6881-6999",
             .min_int_ = min_unpriv_port,
             .max_int_ = max_u16,
             .help_tags_ = tag::basic | tag::bittorrent,
             .value_hint_ = "PORT...",
             .description_ =
                    "TCP/uTP port or range used for incoming BitTorrent peer connections.", },
            {
             .id_ = PrefId::max_overall_upload_limit,
             .name_ = "max-overall-upload-limit",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::basic | tag::bittorrent,
             .flags_ = perm::change_global,
             .value_hint_ = "SPEED",
             .description_ =
                    "Global upload rate cap in bytes/sec across all torrents (0 unlimited).", },
            {
             .id_ = PrefId::max_upload_limit,
             .name_ = "max-upload-limit",
             .short_name_ = 'u',
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::basic | tag::bittorrent,
             .flags_ = task_dynamic,
             .value_hint_ = "SPEED",
             .description_ = "Per-torrent upload rate cap in bytes/sec (0 unlimited).",
             },
            {
             .id_ = PrefId::on_bt_download_complete,
             .name_ = "on-bt-download-complete",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::advanced | tag::hook,
             .value_hint_ = "COMMAND",
             .description_ = "Executable invoked when BitTorrent payload download finishes and "
                                "seeding begins.", },
            {
             .id_ = PrefId::peer_connection_timeout,
             .name_ = "peer-connection-timeout",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "20",
             .min_int_ = 1,
             .max_int_ = max_timeout_sec,
             .flags_ = perm::hidden,
             },
            {
             .id_ = PrefId::peer_id_prefix,
             .name_ = "peer-id-prefix",
             .validator_ = ValidatorKind::string_any,
             .default_value_ = "A2-0-1-0-",
             .help_tags_ = tag::bittorrent,
             .description_ = "20-byte BitTorrent peer ID prefix (up to 20 ASCII bytes).",
             },
            {
             .id_ = PrefId::peer_agent,
             .name_ = "peer-agent",
             .validator_ = ValidatorKind::string_any,
             .default_value_ = "aria2-next/0.1.0",
             .help_tags_ = tag::bittorrent,
             .description_ =
                    "Client version string advertised in BEP 10 extended BitTorrent handshake.", },
            {
             .id_ = PrefId::seed_time,
             .name_ = "seed-time",
             .validator_ = ValidatorKind::float_number,
             .min_float_ = 0.0,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .value_hint_ = "MINUTES",
             .description_ = "Maximum seeding duration in minutes after torrent download "
                                "finishes (0 stops seeding immediately).", },
            {
             .id_ = PrefId::seed_ratio,
             .name_ = "seed-ratio",
             .validator_ = ValidatorKind::float_number,
             .default_value_ = "1.0",
             .min_float_ = 0.0,
             .help_tags_ = tag::bittorrent,
             .flags_ = task_rw,
             .value_hint_ = "RATIO",
             .description_ = "Target upload/download share ratio before finishing seeding (0.0 "
                                "seeds indefinitely unless --seed-time is set).", },
            {
             .id_ = PrefId::torrent_file,
             .name_ = "torrent-file",
             .short_name_ = 'T',
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::basic | tag::bittorrent,
             .flags_ = perm::must_exist,
             .value_hint_ = "FILE",
             .description_ = "Path to local .torrent file to download.",
             },

            // Metalink specific
            {
             .id_ = PrefId::follow_metalink,
             .name_ = "follow-metalink",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "true",
             .allowed_values_ = follow_mode_values,
             .help_tags_ = tag::metalink,
             .flags_ = task_rw,
             .description_ = "Automatically enqueue resources described by a downloaded "
                                "Metalink document ('true', 'mem', 'false').", },
            {
             .id_ = PrefId::metalink_base_uri,
             .name_ = "metalink-base-uri",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::metalink,
             .flags_ = perm::initial | perm::change_global,
             .value_hint_ = "URI",
             .description_ =
                    "Base URI used to resolve relative URLs inside a local Metalink file.", },
            {
             .id_ = PrefId::metalink_enable_unique_protocol,
             .name_ = "metalink-enable-unique-protocol",
             .arg_kind_ = ArgKind::opt_arg,
             .validator_ = ValidatorKind::boolean,
             .default_value_ = "true",
             .help_tags_ = tag::metalink,
             .flags_ = task_rw,
             .description_ =
                    "Retain only mirrors matching a single chosen protocol from a Metalink entry.", },
            {
             .id_ = PrefId::metalink_file,
             .name_ = "metalink-file",
             .short_name_ = 'M',
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::basic | tag::metalink,
             .flags_ = perm::must_exist | perm::accept_stdin,
             .value_hint_ = "FILE|-",
             .description_ =
                    "Path to local .metalink / .meta4 file (or '-' for standard input).", },
            {
             .id_ = PrefId::metalink_language,
             .name_ = "metalink-language",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::metalink,
             .flags_ = task_rw,
             .description_ = "Preferred language code filter when selecting Metalink files.",
             },
            {
             .id_ = PrefId::metalink_location,
             .name_ = "metalink-location",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::metalink,
             .flags_ = task_rw,
             .value_hint_ = "CC[,CC...]",
             .description_ = "Comma-separated preferred ISO country codes for Metalink mirrors.",
             },
            {
             .id_ = PrefId::metalink_os,
             .name_ = "metalink-os",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::metalink,
             .flags_ = task_rw,
             .description_ = "Preferred operating system tag when selecting Metalink files.",
             },
            {
             .id_ = PrefId::metalink_preferred_protocol,
             .name_ = "metalink-preferred-protocol",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "none",
             .allowed_values_ = metalink_proto_values,
             .help_tags_ = tag::metalink,
             .flags_ = task_rw,
             .description_ = "Preferred transfer protocol among Metalink mirrors.",
             },
            {
             .id_ = PrefId::metalink_version,
             .name_ = "metalink-version",
             .validator_ = ValidatorKind::string_any,
             .help_tags_ = tag::metalink,
             .flags_ = task_rw,
             .description_ = "Preferred package version filter when selecting Metalink files.",
             },

            // aria2-next modern extensions
            {
             .id_ = PrefId::io_threads,
             .name_ = "io-threads",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::basic,
             .description_ = "Download I/O threads including main (0: grow with active tasks up "
                                "to hardware concurrency).", },
            {
             .id_ = PrefId::blocking_threads,
             .name_ = "blocking-threads",
             .validator_ = ValidatorKind::integer,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::basic,
             .description_ = "Background threads for blocking operations (0: hardware "
                                "concurrency, clamped to 2-8).", },
            {
             .id_ = PrefId::resume_db,
             .name_ = "resume-db",
             .validator_ = ValidatorKind::local_file_path,
             .help_tags_ = tag::basic | tag::file,
             .value_hint_ = "FILE",
             .description_ = "Unified SQLite3 multi-protocol resume database path (replaces "
                                "per-file .aria2 creation; existing .aria2 files remain readable).", },
            {
             .id_ = PrefId::tls_split_client_hello,
             .name_ = "tls-split-client-hello",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "0",
             .min_int_ = 0,
             .max_int_ = max_client_hello_split,
             .help_tags_ = tag::advanced | tag::http | tag::https | tag::ftp,
             .flags_ = task_rw,
             .value_hint_ = "BYTES",
             .description_ = "Split outgoing TLS ClientHello into BYTES chunks (e.g. 64 or 128) "
                                "to evade SNI DPI; 0 disables.", },
            {
             .id_ = PrefId::tls_split_mode,
             .name_ = "tls-split-mode",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "record",
             .allowed_values_ = tls_split_mode_values,
             .help_tags_ = tag::advanced | tag::http | tag::https | tag::ftp,
             .flags_ = task_rw,
             .description_ = "TLS ClientHello splitting strategy: 'record' reframes into "
                                "multiple TLS handshake records, 'tcp' splits TCP writes only.", },
            {
             .id_ = PrefId::ftp_security,
             .name_ = "ftp-security",
             .validator_ = ValidatorKind::enumeration,
             .default_value_ = "none",
             .allowed_values_ = ftp_security_values,
             .help_tags_ = tag::ftp | tag::https,
             .flags_ = task_rw,
             .description_ = "FTP TLS mode for ftp:// URIs ('none', 'explicit' AUTH TLS, or "
                                "'implicit'; ftps:// defaults to implicit, ftpes:// to explicit).", },
            {
             .id_ = PrefId::max_http_download_limit,
             .name_ = "max-http-download-limit",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::http | tag::https,
             .flags_ = perm::change_global,
             .value_hint_ = "SPEED",
             .description_ = "Aggregate download speed limit for all HTTP/HTTPS tasks in "
                                "bytes/sec (0 unlimited).", },
            {
             .id_ = PrefId::max_ftp_download_limit,
             .name_ = "max-ftp-download-limit",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::ftp,
             .flags_ = perm::change_global,
             .value_hint_ = "SPEED",
             .description_ = "Aggregate download speed limit for all FTP/FTPS/SFTP tasks in "
                                "bytes/sec (0 unlimited).", },
            {
             .id_ = PrefId::max_bt_download_limit,
             .name_ = "max-bt-download-limit",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::bittorrent,
             .flags_ = perm::change_global,
             .value_hint_ = "SPEED",
             .description_ = "Aggregate download speed limit for all BitTorrent tasks in "
                                "bytes/sec (0 unlimited).", },
            {
             .id_ = PrefId::max_bt_upload_limit,
             .name_ = "max-bt-upload-limit",
             .validator_ = ValidatorKind::unit_number,
             .default_value_ = "0",
             .min_int_ = 0,
             .help_tags_ = tag::bittorrent,
             .flags_ = perm::change_global,
             .value_hint_ = "SPEED",
             .description_ = "Aggregate upload speed limit for all BitTorrent tasks in "
                                "bytes/sec (0 unlimited).", },
        });

        struct SpecLookupIndex
        {
                std::array<const OptionSpec*, static_cast<std::size_t>(PrefId::count)> by_id_{};
                std::array<const OptionSpec*, 256> by_short_{};
                std::unordered_map<std::string_view, const OptionSpec*> by_name_;

                SpecLookupIndex()
                {
                    by_name_.reserve(option_specs.size());
                    for (const auto& spec : option_specs)
                    {
                        const auto idx = static_cast<std::size_t>(spec.id_);
                        if (idx < by_id_.size())
                        {
                            by_id_.at(idx) = &spec;
                        }
                        by_name_.emplace(spec.name_, &spec);
                        if (spec.short_name_ != '\0' && !spec.isHidden())
                        {
                            const auto ch_idx = static_cast<unsigned char>(spec.short_name_);
                            by_short_.at(ch_idx) = &spec;
                        }
                    }
                }
        };

        auto lookupIndex() -> const SpecLookupIndex&
        {
            static const SpecLookupIndex index;
            return index;
        }
    } // namespace

    auto allOptionSpecs() noexcept -> std::span<const OptionSpec> { return option_specs; }

    auto findSpecById(PrefId id) noexcept -> const OptionSpec*
    {
        const auto idx = static_cast<std::size_t>(id);
        const auto& by_id = lookupIndex().by_id_;
        if (idx >= by_id.size())
        {
            return nullptr;
        }
        return by_id.at(idx);
    }

    auto findSpecByName(std::string_view name) noexcept -> const OptionSpec*
    {
        const auto& by_name = lookupIndex().by_name_;
        const auto iter = by_name.find(name);
        if (iter == by_name.end())
        {
            return nullptr;
        }
        return iter->second;
    }

    auto findSpecByShort(char short_name) noexcept -> const OptionSpec*
    {
        if (short_name == '\0')
        {
            return nullptr;
        }
        return lookupIndex().by_short_.at(static_cast<unsigned char>(short_name));
    }

    auto resolveDefaultValue(const OptionSpec& spec) -> std::string
    {
        switch (spec.id_)
        {
        case PrefId::dir:
            return pal::currentWorkingDir();
        case PrefId::conf_path:
            return pal::defaultConfigFilePath();
        case PrefId::netrc_path:
            return pal::defaultNetrcPath();
        case PrefId::dht_file_path:
            return pal::defaultDhtFilePath(/*ipv6=*/false);
        case PrefId::dht_file_path6:
            return pal::defaultDhtFilePath(/*ipv6=*/true);
        case PrefId::resume_db:
            return pal::defaultResumeDbPath();
        default:
            return std::string(spec.default_value_);
        }
    }
} // namespace aria2_next::option
