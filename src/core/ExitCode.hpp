#pragma once

#include <cstdint>

namespace aria2_next::core
{
    enum class ExitCode : std::uint8_t
    {
        finished = 0,
        unknown_error = 1,
        time_out = 2,
        resource_not_found = 3,
        max_file_not_found = 4,
        too_slow_download_speed = 5,
        network_problem = 6,
        in_progress = 7,
        cannot_resume = 8,
        not_enough_disk_space = 9,
        piece_length_changed = 10,
        duplicate_download = 11,
        duplicate_info_hash = 12,
        file_already_exists = 13,
        file_renaming_failed = 14,
        file_open_error = 15,
        file_create_error = 16,
        file_io_error = 17,
        dir_create_error = 18,
        name_resolve_error = 19,
        metalink_parse_error = 20,
        ftp_protocol_error = 21,
        http_protocol_error = 22,
        http_too_many_redirects = 23,
        http_auth_failed = 24,
        bencode_parse_error = 25,
        bittorrent_parse_error = 26,
        magnet_parse_error = 27,
        option_error = 28,
        http_service_unavailable = 29,
        json_parse_error = 30,
        removed = 31,
        checksum_error = 32,
    };
} // namespace aria2_next::core
