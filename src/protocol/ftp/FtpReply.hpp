#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace aria2_next::protocol::ftp
{
    enum class FtpSecurityMode : std::uint8_t
    {
        none = 0,
        explicit_tls = 1,
        implicit_tls = 2,
    };

    enum class FtpTransferType : std::uint8_t
    {
        binary = 0,
        ascii = 1,
    };

    struct ParsedFtpUri
    {
            FtpSecurityMode security_ = FtpSecurityMode::none;
            std::string host_;
            std::uint16_t port_ = 21U;
            std::string user_;
            std::string password_;
            bool is_absolute_root_ = false;
            std::vector<std::string> dir_segments_;
            std::string filename_;
            std::optional<FtpTransferType> uri_type_override_;
    };

    struct FtpReply
    {
            std::uint16_t code_ = 0U;
            std::string message_;
    };

    struct PasvEndpoint
    {
            std::string host_; // empty means reuse control connection host (EPSV)
            std::uint16_t port_ = 0U;
    };

    [[nodiscard]] auto parseFtpSecurityMode(std::string_view mode_str) noexcept -> FtpSecurityMode;

    [[nodiscard]] auto parseFtpUri(std::string_view uri, FtpSecurityMode default_ftp_security)
        -> ParsedFtpUri;

    [[nodiscard]] auto parseEpsvReply(std::string_view reply_message)
        -> std::optional<PasvEndpoint>;

    [[nodiscard]] auto parsePasvReply(std::string_view reply_message)
        -> std::optional<PasvEndpoint>;

    [[nodiscard]] auto parseSizeReply(std::string_view reply_message)
        -> std::optional<std::uint64_t>;

    [[nodiscard]] auto parseMdtmReply(std::string_view reply_message)
        -> std::optional<std::chrono::system_clock::time_point>;

    [[nodiscard]] auto parsePwdReply(std::string_view reply_message) -> std::optional<std::string>;

    [[nodiscard]] auto isPrivateOrZeroIpv4(std::string_view ipv4_str) noexcept -> bool;
} // namespace aria2_next::protocol::ftp
