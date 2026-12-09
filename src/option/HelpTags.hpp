#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace aria2_next::option
{
    namespace tag
    {
        inline constexpr std::uint32_t basic = 1U << 0U;
        inline constexpr std::uint32_t advanced = 1U << 1U;
        inline constexpr std::uint32_t http = 1U << 2U;
        inline constexpr std::uint32_t https = 1U << 3U;
        inline constexpr std::uint32_t ftp = 1U << 4U;
        inline constexpr std::uint32_t metalink = 1U << 5U;
        inline constexpr std::uint32_t bittorrent = 1U << 6U;
        inline constexpr std::uint32_t cookie = 1U << 7U;
        inline constexpr std::uint32_t hook = 1U << 8U;
        inline constexpr std::uint32_t file = 1U << 9U;
        inline constexpr std::uint32_t rpc = 1U << 10U;
        inline constexpr std::uint32_t checksum = 1U << 11U;
        inline constexpr std::uint32_t experimental = 1U << 12U;
        inline constexpr std::uint32_t deprecated = 1U << 13U;
        inline constexpr std::uint32_t help = 1U << 14U;
        inline constexpr std::uint32_t all = 0x7FFFU;
    } // namespace tag

    struct TagDescriptor
    {
            std::uint32_t bit_;
            std::string_view name_;
    };

    inline constexpr std::array<TagDescriptor, 15> all_help_tags{
        {
         {.bit_ = tag::basic, .name_ = "#basic"},
         {.bit_ = tag::advanced, .name_ = "#advanced"},
         {.bit_ = tag::http, .name_ = "#http"},
         {.bit_ = tag::https, .name_ = "#https"},
         {.bit_ = tag::ftp, .name_ = "#ftp"},
         {.bit_ = tag::metalink, .name_ = "#metalink"},
         {.bit_ = tag::bittorrent, .name_ = "#bittorrent"},
         {.bit_ = tag::cookie, .name_ = "#cookie"},
         {.bit_ = tag::hook, .name_ = "#hook"},
         {.bit_ = tag::file, .name_ = "#file"},
         {.bit_ = tag::rpc, .name_ = "#rpc"},
         {.bit_ = tag::checksum, .name_ = "#checksum"},
         {.bit_ = tag::experimental, .name_ = "#experimental"},
         {.bit_ = tag::deprecated, .name_ = "#deprecated"},
         {.bit_ = tag::help, .name_ = "#help"},
         }
    };

    [[nodiscard]] constexpr auto parseHelpTag(std::string_view text) noexcept
        -> std::optional<std::uint32_t>
    {
        if (text == "#all")
        {
            return tag::all;
        }
        for (const auto& entry : all_help_tags)
        {
            if (entry.name_ == text)
            {
                return entry.bit_;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] inline auto formatTagList(std::uint32_t mask) -> std::string
    {
        std::string result;
        for (const auto& entry : all_help_tags)
        {
            if ((mask & entry.bit_) != 0U)
            {
                if (!result.empty())
                {
                    result += ", ";
                }
                result += entry.name_;
            }
        }
        return result;
    }
} // namespace aria2_next::option
