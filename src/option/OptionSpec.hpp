#pragma once

#include "option/HelpTags.hpp"
#include "option/PrefId.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace aria2_next::option
{
    enum class ArgKind : std::uint8_t
    {
        req_arg,
        opt_arg,
        no_arg,
    };

    enum class ValidatorKind : std::uint8_t
    {
        string_any,
        string_non_empty,
        boolean,
        integer,
        unit_number,
        float_number,
        enumeration,
        int_range_segments,
        local_file_path,
        host_port,
        http_or_socks_proxy,
        socks_proxy,
        checksum,
        index_out,
        prioritize_piece,
        optimize_concurrent,
    };

    namespace perm
    {
        inline constexpr std::uint16_t initial = 1U << 0U;
        inline constexpr std::uint16_t change_active = 1U << 1U;
        inline constexpr std::uint16_t change_reserved = 1U << 2U;
        inline constexpr std::uint16_t change_global = 1U << 3U;
        inline constexpr std::uint16_t cumulative = 1U << 4U;
        inline constexpr std::uint16_t erase_argv = 1U << 5U;
        inline constexpr std::uint16_t hidden = 1U << 6U;
        inline constexpr std::uint16_t deprecated = 1U << 7U;
        inline constexpr std::uint16_t deprecated_noop = 1U << 8U;
        inline constexpr std::uint16_t must_exist = 1U << 9U;
        inline constexpr std::uint16_t accept_stdin = 1U << 10U;
    } // namespace perm

    struct OptionSpec
    {
            PrefId id_ = PrefId::none;
            std::string_view name_;
            char short_name_ = '\0';
            ArgKind arg_kind_ = ArgKind::req_arg;
            ValidatorKind validator_ = ValidatorKind::string_any;
            std::string_view default_value_;
            std::int64_t min_int_ = -1;
            std::int64_t max_int_ = -1;
            double min_float_ = -1.0;
            double max_float_ = -1.0;
            std::span<const std::string_view> allowed_values_;
            PrefId aux_pref_first_ = PrefId::none;
            PrefId aux_pref_second_ = PrefId::none;
            std::uint32_t help_tags_ = 0U;
            std::uint16_t flags_ = 0U;
            std::string_view value_hint_;
            std::string_view description_;

            [[nodiscard]] constexpr auto isHidden() const noexcept -> bool
            {
                return (flags_ & perm::hidden) != 0U;
            }

            [[nodiscard]] constexpr auto isCumulative() const noexcept -> bool
            {
                return (flags_ & perm::cumulative) != 0U;
            }

            [[nodiscard]] constexpr auto eraseAfterParse() const noexcept -> bool
            {
                return (flags_ & perm::erase_argv) != 0U;
            }
    };

    [[nodiscard]] auto allOptionSpecs() noexcept -> std::span<const OptionSpec>;
    [[nodiscard]] auto findSpecById(PrefId id) noexcept -> const OptionSpec*;
    [[nodiscard]] auto findSpecByName(std::string_view name) noexcept -> const OptionSpec*;
    [[nodiscard]] auto findSpecByShort(char short_name) noexcept -> const OptionSpec*;
    [[nodiscard]] auto resolveDefaultValue(const OptionSpec& spec) -> std::string;
} // namespace aria2_next::option
