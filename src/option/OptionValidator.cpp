#include "option/OptionValidator.hpp"
#include "option/OptionSpec.hpp"
#include "option/OptionStore.hpp"
#include "pal/Platform.hpp"
#include "util/Log.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include <boost/url/parse.hpp>
#include <boost/url/url.hpp>

namespace aria2_next::option
{
    namespace
    {
        struct DigestSpec
        {
                std::string_view name_;
                std::size_t hex_len_;
        };

        constexpr std::array<DigestSpec, 7> supported_digests{
            {
             {.name_ = "md5", .hex_len_ = 32U},
             {.name_ = "sha-1", .hex_len_ = 40U},
             {.name_ = "sha-224", .hex_len_ = 56U},
             {.name_ = "sha-256", .hex_len_ = 64U},
             {.name_ = "sha-384", .hex_len_ = 96U},
             {.name_ = "sha-512", .hex_len_ = 128U},
             {.name_ = "adler32", .hex_len_ = 8U},
             }
        };

        constexpr std::string_view default_http_proxy_port = "8080";
        constexpr std::string_view default_https_proxy_port = "443";
        constexpr std::string_view default_socks_proxy_port = "1080";

        auto checkIntRange(const OptionSpec& spec, std::int64_t number)
            -> std::optional<std::string>
        {
            const bool min_ok = (spec.min_int_ == -1) || (number >= spec.min_int_);
            const bool max_ok = (spec.max_int_ == -1) || (number <= spec.max_int_);
            if (min_ok && max_ok)
            {
                return std::nullopt;
            }
            if (spec.min_int_ != -1 && spec.max_int_ != -1)
            {
                return std::format("--{} must be between {} and {}.", spec.name_, spec.min_int_,
                                   spec.max_int_);
            }
            if (spec.min_int_ != -1)
            {
                return std::format("--{} must be greater than or equal to {}.", spec.name_,
                                   spec.min_int_);
            }
            return std::format("--{} must be smaller than or equal to {}.", spec.name_,
                               spec.max_int_);
        }

        auto validateBoolean(const OptionSpec& spec, std::string_view raw_value, OptionStore& store)
            -> std::optional<std::string>
        {
            if (raw_value == "true" || (raw_value.empty() && spec.arg_kind_ != ArgKind::req_arg))
            {
                store.put(spec.id_, "true");
                return std::nullopt;
            }
            if (raw_value == "false")
            {
                store.put(spec.id_, "false");
                return std::nullopt;
            }
            return std::format("--{} must be either 'true' or 'false'.", spec.name_);
        }

        auto validateInteger(const OptionSpec& spec, std::string_view raw_value, bool allow_unit,
                             OptionStore& store) -> std::optional<std::string>
        {
            const auto parsed =
                allow_unit ? util::parseUnitNumber(raw_value) : util::parseInt64(raw_value);
            if (!parsed.has_value())
            {
                return std::format("--{}: invalid numeric value '{}'.", spec.name_, raw_value);
            }
            if (auto range_err = checkIntRange(spec, *parsed); range_err.has_value())
            {
                return range_err;
            }
            store.put(spec.id_, std::to_string(*parsed));
            return std::nullopt;
        }

        auto validateFloat(const OptionSpec& spec, std::string_view raw_value, OptionStore& store)
            -> std::optional<std::string>
        {
            const auto parsed = util::parseDouble(raw_value);
            if (!parsed.has_value())
            {
                return std::format("--{}: invalid floating-point value '{}'.", spec.name_,
                                   raw_value);
            }
            const bool min_ok = (spec.min_float_ < 0.0) || (*parsed >= spec.min_float_);
            const bool max_ok = (spec.max_float_ < 0.0) || (*parsed <= spec.max_float_);
            if (!min_ok || !max_ok)
            {
                if (spec.min_float_ >= 0.0 && spec.max_float_ >= 0.0)
                {
                    return std::format("--{} must be between {:.1f} and {:.1f}.", spec.name_,
                                       spec.min_float_, spec.max_float_);
                }
                if (spec.min_float_ >= 0.0)
                {
                    return std::format("--{} must be greater than or equal to {:.1f}.", spec.name_,
                                       spec.min_float_);
                }
                return std::format("--{} must be smaller than or equal to {:.1f}.", spec.name_,
                                   spec.max_float_);
            }
            store.put(spec.id_, std::string(util::trim(raw_value)));
            return std::nullopt;
        }

        auto validateEnum(const OptionSpec& spec, std::string_view raw_value, OptionStore& store)
            -> std::optional<std::string>
        {
            if (std::ranges::find(spec.allowed_values_, raw_value) != spec.allowed_values_.end())
            {
                store.put(spec.id_, std::string(raw_value));
                return std::nullopt;
            }
            return std::format("--{} must be one of: {}.", spec.name_, formatPossibleValues(spec));
        }

        auto validateLocalPath(const OptionSpec& spec, std::string_view raw_value,
                               OptionStore& store) -> std::optional<std::string>
        {
            if (((spec.flags_ & perm::accept_stdin) != 0U) && raw_value == "-")
            {
                store.put(spec.id_, "-");
                return std::nullopt;
            }

            auto expanded = pal::expandHomePlaceholder(raw_value);
            if ((spec.flags_ & perm::must_exist) != 0U)
            {
                const std::u8string_view u8_view(
                    reinterpret_cast<const char8_t*>(expanded.data()),
                    expanded.size()); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                const std::filesystem::path fs_path(u8_view);
                std::error_code ec;
                if (!std::filesystem::exists(fs_path, ec) || ec)
                {
                    return std::format("--{}: file '{}' does not exist.", spec.name_, expanded);
                }
                if (std::filesystem::is_directory(fs_path, ec))
                {
                    return std::format("--{}: '{}' is a directory, expected a file.", spec.name_,
                                       expanded);
                }
            }
            store.put(spec.id_, std::move(expanded));
            return std::nullopt;
        }

        auto validateHostPort(const OptionSpec& spec, std::string_view raw_value,
                              OptionStore& store) -> std::optional<std::string>
        {
            if (raw_value.empty())
            {
                return std::format("--{}: expected HOST:PORT.", spec.name_);
            }
            const std::string candidate = std::format("http://{}", raw_value);
            const auto parsed = boost::urls::parse_uri(candidate);
            if (!parsed.has_value() || parsed->host().empty() || !parsed->has_port())
            {
                return std::format("--{}: unrecognized HOST:PORT '{}'.", spec.name_, raw_value);
            }
            const auto port_num = util::parseInt64(parsed->port());
            if (!port_num.has_value() || *port_num < 1 ||
                *port_num > std::numeric_limits<std::uint16_t>::max())
            {
                return std::format("--{}: port out of range in '{}'.", spec.name_, raw_value);
            }

            std::string host_str(parsed->host_address());
            store.put(spec.id_, std::string(raw_value));
            if (spec.aux_pref_first_ != PrefId::none)
            {
                store.put(spec.aux_pref_first_, std::move(host_str));
            }
            if (spec.aux_pref_second_ != PrefId::none)
            {
                store.put(spec.aux_pref_second_, std::to_string(*port_num));
            }
            return std::nullopt;
        }

        auto validateProxyUrl(const OptionSpec& spec, std::string_view raw_value, bool socks_only,
                              OptionStore& store) -> std::optional<std::string>
        {
            if (raw_value.empty())
            {
                store.put(spec.id_, "");
                return std::nullopt;
            }

            std::string candidate;
            if (raw_value.find("://") == std::string_view::npos)
            {
                candidate = socks_only ? std::format("socks5://{}", raw_value)
                                       : std::format("http://{}", raw_value);
            }
            else
            {
                candidate = std::string(raw_value);
            }

            auto parsed = boost::urls::parse_uri(candidate);
            if (!parsed.has_value() || parsed->host().empty())
            {
                return std::format("--{}: unrecognized proxy URI '{}'.", spec.name_, raw_value);
            }

            boost::urls::url normalized(*parsed);
            const auto scheme_lower = util::toLowerAscii(normalized.scheme());
            bool is_socks = false;
            bool is_https = false;

            if (scheme_lower == "socks" || scheme_lower == "socks5")
            {
                normalized.set_scheme("socks5");
                is_socks = true;
            }
            else if (scheme_lower == "socks5h")
            {
                normalized.set_scheme("socks5h");
                is_socks = true;
            }
            else if (!socks_only && (scheme_lower == "http" || scheme_lower == "ftp"))
            {
                normalized.set_scheme("http");
            }
            else if (!socks_only && scheme_lower == "https")
            {
                normalized.set_scheme("https");
                is_https = true;
            }
            else
            {
                return std::format("--{}: unsupported proxy scheme '{}' in '{}'.", spec.name_,
                                   scheme_lower, raw_value);
            }

            if (normalized.has_port())
            {
                const auto port_val = util::parseInt64(normalized.port());
                if (!port_val.has_value() || *port_val < 1 ||
                    *port_val > std::numeric_limits<std::uint16_t>::max())
                {
                    return std::format("--{}: invalid proxy port in '{}'.", spec.name_, raw_value);
                }
            }
            else
            {
                if (is_socks)
                {
                    normalized.set_port(default_socks_proxy_port);
                }
                else if (is_https)
                {
                    normalized.set_port(default_https_proxy_port);
                }
                else
                {
                    normalized.set_port(default_http_proxy_port);
                }
            }

            if (normalized.path().empty())
            {
                normalized.set_path("/");
            }
            store.put(spec.id_, std::string(normalized.buffer()));
            return std::nullopt;
        }

        auto validateChecksum(const OptionSpec& spec, std::string_view raw_value,
                              OptionStore& store) -> std::optional<std::string>
        {
            const auto eq_pos = raw_value.find('=');
            if (eq_pos == std::string_view::npos || eq_pos == 0 || eq_pos + 1 >= raw_value.size())
            {
                return std::format("--{}: expected TYPE=HEX_DIGEST.", spec.name_);
            }
            const auto hash_type = util::toLowerAscii(util::trim(raw_value.substr(0, eq_pos)));
            const auto hex_digest = util::toLowerAscii(util::trim(raw_value.substr(eq_pos + 1)));

            if (!spec.allowed_values_.empty() &&
                std::ranges::find(spec.allowed_values_, hash_type) == spec.allowed_values_.end())
            {
                return std::format("--{}: checksum algorithm '{}' is not permitted.", spec.name_,
                                   hash_type);
            }

            const auto digest_iter =
                std::ranges::find_if(supported_digests, [&](const DigestSpec& entry) -> bool
                                     { return entry.name_ == hash_type; });
            if (digest_iter == supported_digests.end())
            {
                return std::format("--{}: unsupported checksum algorithm '{}'.", spec.name_,
                                   hash_type);
            }
            if (hex_digest.size() != digest_iter->hex_len_ || !util::isValidHex(hex_digest))
            {
                return std::format("--{}: invalid {} hex digest '{}'.", spec.name_, hash_type,
                                   hex_digest);
            }

            store.put(spec.id_, std::format("{}={}", hash_type, hex_digest));
            return std::nullopt;
        }

        auto validateIndexOut(const OptionSpec& spec, std::string_view raw_value,
                              OptionStore& store) -> std::optional<std::string>
        {
            const auto eq_pos = raw_value.find('=');
            if (eq_pos == std::string_view::npos || eq_pos == 0 || eq_pos + 1 >= raw_value.size())
            {
                return std::format("--{}: expected INDEX=PATH.", spec.name_);
            }
            const auto file_idx = util::parseInt64(raw_value.substr(0, eq_pos));
            const auto target_path = util::trim(raw_value.substr(eq_pos + 1));
            if (!file_idx.has_value() || *file_idx < 1 || target_path.empty())
            {
                return std::format("--{}: invalid INDEX=PATH '{}'.", spec.name_, raw_value);
            }
            store.appendLine(spec.id_, std::format("{}={}", *file_idx, target_path));
            return std::nullopt;
        }

        auto validatePrioritizePiece(const OptionSpec& spec, std::string_view raw_value,
                                     OptionStore& store) -> std::optional<std::string>
        {
            const auto cleaned = util::trim(raw_value);
            if (cleaned.empty())
            {
                return std::format("--{}: expected head[=SIZE] and/or tail[=SIZE].", spec.name_);
            }

            std::size_t cursor = 0;
            while (cursor < cleaned.size())
            {
                const auto comma_pos = cleaned.find(',', cursor);
                const auto part = util::trim(cleaned.substr(
                    cursor, comma_pos == std::string_view::npos ? std::string_view::npos
                                                                : comma_pos - cursor));
                const auto eq_pos = part.find('=');
                const auto keyword =
                    eq_pos == std::string_view::npos ? part : part.substr(0, eq_pos);
                if (keyword != "head" && keyword != "tail")
                {
                    return std::format("--{}: unknown token '{}' (expected head or tail).",
                                       spec.name_, part);
                }
                if (eq_pos != std::string_view::npos)
                {
                    const auto size_val = util::parseUnitNumber(part.substr(eq_pos + 1));
                    if (!size_val.has_value() || *size_val < 0)
                    {
                        return std::format("--{}: invalid byte size in '{}'.", spec.name_, part);
                    }
                }
                if (comma_pos == std::string_view::npos)
                {
                    break;
                }
                cursor = comma_pos + 1;
            }
            store.put(spec.id_, std::string(cleaned));
            return std::nullopt;
        }

        auto validateOptimizeConcurrent(const OptionSpec& spec, std::string_view raw_value,
                                        OptionStore& store) -> std::optional<std::string>
        {
            if (raw_value.empty() || raw_value == "true")
            {
                store.put(spec.id_, "true");
                return std::nullopt;
            }
            if (raw_value == "false")
            {
                store.put(spec.id_, "false");
                return std::nullopt;
            }

            const auto colon_pos = raw_value.find(':');
            if (colon_pos == std::string_view::npos)
            {
                return std::format("--{} must be 'true', 'false', or 'A:B'.", spec.name_);
            }
            const auto coeff_a_str = util::trim(raw_value.substr(0, colon_pos));
            const auto coeff_b_str = util::trim(raw_value.substr(colon_pos + 1));
            const auto coeff_a = util::parseDouble(coeff_a_str);
            const auto coeff_b = util::parseDouble(coeff_b_str);
            if (!coeff_a.has_value() || !coeff_b.has_value())
            {
                return std::format("--{}: invalid A:B coefficients '{}'.", spec.name_, raw_value);
            }

            store.put(spec.id_, "true");
            if (spec.aux_pref_first_ != PrefId::none)
            {
                store.put(spec.aux_pref_first_, std::string(coeff_a_str));
            }
            if (spec.aux_pref_second_ != PrefId::none)
            {
                store.put(spec.aux_pref_second_, std::string(coeff_b_str));
            }
            return std::nullopt;
        }
    } // namespace

    auto validateAndStoreOption(const OptionSpec& spec, std::string_view raw_value,
                                OptionStore& store) -> std::optional<std::string>
    {
        if ((spec.flags_ & perm::deprecated_noop) != 0U)
        {
            A2_LOG_WARN("--{} is deprecated and ignored.", spec.name_);
            return std::nullopt;
        }
        if ((spec.flags_ & perm::deprecated) != 0U)
        {
            A2_LOG_WARN("--{} is deprecated and may be removed in a future release.", spec.name_);
        }

        switch (spec.validator_)
        {
        case ValidatorKind::string_any:
            if (spec.isCumulative())
            {
                store.appendLine(spec.id_, raw_value);
            }
            else
            {
                store.put(spec.id_, std::string(raw_value));
            }
            return std::nullopt;

        case ValidatorKind::string_non_empty:
            if (raw_value.empty())
            {
                return std::format("--{} must not be empty.", spec.name_);
            }
            store.put(spec.id_, std::string(raw_value));
            return std::nullopt;

        case ValidatorKind::boolean:
            return validateBoolean(spec, raw_value, store);

        case ValidatorKind::integer:
            return validateInteger(spec, raw_value, /*allow_unit=*/false, store);

        case ValidatorKind::unit_number:
            return validateInteger(spec, raw_value, /*allow_unit=*/true, store);

        case ValidatorKind::float_number:
            return validateFloat(spec, raw_value, store);

        case ValidatorKind::enumeration:
            return validateEnum(spec, raw_value, store);

        case ValidatorKind::int_range_segments:
        {
            const auto segments = util::parseIntSegments(
                raw_value, {.min_ = static_cast<std::int32_t>(spec.min_int_),
                            .max_ = static_cast<std::int32_t>(spec.max_int_)});
            if (!segments.has_value())
            {
                return std::format("--{}: invalid range list '{}' (allowed {}-{}).", spec.name_,
                                   raw_value, spec.min_int_, spec.max_int_);
            }
            store.put(spec.id_, std::string(util::trim(raw_value)));
            return std::nullopt;
        }

        case ValidatorKind::local_file_path:
            return validateLocalPath(spec, raw_value, store);

        case ValidatorKind::host_port:
            return validateHostPort(spec, raw_value, store);

        case ValidatorKind::http_or_socks_proxy:
            return validateProxyUrl(spec, raw_value, /*socks_only=*/false, store);

        case ValidatorKind::socks_proxy:
            return validateProxyUrl(spec, raw_value, /*socks_only=*/true, store);

        case ValidatorKind::checksum:
            return validateChecksum(spec, raw_value, store);

        case ValidatorKind::index_out:
            return validateIndexOut(spec, raw_value, store);

        case ValidatorKind::prioritize_piece:
            return validatePrioritizePiece(spec, raw_value, store);

        case ValidatorKind::optimize_concurrent:
            return validateOptimizeConcurrent(spec, raw_value, store);
        }

        return std::nullopt;
    }

    auto formatPossibleValues(const OptionSpec& spec) -> std::string
    {
        if (!spec.value_hint_.empty())
        {
            return std::string(spec.value_hint_);
        }
        switch (spec.validator_)
        {
        case ValidatorKind::boolean:
            return "true, false";
        case ValidatorKind::integer:
        case ValidatorKind::unit_number:
        case ValidatorKind::int_range_segments:
        {
            const std::string low = spec.min_int_ == -1 ? "*" : std::to_string(spec.min_int_);
            const std::string high = spec.max_int_ == -1 ? "*" : std::to_string(spec.max_int_);
            return std::format("{}-{}", low, high);
        }
        case ValidatorKind::float_number:
        {
            const std::string low =
                spec.min_float_ < 0.0 ? "*" : std::format("{:.1f}", spec.min_float_);
            const std::string high =
                spec.max_float_ < 0.0 ? "*" : std::format("{:.1f}", spec.max_float_);
            return std::format("{}-{}", low, high);
        }
        case ValidatorKind::enumeration:
        {
            std::string joined;
            for (const auto val : spec.allowed_values_)
            {
                if (!joined.empty())
                {
                    joined += ", ";
                }
                joined += val;
            }
            return joined;
        }
        case ValidatorKind::local_file_path:
            return "/path/to/file";
        case ValidatorKind::host_port:
            return "HOST:PORT";
        case ValidatorKind::http_or_socks_proxy:
            return "[http://|https://|socks5://|socks5h://][USER:PASS@]HOST[:PORT]";
        case ValidatorKind::socks_proxy:
            return "[socks5://|socks5h://][USER:PASS@]HOST[:PORT]";
        case ValidatorKind::checksum:
            return "HASH_TYPE=HEX_DIGEST";
        case ValidatorKind::index_out:
            return "INDEX=PATH";
        case ValidatorKind::prioritize_piece:
            return "head[=SIZE], tail[=SIZE]";
        case ValidatorKind::optimize_concurrent:
            return "true, false, A:B";
        case ValidatorKind::string_any:
        case ValidatorKind::string_non_empty:
            return {};
        }
        return {};
    }
} // namespace aria2_next::option
