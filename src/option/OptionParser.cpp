#include "option/OptionParser.hpp"
#include "core/ExitCode.hpp"
#include "option/HelpTags.hpp"
#include "option/OptionSpec.hpp"
#include "option/OptionStore.hpp"
#include "option/OptionValidator.hpp"
#include "option/PrefId.hpp"
#include "pal/Platform.hpp"
#include "util/Log.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace aria2_next::option
{
    namespace
    {
        constexpr int similarity_cutoff = 12;

        struct ParsedCliToken
        {
                const OptionSpec* spec_ = nullptr;
                std::string value_;
        };

        struct LongLookupResult
        {
                const OptionSpec* matched_ = nullptr;
                std::vector<std::string_view> ambiguous_names_;
        };

        auto lookupLongOption(std::string_view name) -> LongLookupResult
        {
            if (const auto* exact = findSpecByName(name); exact != nullptr && !exact->isHidden())
            {
                return {.matched_ = exact, .ambiguous_names_ = {}};
            }

            LongLookupResult result;
            for (const auto& spec : allOptionSpecs())
            {
                if (!spec.isHidden() && spec.name_.starts_with(name))
                {
                    result.matched_ = &spec;
                    result.ambiguous_names_.push_back(spec.name_);
                }
            }
            if (result.ambiguous_names_.size() != 1U)
            {
                result.matched_ = nullptr;
            }
            return result;
        }

        auto buildCandidateSuggestions(std::string_view unknown_flag) -> std::string
        {
            auto stripped = unknown_flag;
            while (stripped.starts_with('-'))
            {
                stripped.remove_prefix(1);
            }
            const auto eq_pos = stripped.find('=');
            if (eq_pos != std::string_view::npos)
            {
                stripped = stripped.substr(0, eq_pos);
            }
            if (stripped.empty())
            {
                return {};
            }

            std::vector<std::pair<int, std::string_view>> scored;
            for (const auto& spec : allOptionSpecs())
            {
                if (spec.isHidden())
                {
                    continue;
                }
                if (spec.name_.starts_with(stripped))
                {
                    scored.emplace_back(0, spec.name_);
                }
                else
                {
                    scored.emplace_back(util::damerauLevenshtein(stripped, spec.name_), spec.name_);
                }
            }
            if (scored.empty())
            {
                return {};
            }
            std::ranges::sort(scored);
            const int best_score = scored.front().first;
            if (best_score > similarity_cutoff)
            {
                return {};
            }

            std::string msg = "\nDid you mean:\n";
            for (const auto& [score, cand_name] : scored)
            {
                if (score > best_score)
                {
                    break;
                }
                msg += std::format("  --{}\n", cand_name);
            }
            return msg;
        }

        auto maskUtf8Token(std::string& token, bool after_equals) -> void
        {
            std::size_t start_pos = 0;
            if (after_equals)
            {
                const auto eq_pos = token.find('=');
                if (eq_pos == std::string::npos)
                {
                    return;
                }
                start_pos = eq_pos + 1;
            }
            for (std::size_t idx = start_pos; idx < token.size(); ++idx)
            {
                token.at(idx) = '*';
            }
        }

        auto tokenizeCommandLine(std::span<std::string> utf8_args, RawArgvView raw_argv,
                                 std::vector<ParsedCliToken>& out_tokens,
                                 std::vector<std::string>& out_uris) -> std::optional<std::string>
        {
            bool options_terminated = false;
            std::size_t idx = 1;
            while (idx < utf8_args.size())
            {
                std::string& current = utf8_args[idx];
                if (options_terminated || current == "-" || !current.starts_with('-'))
                {
                    out_uris.push_back(current);
                    ++idx;
                    continue;
                }

                if (current == "--")
                {
                    options_terminated = true;
                    ++idx;
                    continue;
                }

                if (current.starts_with("--"))
                {
                    const std::string_view body = std::string_view(current).substr(2);
                    const auto eq_pos = body.find('=');
                    const bool has_eq = (eq_pos != std::string_view::npos);
                    const std::string_view opt_name = has_eq ? body.substr(0, eq_pos) : body;

                    const auto lookup = lookupLongOption(opt_name);
                    if (lookup.matched_ == nullptr)
                    {
                        if (lookup.ambiguous_names_.size() > 1U)
                        {
                            std::string err =
                                std::format("Ambiguous option '--{}'. Candidates:", opt_name);
                            for (const auto cand : lookup.ambiguous_names_)
                            {
                                err += std::format(" --{}", cand);
                            }
                            return err;
                        }
                        return std::format("Unknown option '--{}'.{}", opt_name,
                                           buildCandidateSuggestions(opt_name));
                    }

                    const OptionSpec& spec = *lookup.matched_;
                    if (spec.arg_kind_ == ArgKind::no_arg)
                    {
                        if (has_eq)
                        {
                            return std::format("Option '--{}' does not accept an argument.",
                                               spec.name_);
                        }
                        out_tokens.push_back({.spec_ = &spec, .value_ = {}});
                    }
                    else if (spec.arg_kind_ == ArgKind::opt_arg)
                    {
                        std::string val =
                            has_eq ? std::string(body.substr(eq_pos + 1)) : std::string{};
                        if (has_eq && spec.eraseAfterParse())
                        {
                            maskUtf8Token(current, /*after_equals=*/true);
                            pal::maskSensitiveArgv(raw_argv.argc_, raw_argv.argv_, idx, true);
                        }
                        out_tokens.push_back({.spec_ = &spec, .value_ = std::move(val)});
                    }
                    else
                    {
                        if (has_eq)
                        {
                            std::string val(body.substr(eq_pos + 1));
                            if (spec.eraseAfterParse())
                            {
                                maskUtf8Token(current, /*after_equals=*/true);
                                pal::maskSensitiveArgv(raw_argv.argc_, raw_argv.argv_, idx, true);
                            }
                            out_tokens.push_back({.spec_ = &spec, .value_ = std::move(val)});
                        }
                        else
                        {
                            if (idx + 1 >= utf8_args.size())
                            {
                                return std::format("Option '--{}' requires an argument.",
                                                   spec.name_);
                            }
                            ++idx;
                            std::string val = utf8_args[idx];
                            if (spec.eraseAfterParse())
                            {
                                maskUtf8Token(utf8_args[idx], /*after_equals=*/false);
                                pal::maskSensitiveArgv(raw_argv.argc_, raw_argv.argv_, idx, false);
                            }
                            out_tokens.push_back({.spec_ = &spec, .value_ = std::move(val)});
                        }
                    }
                    ++idx;
                    continue;
                }

                // Short option or short option bundle (-c, -x16, -x 16, -ZPq)
                std::size_t char_pos = 1;
                while (char_pos < current.size())
                {
                    const char short_ch = current.at(char_pos);
                    const OptionSpec* spec_ptr = findSpecByShort(short_ch);
                    if (spec_ptr == nullptr || spec_ptr->isHidden())
                    {
                        return std::format("Unknown short option '-{}'.", short_ch);
                    }

                    if (spec_ptr->arg_kind_ == ArgKind::no_arg)
                    {
                        out_tokens.push_back({.spec_ = spec_ptr, .value_ = {}});
                        ++char_pos;
                        continue;
                    }

                    if (spec_ptr->arg_kind_ == ArgKind::opt_arg)
                    {
                        std::string val = (char_pos + 1 < current.size())
                                              ? current.substr(char_pos + 1)
                                              : std::string{};
                        out_tokens.push_back({.spec_ = spec_ptr, .value_ = std::move(val)});
                        break;
                    }

                    // req_arg
                    if (char_pos + 1 < current.size())
                    {
                        std::string val = current.substr(char_pos + 1);
                        out_tokens.push_back({.spec_ = spec_ptr, .value_ = std::move(val)});
                    }
                    else
                    {
                        if (idx + 1 >= utf8_args.size())
                        {
                            return std::format("Short option '-{}' (--{}) requires an argument.",
                                               short_ch, spec_ptr->name_);
                        }
                        ++idx;
                        std::string val = utf8_args[idx];
                        if (spec_ptr->eraseAfterParse())
                        {
                            maskUtf8Token(utf8_args[idx], /*after_equals=*/false);
                            pal::maskSensitiveArgv(raw_argv.argc_, raw_argv.argv_, idx, false);
                        }
                        out_tokens.push_back({.spec_ = spec_ptr, .value_ = std::move(val)});
                    }
                    break;
                }
                ++idx;
            }
            return std::nullopt;
        }

        auto loadConfigFileContent(std::string_view utf8_path) -> std::optional<std::string>
        {
            const std::u8string_view u8_view(
                reinterpret_cast<const char8_t*>(utf8_path.data()),
                utf8_path.size()); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
            const std::filesystem::path fs_path(u8_view);
            std::error_code ec;
            if (!std::filesystem::is_regular_file(fs_path, ec) || ec)
            {
                return std::nullopt;
            }
            std::ifstream file_stream(fs_path, std::ios::binary);
            if (!file_stream)
            {
                return std::nullopt;
            }
            std::ostringstream buffer;
            buffer << file_stream.rdbuf();
            return buffer.str();
        }

        auto applyProxyEnvironment(OptionStore& store) -> void
        {
            struct EnvMapping
            {
                    PrefId pref_;
                    std::string_view primary_env_;
                    std::string_view fallback_env_;
            };

            constexpr std::array<EnvMapping, 6> mappings{
                {
                 {.pref_ = PrefId::http_proxy,
                     .primary_env_ = "http_proxy",
                     .fallback_env_ = "HTTP_PROXY"},
                 {.pref_ = PrefId::https_proxy,
                     .primary_env_ = "https_proxy",
                     .fallback_env_ = "HTTPS_PROXY"},
                 {.pref_ = PrefId::ftp_proxy,
                     .primary_env_ = "ftp_proxy",
                     .fallback_env_ = "FTP_PROXY"},
                 {.pref_ = PrefId::all_proxy,
                     .primary_env_ = "all_proxy",
                     .fallback_env_ = "ALL_PROXY"},
                 {.pref_ = PrefId::no_proxy,
                     .primary_env_ = "no_proxy",
                     .fallback_env_ = "NO_PROXY"},
                 {.pref_ = PrefId::bt_udp_socks_proxy,
                     .primary_env_ = "bt_udp_socks_proxy",
                     .fallback_env_ = "bt_udp_sokcs_proxy"},
                 }
            };

            for (const auto& item : mappings)
            {
                auto env_val = pal::getEnvUtf8(item.primary_env_);
                if (!env_val.has_value() && !item.fallback_env_.empty())
                {
                    env_val = pal::getEnvUtf8(item.fallback_env_);
                }
                if (!env_val.has_value() || env_val->empty())
                {
                    continue;
                }
                if (const auto* spec = findSpecById(item.pref_); spec != nullptr)
                {
                    if (auto err = validateAndStoreOption(*spec, *env_val, store); err.has_value())
                    {
                        A2_LOG_WARN("Ignoring invalid environment variable '{}': {}",
                                    item.primary_env_, *err);
                    }
                }
            }
        }

        auto formatSingleOptionHelp(const OptionSpec& spec, std::ostream& out_stream) -> void
        {
            std::string header = " ";
            if (spec.short_name_ != '\0')
            {
                header += std::format("-{}, ", spec.short_name_);
            }
            header += std::format("--{}", spec.name_);
            if (spec.arg_kind_ == ArgKind::opt_arg)
            {
                if (spec.validator_ == ValidatorKind::boolean)
                {
                    header += "[=true|false]";
                }
                else if (!spec.value_hint_.empty())
                {
                    header += std::format("[={}]", spec.value_hint_);
                }
                else
                {
                    header += "[=VALUE]";
                }
            }
            else if (spec.arg_kind_ == ArgKind::req_arg)
            {
                header += std::format("={}", spec.value_hint_.empty() ? std::string_view("VALUE")
                                                                      : spec.value_hint_);
            }

            out_stream << header << '\n';
            if (!spec.description_.empty())
            {
                out_stream << "    " << spec.description_ << '\n';
            }

            const auto possible = formatPossibleValues(spec);
            if (!possible.empty())
            {
                out_stream << "    Possible Values: " << possible << '\n';
            }

            const auto def_val = resolveDefaultValue(spec);
            if (!def_val.empty())
            {
                out_stream << "    Default: " << def_val << '\n';
            }

            if (spec.help_tags_ != 0U)
            {
                out_stream << "    Tags: " << formatTagList(spec.help_tags_) << '\n';
            }
            out_stream << '\n';
        }
    } // namespace

    auto renderVersion(std::ostream& out_stream) -> void
    {
        out_stream << "aria2-next version 0.1.0\n"
                   << "Copyright (C) 2026 aria2-next contributors\n"
                   << "SPDX-License-Identifier: MIT\n\n"
                   << "Enabled Features: AsyncDNS, "
#if defined(ARIA2_NEXT_ENABLE_BT)
                   << "BitTorrent, "
#endif
                   << "Cookie, FTPS, GZip, HTTPS, Metalink, RPC, ResumeDB(SQLite3), SFTP, SOCKS5, "
                   << "TLS-ClientHello-Split, WebSocket\n";
    }

    auto renderHelp(std::string_view keyword, std::ostream& out_stream) -> void
    {
        out_stream
            << "Usage: aria2-next [OPTIONS] [URI | MAGNET | TORRENT_FILE | METALINK_FILE]...\n\n";

        std::string_view query = keyword.empty() ? std::string_view("#basic") : keyword;
        if (query.starts_with("--"))
        {
            query.remove_prefix(2);
        }
        const auto eq_pos = query.find('=');
        if (eq_pos != std::string_view::npos)
        {
            query = query.substr(0, eq_pos);
        }

        std::vector<const OptionSpec*> matched;
        if (query.starts_with('#'))
        {
            const auto tag_bit = parseHelpTag(query);
            if (!tag_bit.has_value())
            {
                out_stream << "Unrecognized help tag '" << query << "'. Available tags:\n  ";
                for (const auto& td : all_help_tags)
                {
                    out_stream << td.name_ << ", ";
                }
                out_stream << "#all\n";
                return;
            }
            for (const auto& spec : allOptionSpecs())
            {
                if (!spec.isHidden() && (spec.help_tags_ & *tag_bit) != 0U)
                {
                    matched.push_back(&spec);
                }
            }
        }
        else
        {
            const auto query_lower = util::toLowerAscii(query);
            for (const auto& spec : allOptionSpecs())
            {
                if (!spec.isHidden() &&
                    util::toLowerAscii(spec.name_).find(query_lower) != std::string::npos)
                {
                    matched.push_back(&spec);
                }
            }
        }

        out_stream << "Options (" << query << "):\n";
        for (const OptionSpec* spec_ptr : matched)
        {
            formatSingleOptionHelp(*spec_ptr, out_stream);
        }
        out_stream << "Refer to --help=#all for the complete option list.\n";
    }

    auto parseKeyValueStream(std::string_view content, OptionStore& target,
                             std::uint16_t required_perm_mask) -> std::optional<std::string>
    {
        std::size_t cursor = 0;
        std::size_t line_no = 0;
        while (cursor <= content.size())
        {
            ++line_no;
            const auto nl_pos = content.find('\n', cursor);
            std::string_view raw_line = (nl_pos == std::string_view::npos)
                                            ? content.substr(cursor)
                                            : content.substr(cursor, nl_pos - cursor);
            if (!raw_line.empty() && raw_line.back() == '\r')
            {
                raw_line.remove_suffix(1);
            }

            const auto trimmed_left = util::trimLeft(raw_line);
            if (!trimmed_left.empty() && !trimmed_left.starts_with('#'))
            {
                const auto eq_pos = trimmed_left.find('=');
                if (eq_pos != std::string_view::npos)
                {
                    const auto key = util::trim(trimmed_left.substr(0, eq_pos));
                    const auto val = util::trim(trimmed_left.substr(eq_pos + 1));
                    if (!key.empty())
                    {
                        const OptionSpec* spec_ptr = findSpecByName(key);
                        if (spec_ptr == nullptr || spec_ptr->isHidden())
                        {
                            A2_LOG_WARN("Line {}: ignoring unknown option '{}'.", line_no, key);
                        }
                        else if (required_perm_mask != 0U &&
                                 (spec_ptr->flags_ & required_perm_mask) == 0U)
                        {
                            A2_LOG_WARN("Line {}: option '{}' is not permitted in this scope.",
                                        line_no, key);
                        }
                        else if (auto err = validateAndStoreOption(*spec_ptr, val, target);
                                 err.has_value())
                        {
                            return std::format("Line {}: {}", line_no, *err);
                        }
                    }
                }
            }

            if (nl_pos == std::string_view::npos)
            {
                break;
            }
            cursor = nl_pos + 1;
        }
        return std::nullopt;
    }

    auto processCommandLine(std::span<std::string> utf8_args, bool standalone,
                            std::ostream& out_stream, RawArgvView raw_argv) -> ProcessOutcome
    {
        ProcessOutcome outcome;
        std::vector<ParsedCliToken> cli_tokens;
        if (auto lex_err =
                tokenizeCommandLine(utf8_args, raw_argv, cli_tokens, outcome.positional_uris_);
            lex_err.has_value())
        {
            outcome.exit_code_ = core::ExitCode::option_error;
            outcome.error_message_ = std::move(*lex_err);
            return outcome;
        }

        // Pre-evaluate immediate flags (--version, --help) and config control (--no-conf,
        // --conf-path)
        OptionStore pre_store;
        bool requested_version = false;
        bool requested_help = false;
        std::string help_arg;

        for (const auto& token : cli_tokens)
        {
            if (token.spec_->id_ == PrefId::version)
            {
                requested_version = true;
            }
            else if (token.spec_->id_ == PrefId::help)
            {
                requested_help = true;
                help_arg = token.value_;
            }
            else if (token.spec_->id_ == PrefId::no_conf || token.spec_->id_ == PrefId::conf_path)
            {
                if (auto err = validateAndStoreOption(*token.spec_, token.value_, pre_store);
                    err.has_value())
                {
                    outcome.exit_code_ = core::ExitCode::option_error;
                    outcome.error_message_ = std::move(*err);
                    return outcome;
                }
            }
        }

        if (standalone && requested_version)
        {
            renderVersion(out_stream);
            outcome.action_ = ImmediateAction::printed_version;
            return outcome;
        }
        if (standalone && requested_help)
        {
            renderHelp(help_arg, out_stream);
            outcome.action_ = ImmediateAction::printed_help;
            return outcome;
        }

        // Build base layer: defaults -> configuration file -> proxy environment variables
        auto base_store = std::make_shared<OptionStore>();
        applyDefaultValues(*base_store);

        const bool skip_conf = pre_store.getBool(PrefId::no_conf);
        const bool explicit_conf = pre_store.isDefinedLocal(PrefId::conf_path);
        if (!skip_conf)
        {
            const std::string conf_file = explicit_conf
                                              ? std::string(pre_store.getView(PrefId::conf_path))
                                              : std::string(base_store->getView(PrefId::conf_path));
            const auto conf_content = loadConfigFileContent(conf_file);
            if (conf_content.has_value())
            {
                if (auto conf_err = parseKeyValueStream(*conf_content, *base_store);
                    conf_err.has_value())
                {
                    outcome.exit_code_ = core::ExitCode::option_error;
                    outcome.error_message_ =
                        std::format("Parse error in '{}': {}", conf_file, *conf_err);
                    return outcome;
                }
            }
            else if (explicit_conf)
            {
                outcome.exit_code_ = core::ExitCode::unknown_error;
                outcome.error_message_ =
                    std::format("Configuration file '{}' is not found.", conf_file);
                return outcome;
            }
        }

        applyProxyEnvironment(*base_store);
        if (!standalone)
        {
            base_store->put(PrefId::quiet, "true");
        }

        // Apply CLI overrides in order on top of base_store
        outcome.options_.setParent(base_store);
        for (const auto& token : cli_tokens)
        {
            if (auto err = validateAndStoreOption(*token.spec_, token.value_, outcome.options_);
                err.has_value())
            {
                outcome.exit_code_ = core::ExitCode::option_error;
                outcome.error_message_ = std::move(*err);
                return outcome;
            }
        }

        if (outcome.options_.getBool(PrefId::deferred_input) &&
            !outcome.options_.isBlank(PrefId::save_session))
        {
            A2_LOG_WARN("--deferred-input is disabled because --save-session is active.");
            outcome.options_.put(PrefId::deferred_input, "false");
        }

        if (standalone && !outcome.options_.getBool(PrefId::enable_rpc) &&
            outcome.options_.isBlank(PrefId::torrent_file) &&
            outcome.options_.isBlank(PrefId::metalink_file) &&
            outcome.options_.isBlank(PrefId::input_file) && outcome.positional_uris_.empty())
        {
            outcome.exit_code_ = core::ExitCode::unknown_error;
            outcome.error_message_ = "Specify at least one URL, magnet link, torrent/metalink "
                                     "file, --input-file, or --enable-rpc.\n"
                                     "Run 'aria2-next -h' for usage.";
            return outcome;
        }

        return outcome;
    }

    auto mergeConfigFileUpdates(std::string_view existing,
                                std::span<const std::pair<std::string, std::string>> updates)
        -> std::string
    {
        std::map<std::string, std::string> dedup;
        std::vector<std::string> update_order;
        update_order.reserve(updates.size());
        for (const auto& [key, val] : updates)
        {
            if (key.empty() || key.find_first_of("\r\n=") != std::string::npos ||
                val.find_first_of("\r\n") != std::string::npos)
            {
                throw std::invalid_argument("Invalid config key or value for persistence");
            }
            if (dedup.try_emplace(key, val).second)
            {
                update_order.push_back(key);
            }
            else
            {
                dedup[key] = val;
            }
        }

        constexpr std::string_view utf8_bom = "\xEF\xBB\xBF";
        const bool has_bom = existing.starts_with(utf8_bom);
        if (has_bom)
        {
            existing.remove_prefix(utf8_bom.size());
        }
        const bool use_crlf = existing.find("\r\n") != std::string_view::npos;
        const std::string_view eol = use_crlf ? "\r\n" : "\n";

        std::vector<std::string> lines;
        std::size_t pos = 0;
        while (pos < existing.size())
        {
            const std::size_t nl = existing.find('\n', pos);
            std::string_view line = (nl == std::string_view::npos) ? existing.substr(pos)
                                                                   : existing.substr(pos, nl - pos);
            if (!line.empty() && line.back() == '\r')
            {
                line.remove_suffix(1);
            }
            lines.emplace_back(line);
            if (nl == std::string_view::npos)
            {
                break;
            }
            pos = nl + 1;
        }

        std::map<std::string, std::size_t> last_index;
        for (std::size_t i = 0; i < lines.size(); ++i)
        {
            std::string_view trimmed = util::trim(lines[i]);
            if (trimmed.empty() || trimmed.starts_with('#'))
            {
                continue;
            }
            const std::size_t eq = trimmed.find('=');
            if (eq == std::string_view::npos)
            {
                continue;
            }
            const std::string_view key = util::trim(trimmed.substr(0, eq));
            if (!key.empty())
            {
                last_index[std::string(key)] = i;
            }
        }

        for (const auto& key : update_order)
        {
            const auto& val = dedup.at(key);
            std::string entry;
            entry.reserve(key.size() + 1 + val.size());
            entry.append(key);
            entry.push_back('=');
            entry.append(val);
            if (const auto it = last_index.find(key); it != last_index.end())
            {
                lines[it->second] = std::move(entry);
            }
            else
            {
                last_index[key] = lines.size();
                lines.push_back(std::move(entry));
            }
        }

        std::string out;
        if (has_bom)
        {
            out.append(utf8_bom);
        }
        for (const auto& line : lines)
        {
            out.append(line);
            out.append(eol);
        }
        return out;
    }
} // namespace aria2_next::option
