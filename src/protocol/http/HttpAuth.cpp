#include "protocol/http/HttpAuth.hpp"
#include "util/StringUtil.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace aria2_next::protocol::http
{
    namespace
    {
        constexpr std::string_view b64_chars =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

        auto encodeBase64(std::string_view input) -> std::string
        {
            std::string out;
            out.reserve(((input.size() + 2U) / 3U) * 4U);
            std::size_t i = 0U;
            while (i < input.size())
            {
                const auto b0 = static_cast<std::uint8_t>(input[i++]);
                const bool has1 = i < input.size();
                const auto b1 = has1 ? static_cast<std::uint8_t>(input[i++]) : 0U;
                const bool has2 = i < input.size();
                const auto b2 = has2 ? static_cast<std::uint8_t>(input[i++]) : 0U;
                const std::uint32_t v = (static_cast<std::uint32_t>(b0) << 16U) |
                                        (static_cast<std::uint32_t>(b1) << 8U) |
                                        static_cast<std::uint32_t>(b2);
                out.push_back(b64_chars[(v >> 18U) & 0x3FU]);
                out.push_back(b64_chars[(v >> 12U) & 0x3FU]);
                out.push_back(has1 ? b64_chars[(v >> 6U) & 0x3FU] : '=');
                out.push_back(has2 ? b64_chars[v & 0x3FU] : '=');
            }
            return out;
        }
    } // namespace

    auto encodeBasicAuthHeader(std::string_view username, std::string_view password) -> std::string
    {
        std::string raw;
        raw.reserve(username.size() + 1U + password.size());
        raw.append(username);
        raw.push_back(':');
        raw.append(password);
        return "Basic " + encodeBase64(raw);
    }

    auto lookupNetrcCredentials(std::string_view netrc_path, std::string_view host)
        -> std::optional<Credentials>
    {
        if (netrc_path.empty() || host.empty())
        {
            return std::nullopt;
        }
        const std::u8string_view u8(
            reinterpret_cast<const char8_t*>(netrc_path.data()),
            netrc_path.size()); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        std::ifstream in{std::filesystem::path(u8)};
        if (!in)
        {
            return std::nullopt;
        }

        std::vector<std::string> tokens;
        std::string line;
        while (std::getline(in, line))
        {
            if (const auto hash = line.find('#'); hash != std::string::npos)
            {
                line.resize(hash);
            }
            std::istringstream iss(line);
            std::string tok;
            while (iss >> tok)
            {
                tokens.push_back(std::move(tok));
            }
        }

        std::optional<Credentials> default_creds;
        bool in_target = false;
        bool in_default = false;
        Credentials current;

        auto flushCurrent = [&]() -> std::optional<Credentials>
        {
            if (in_target && !current.username_.empty())
            {
                return current;
            }
            if (in_default && !current.username_.empty() && !default_creds)
            {
                default_creds = current;
            }
            return std::nullopt;
        };

        for (std::size_t i = 0U; i < tokens.size(); ++i)
        {
            const auto& tok = tokens[i];
            if (tok == "machine" && i + 1U < tokens.size())
            {
                if (auto found = flushCurrent())
                {
                    return found;
                }
                current = {};
                in_target = util::iequalsAscii(tokens[++i], host);
                in_default = false;
            }
            else if (tok == "default")
            {
                if (auto found = flushCurrent())
                {
                    return found;
                }
                current = {};
                in_target = false;
                in_default = true;
            }
            else if (tok == "login" && i + 1U < tokens.size())
            {
                current.username_ = tokens[++i];
            }
            else if (tok == "password" && i + 1U < tokens.size())
            {
                current.password_ = tokens[++i];
            }
        }

        if (auto found = flushCurrent())
        {
            return found;
        }
        return default_creds;
    }
} // namespace aria2_next::protocol::http
