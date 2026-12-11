#include "protocol/http/HttpAuth.hpp"
#include "util/Netrc.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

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

    auto lookupNetrcCredentials(const util::NetrcStore& netrc, std::string_view host)
        -> std::optional<Credentials>
    {
        if (const auto found = netrc.lookup(host))
        {
            return Credentials{found->username_, found->password_};
        }
        return std::nullopt;
    }
} // namespace aria2_next::protocol::http
