#include "protocol/http/ContentDisposition.hpp"
#include "util/StringUtil.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace aria2_next::protocol::http
{
    namespace
    {
        auto hexVal(char ch) noexcept -> int
        {
            if (ch >= '0' && ch <= '9')
            {
                return ch - '0';
            }
            if (ch >= 'a' && ch <= 'f')
            {
                return 10 + (ch - 'a');
            }
            if (ch >= 'A' && ch <= 'F')
            {
                return 10 + (ch - 'A');
            }
            return -1;
        }

        auto percentDecode(std::string_view encoded) -> std::string
        {
            std::string out;
            out.reserve(encoded.size());
            for (std::size_t i = 0U; i < encoded.size(); ++i)
            {
                if (encoded[i] == '%' && i + 2U < encoded.size())
                {
                    const int hi = hexVal(encoded[i + 1U]);
                    const int lo = hexVal(encoded[i + 2U]);
                    if (hi >= 0 && lo >= 0)
                    {
                        out.push_back(static_cast<char>((hi << 4) | lo));
                        i += 2U;
                        continue;
                    }
                }
                out.push_back(encoded[i]);
            }
            return out;
        }

        auto iso88591ToUtf8(std::string_view bytes) -> std::string
        {
            bool ascii = true;
            for (const char ch : bytes)
            {
                if (static_cast<unsigned char>(ch) >= 0x80U)
                {
                    ascii = false;
                    break;
                }
            }
            if (ascii)
            {
                return std::string(bytes);
            }
            std::string out;
            out.reserve(bytes.size() * 2U);
            for (const char ch : bytes)
            {
                const auto b = static_cast<unsigned char>(ch);
                if (b < 0x80U)
                {
                    out.push_back(ch);
                }
                else
                {
                    out.push_back(static_cast<char>(0xC0U | (b >> 6U)));
                    out.push_back(static_cast<char>(0x80U | (b & 0x3FU)));
                }
            }
            return out;
        }
    } // namespace

    auto sanitizeFilename(std::string_view raw_name) -> std::string
    {
        // Strip any directory traversal components.
        if (const auto slash = raw_name.find_last_of("/\\"); slash != std::string_view::npos)
        {
            raw_name.remove_prefix(slash + 1U);
        }
        raw_name = util::trim(raw_name);
        std::string out;
        out.reserve(raw_name.size());
        for (const char ch : raw_name)
        {
            const auto uch = static_cast<unsigned char>(ch);
            if (uch < 0x20U || ch == '<' || ch == '>' || ch == ':' || ch == '"' || ch == '/' ||
                ch == '\\' || ch == '|' || ch == '?' || ch == '*')
            {
                out.push_back('_');
            }
            else
            {
                out.push_back(ch);
            }
        }
        if (out == "." || out == "..")
        {
            return {};
        }
        return out;
    }

    auto parseContentDispositionFilename(std::string_view header_value, bool default_utf8)
        -> std::optional<std::string>
    {
        std::optional<std::string> plain_filename;
        std::optional<std::string> ext_filename;

        std::size_t pos = 0U;
        while (pos <= header_value.size())
        {
            const auto semi = header_value.find(';', pos);
            const auto part =
                util::trim(semi == std::string_view::npos ? header_value.substr(pos)
                                                          : header_value.substr(pos, semi - pos));
            pos = semi == std::string_view::npos ? header_value.size() + 1U : semi + 1U;

            const auto eq = part.find('=');
            if (eq == std::string_view::npos)
            {
                continue;
            }
            const auto key = util::trim(part.substr(0U, eq));
            auto val = util::trim(part.substr(eq + 1U));
            if (val.size() >= 2U && val.front() == '"' && val.back() == '"')
            {
                val = val.substr(1U, val.size() - 2U);
            }

            if (util::iequalsAscii(key, "filename*"))
            {
                // RFC 5987: charset'lang'percent-encoded
                const auto q1 = val.find('\'');
                const auto q2 =
                    q1 == std::string_view::npos ? std::string_view::npos : val.find('\'', q1 + 1U);
                const auto charset =
                    q1 == std::string_view::npos ? std::string_view{} : val.substr(0U, q1);
                const auto encoded = q2 == std::string_view::npos ? val : val.substr(q2 + 1U);
                auto decoded = percentDecode(encoded);
                if (util::iequalsAscii(charset, "iso-8859-1"))
                {
                    decoded = iso88591ToUtf8(decoded);
                }
                const auto cleaned = sanitizeFilename(decoded);
                if (!cleaned.empty())
                {
                    ext_filename = cleaned;
                }
            }
            else if (util::iequalsAscii(key, "filename"))
            {
                const auto decoded = default_utf8 ? std::string(val) : iso88591ToUtf8(val);
                const auto cleaned = sanitizeFilename(decoded);
                if (!cleaned.empty())
                {
                    plain_filename = cleaned;
                }
            }
        }

        return ext_filename.has_value() ? ext_filename : plain_filename;
    }

    auto extractFilenameFromUrlPath(std::string_view url_path) -> std::string
    {
        if (const auto q = url_path.find('?'); q != std::string_view::npos)
        {
            url_path = url_path.substr(0U, q);
        }
        if (const auto slash = url_path.rfind('/'); slash != std::string_view::npos)
        {
            url_path.remove_prefix(slash + 1U);
        }
        const auto cleaned = sanitizeFilename(percentDecode(url_path));
        return cleaned.empty() ? std::string("index.html") : cleaned;
    }
} // namespace aria2_next::protocol::http
