#include "protocol/bt/native/MagnetUri.hpp"

#include "util/StringUtil.hpp"

#include <charconv>
#include <cstdint>
#include <cstring>

namespace aria2_next::bt::native
{
    namespace
    {
        using core::ExitCode;

        auto makeError(std::string msg) -> std::unexpected<ParseError>
        {
            return std::unexpected(ParseError{ExitCode::magnet_parse_error, std::move(msg)});
        }

        auto hexDigit(char c) -> int
        {
            if (c >= '0' && c <= '9')
                return c - '0';
            if (c >= 'a' && c <= 'f')
                return 10 + (c - 'a');
            if (c >= 'A' && c <= 'F')
                return 10 + (c - 'A');
            return -1;
        }

        auto decodeHex(std::string_view text, std::byte* out, std::size_t expected_bytes) -> bool
        {
            if (text.size() != expected_bytes * 2)
                return false;
            for (std::size_t i = 0; i < expected_bytes; ++i)
            {
                const int hi = hexDigit(text[2 * i]);
                const int lo = hexDigit(text[2 * i + 1]);
                if (hi < 0 || lo < 0)
                    return false;
                out[i] = static_cast<std::byte>((hi << 4) | lo);
            }
            return true;
        }

        auto decodeBase32(std::string_view text, std::byte* out, std::size_t expected_bytes) -> bool
        {
            if (text.size() != 32 || expected_bytes != 20)
                return false;
            std::uint64_t acc = 0;
            int bits = 0;
            std::size_t written = 0;
            for (char ch : text)
            {
                int val = -1;
                if (ch >= 'A' && ch <= 'Z')
                    val = ch - 'A';
                else if (ch >= 'a' && ch <= 'z')
                    val = ch - 'a';
                else if (ch >= '2' && ch <= '7')
                    val = 26 + (ch - '2');
                else
                    return false;
                acc = (acc << 5) | static_cast<std::uint64_t>(val);
                bits += 5;
                if (bits >= 8)
                {
                    bits -= 8;
                    out[written++] = static_cast<std::byte>((acc >> bits) & 0xffU);
                }
            }
            return written == expected_bytes;
        }

        auto percentDecode(std::string_view input, bool plus_as_space) -> std::string
        {
            std::string out;
            out.reserve(input.size());
            for (std::size_t i = 0; i < input.size(); ++i)
            {
                const char c = input[i];
                if (plus_as_space && c == '+')
                    out.push_back(' ');
                else if (c == '%' && i + 2 < input.size())
                {
                    const int hi = hexDigit(input[i + 1]);
                    const int lo = hexDigit(input[i + 2]);
                    if (hi >= 0 && lo >= 0)
                    {
                        out.push_back(static_cast<char>((hi << 4) | lo));
                        i += 2;
                        continue;
                    }
                    out.push_back(c);
                }
                else
                    out.push_back(c);
            }
            return out;
        }

        void parseSelected(std::string_view spec, std::vector<std::uint32_t>& out)
        {
            std::size_t pos = 0;
            while (pos <= spec.size())
            {
                const auto comma = spec.find(',', pos);
                const auto part = spec.substr(
                    pos, comma == std::string_view::npos ? spec.size() - pos : comma - pos);
                if (!part.empty())
                {
                    const auto dash = part.find('-');
                    std::uint32_t lo = 0, hi = 0;
                    const auto s1 = dash == std::string_view::npos ? part : part.substr(0, dash);
                    const auto r1 = std::from_chars(s1.data(), s1.data() + s1.size(), lo);
                    if (r1.ec == std::errc{} && r1.ptr == s1.data() + s1.size())
                    {
                        hi = lo;
                        if (dash != std::string_view::npos)
                        {
                            const auto s2 = part.substr(dash + 1);
                            const auto r2 = std::from_chars(s2.data(), s2.data() + s2.size(), hi);
                            if (r2.ec != std::errc{} || r2.ptr != s2.data() + s2.size() || hi < lo)
                                hi = lo;
                        }
                        for (auto idx = lo; idx <= hi && out.size() < 4096; ++idx)
                            out.push_back(idx);
                    }
                }
                if (comma == std::string_view::npos)
                    break;
                pos = comma + 1;
            }
        }
    } // namespace

    auto parseMagnetUri(std::string_view uri) -> std::expected<ParsedMagnet, ParseError>
    {
        if (uri.size() < 8 || !util::iequalsAscii(uri.substr(0, 8), "magnet:?"))
            return makeError("Invalid magnet URI");
        ParsedMagnet result;
        const auto query = uri.substr(8);
        std::size_t pos = 0;
        while (pos <= query.size())
        {
            const auto amp = query.find('&', pos);
            const auto pair =
                query.substr(pos, amp == std::string_view::npos ? query.size() - pos : amp - pos);
            if (!pair.empty())
            {
                const auto eq = pair.find('=');
                if (eq != std::string_view::npos)
                {
                    const auto key = pair.substr(0, eq);
                    const auto raw_val = pair.substr(eq + 1);
                    if (key == "xt")
                    {
                        const auto val = percentDecode(raw_val, false);
                        if (val.size() > 9 && util::iequalsAscii(val.substr(0, 9), "urn:btih:"))
                        {
                            const std::string_view body(val.data() + 9, val.size() - 9);
                            InfoHash h{};
                            if (!decodeHex(body, h.data(), h.size()) &&
                                !decodeBase32(body, h.data(), h.size()))
                                return makeError("Invalid magnet btih hash");
                            result.hash_v1_ = h;
                        }
                        else if (val.size() > 13 &&
                                 util::iequalsAscii(val.substr(0, 13), "urn:btmh:1220"))
                        {
                            const std::string_view body(val.data() + 13, val.size() - 13);
                            V2Hash h{};
                            if (!decodeHex(body, h.data(), h.size()))
                                return makeError("Invalid magnet btmh hash");
                            result.hash_v2_ = h;
                        }
                    }
                    else if (key == "dn")
                        result.name_ = percentDecode(raw_val, true);
                    else if (key == "tr")
                    {
                        auto url = percentDecode(raw_val, false);
                        if (!url.empty())
                            result.trackers_.push_back(std::move(url));
                    }
                    else if (key == "ws")
                    {
                        auto url = percentDecode(raw_val, false);
                        if (!url.empty())
                            result.web_seeds_.push_back(std::move(url));
                    }
                    else if (key == "so")
                        parseSelected(percentDecode(raw_val, false), result.selected_files_);
                    else if (key == "x.pe")
                    {
                        const auto ep = percentDecode(raw_val, false);
                        const auto colon = ep.rfind(':');
                        if (colon != std::string::npos && colon > 0 && colon + 1 < ep.size())
                        {
                            std::uint16_t port = 0;
                            const auto pstr = std::string_view(ep).substr(colon + 1);
                            const auto res =
                                std::from_chars(pstr.data(), pstr.data() + pstr.size(), port);
                            if (res.ec == std::errc{} && res.ptr == pstr.data() + pstr.size() &&
                                port > 0)
                            {
                                std::string host = ep.substr(0, colon);
                                if (host.size() >= 2 && host.front() == '[' && host.back() == ']')
                                    host = host.substr(1, host.size() - 2);
                                if (!host.empty())
                                    result.peers_.emplace_back(std::move(host), port);
                            }
                        }
                    }
                }
            }
            if (amp == std::string_view::npos)
                break;
            pos = amp + 1;
        }
        if (!result.hash_v1_ && !result.hash_v2_)
            return makeError("Invalid magnet URI");
        return result;
    }
} // namespace aria2_next::bt::native
