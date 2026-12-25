#include "protocol/bt/native/IpFilter.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <fstream>
#include <stdexcept>
#include <string>

#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>

namespace aria2_next::bt::native
{
    namespace ip = boost::asio::ip;

    namespace
    {
        auto maskPrefixV4(std::uint32_t addr, unsigned prefix)
            -> std::pair<std::uint32_t, std::uint32_t>
        {
            if (prefix == 0U)
                return {0U, 0xFFFFFFFFU};
            if (prefix >= 32U)
                return {addr, addr};
            const std::uint32_t mask = 0xFFFFFFFFU << (32U - prefix);
            return {addr & mask, addr | ~mask};
        }

        auto maskPrefixV6(const std::array<std::uint8_t, 16>& bytes, unsigned prefix)
            -> std::pair<std::array<std::uint8_t, 16>, std::array<std::uint8_t, 16>>
        {
            auto first = bytes;
            auto last = bytes;
            for (unsigned i = 0; i < 16U; ++i)
            {
                const unsigned bit_start = i * 8U;
                if (prefix >= bit_start + 8U)
                    continue;
                if (prefix <= bit_start)
                {
                    first[i] = 0U;
                    last[i] = 0xFFU;
                }
                else
                {
                    const unsigned keep = prefix - bit_start;
                    const auto mask = static_cast<std::uint8_t>(0xFFU << (8U - keep));
                    first[i] = static_cast<std::uint8_t>(first[i] & mask);
                    last[i] = static_cast<std::uint8_t>(last[i] | ~mask);
                }
            }
            return {first, last};
        }

        auto parseUint(std::string_view s) -> std::optional<unsigned>
        {
            s = util::trim(s);
            if (s.empty())
                return std::nullopt;
            unsigned val = 0;
            for (char ch : s)
            {
                if (ch < '0' || ch > '9')
                    return std::nullopt;
                val = val * 10U + static_cast<unsigned>(ch - '0');
                if (val > 10000U)
                    return std::nullopt;
            }
            return val;
        }
    } // namespace

    void IpFilter::clear() noexcept
    {
        v4_.clear();
        v6_.clear();
        sorted_ = true;
    }

    void IpFilter::addRule(const ip::address& first, const ip::address& last)
    {
        if (first.is_v4() && last.is_v4())
        {
            auto a = first.to_v4().to_uint();
            auto b = last.to_v4().to_uint();
            if (a > b)
                std::swap(a, b);
            v4_.push_back({a, b});
            sorted_ = false;
        }
        else if (first.is_v6() && last.is_v6())
        {
            auto a = first.to_v6().to_bytes();
            auto b = last.to_v6().to_bytes();
            if (a > b)
                std::swap(a, b);
            v6_.push_back({a, b});
            sorted_ = false;
        }
    }

    void IpFilter::addCidr(std::string_view cidr)
    {
        cidr = util::trim(cidr);
        if (cidr.empty())
            return;
        const auto slash = cidr.find('/');
        const auto ip_part = util::trim(cidr.substr(0, slash));
        boost::system::error_code ec;
        const auto addr = ip::make_address(std::string(ip_part), ec);
        if (ec)
            throw std::invalid_argument("Invalid IP address in filter: " + std::string(ip_part));
        if (slash == std::string_view::npos)
        {
            addRule(addr, addr);
            return;
        }
        const auto prefix = parseUint(cidr.substr(slash + 1));
        if (!prefix)
            throw std::invalid_argument("Invalid CIDR prefix in filter");
        if (addr.is_v4())
        {
            if (*prefix > 32U)
                throw std::invalid_argument("IPv4 CIDR prefix out of range");
            const auto [first, last] = maskPrefixV4(addr.to_v4().to_uint(), *prefix);
            v4_.push_back({first, last});
        }
        else
        {
            if (*prefix > 128U)
                throw std::invalid_argument("IPv6 CIDR prefix out of range");
            const auto [first, last] = maskPrefixV6(addr.to_v6().to_bytes(), *prefix);
            v6_.push_back({first, last});
        }
        sorted_ = false;
    }

    void IpFilter::loadFile(const std::filesystem::path& path)
    {
        std::ifstream in(path);
        if (!in)
            throw std::runtime_error("Failed to open IP filter file");
        std::string line;
        while (std::getline(in, line))
        {
            auto view = util::trim(line);
            if (view.empty() || view.starts_with('#') || view.starts_with("//"))
                continue;
            const auto dash = view.find('-');
            if (dash != std::string_view::npos)
            {
                // eMule ipfilter.dat: "A - B , level , desc" (level < 128 means blocked)
                const auto first_str = util::trim(view.substr(0, dash));
                auto rest = view.substr(dash + 1);
                const auto comma = rest.find(',');
                const auto last_str =
                    util::trim(comma == std::string_view::npos ? rest : rest.substr(0, comma));
                if (comma != std::string_view::npos)
                {
                    auto level_part = rest.substr(comma + 1);
                    const auto comma2 = level_part.find(',');
                    level_part = comma2 == std::string_view::npos ? level_part
                                                                  : level_part.substr(0, comma2);
                    if (const auto lvl = parseUint(level_part); lvl && *lvl >= 128U)
                        continue;
                }
                boost::system::error_code ec1, ec2;
                const auto a = ip::make_address(std::string(first_str), ec1);
                const auto b = ip::make_address(std::string(last_str), ec2);
                if (!ec1 && !ec2)
                    addRule(a, b);
                continue;
            }
            try
            {
                addCidr(view);
            }
            catch (const std::invalid_argument&)
            {
                // Skip malformed lines in large community blocklists.
            }
        }
        finalize();
    }

    void IpFilter::addSpec(std::string_view spec)
    {
        spec = util::trim(spec);
        if (spec.empty())
            return;
        std::error_code ec;
        const std::filesystem::path maybe_file{std::string(spec)};
        if (std::filesystem::is_regular_file(maybe_file, ec) && !ec)
        {
            loadFile(maybe_file);
            return;
        }
        std::size_t pos = 0;
        while (pos <= spec.size())
        {
            const auto comma = spec.find(',', pos);
            const auto token = util::trim(spec.substr(
                pos, comma == std::string_view::npos ? spec.size() - pos : comma - pos));
            if (!token.empty())
            {
                if (const auto dash = token.find('-'); dash != std::string_view::npos)
                {
                    boost::system::error_code ec1, ec2;
                    const auto a =
                        ip::make_address(std::string(util::trim(token.substr(0, dash))), ec1);
                    const auto b =
                        ip::make_address(std::string(util::trim(token.substr(dash + 1))), ec2);
                    if (ec1 || ec2)
                        throw std::invalid_argument("Invalid IP range in bt-ip-filter");
                    addRule(a, b);
                }
                else
                {
                    addCidr(token);
                }
            }
            if (comma == std::string_view::npos)
                break;
            pos = comma + 1;
        }
        finalize();
    }

    void IpFilter::finalize()
    {
        if (sorted_)
            return;
        std::sort(v4_.begin(), v4_.end(), [](const RangeV4& a, const RangeV4& b)
                  { return a.first_ != b.first_ ? a.first_ < b.first_ : a.last_ < b.last_; });
        std::size_t out = 0;
        for (const auto& r : v4_)
        {
            if (out && r.first_ <= v4_[out - 1].last_)
                v4_[out - 1].last_ = std::max(v4_[out - 1].last_, r.last_);
            else if (out && v4_[out - 1].last_ < 0xFFFFFFFFU && r.first_ == v4_[out - 1].last_ + 1U)
                v4_[out - 1].last_ = std::max(v4_[out - 1].last_, r.last_);
            else
                v4_[out++] = r;
        }
        v4_.resize(out);

        std::sort(v6_.begin(), v6_.end(), [](const RangeV6& a, const RangeV6& b)
                  { return a.first_ != b.first_ ? a.first_ < b.first_ : a.last_ < b.last_; });
        out = 0;
        for (const auto& r : v6_)
        {
            if (out && r.first_ <= v6_[out - 1].last_)
                v6_[out - 1].last_ = std::max(v6_[out - 1].last_, r.last_);
            else
                v6_[out++] = r;
        }
        v6_.resize(out);
        sorted_ = true;
    }

    auto IpFilter::isBlocked(const ip::address& addr) const noexcept -> bool
    {
        if (empty() || !sorted_)
            return false;
        if (addr.is_v6())
        {
            const auto v6 = addr.to_v6();
            if (v6.is_v4_mapped())
            {
                const auto v4_val = ip::make_address_v4(ip::v4_mapped, v6).to_uint();
                auto it = std::upper_bound(v4_.begin(), v4_.end(), v4_val,
                                           [](std::uint32_t v, const RangeV4& r)
                                           { return v < r.first_; });
                if (it == v4_.begin())
                    return false;
                --it;
                return v4_val <= it->last_;
            }
            const auto bytes = v6.to_bytes();
            auto it = std::upper_bound(v6_.begin(), v6_.end(), bytes,
                                       [](const std::array<std::uint8_t, 16>& v, const RangeV6& r)
                                       { return v < r.first_; });
            if (it == v6_.begin())
                return false;
            --it;
            return bytes <= it->last_;
        }
        const auto v4_val = addr.to_v4().to_uint();
        auto it = std::upper_bound(v4_.begin(), v4_.end(), v4_val,
                                   [](std::uint32_t v, const RangeV4& r) { return v < r.first_; });
        if (it == v4_.begin())
            return false;
        --it;
        return v4_val <= it->last_;
    }
} // namespace aria2_next::bt::native
