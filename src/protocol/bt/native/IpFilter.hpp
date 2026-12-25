#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <string_view>
#include <vector>

#include <boost/asio/ip/address.hpp>

namespace aria2_next::bt::native
{
    // Merged, sorted IPv4/IPv6 blocklist supporting eMule ipfilter.dat and CIDR lines.
    class IpFilter
    {
        public:
            void clear() noexcept;
            void addRule(const boost::asio::ip::address& first,
                         const boost::asio::ip::address& last);
            void addCidr(std::string_view cidr);
            // Accepts comma-separated CIDR/ranges or a path to an ipfilter.dat file.
            void addSpec(std::string_view spec);
            void loadFile(const std::filesystem::path& path);
            void finalize();

            [[nodiscard]] auto empty() const noexcept -> bool { return v4_.empty() && v6_.empty(); }
            [[nodiscard]] auto isBlocked(const boost::asio::ip::address& addr) const noexcept
                -> bool;
            [[nodiscard]] auto ruleCount() const noexcept -> std::size_t
            {
                return v4_.size() + v6_.size();
            }

        private:
            struct RangeV4
            {
                    std::uint32_t first_{}, last_{};
            };
            struct RangeV6
            {
                    std::array<std::uint8_t, 16> first_{}, last_{};
            };

            std::vector<RangeV4> v4_;
            std::vector<RangeV6> v6_;
            bool sorted_{true};
    };
} // namespace aria2_next::bt::native
