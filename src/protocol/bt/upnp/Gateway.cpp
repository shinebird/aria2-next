#include "protocol/bt/upnp/Gateway.hpp"

#include <cstdint>
#include <limits>
#include <optional>
#include <stdexcept>

#ifdef _WIN32
    #include <iphlpapi.h>
    #include <netioapi.h>
#elif defined(__linux__)
    #include <fstream>
    #include <sstream>
    #include <string>

    #include <ifaddrs.h>
    #include <net/if.h>
#endif

namespace aria2_next::bt::upnp
{
    auto selectGateway(std::string_view local) -> Route
    {
        namespace ip = boost::asio::ip;
        using Address = ip::address_v4;
        const auto requested = local.empty() ? Address{} : ip::make_address_v4(local);
        std::optional<Route> best;
        auto cost = std::numeric_limits<std::uint64_t>::max();
        // Only a directly attached, non-loopback IPv4 gateway is eligible.
        auto consider = [&](Address address, Address next, std::uint32_t mask, std::uint64_t metric)
        {
            if (metric >= cost || (!requested.is_unspecified() && address != requested) ||
                address == next || address.is_loopback() || address.is_unspecified() ||
                next.is_unspecified() || next.is_multicast() || next.is_loopback() || !mask ||
                ((address.to_uint() ^ next.to_uint()) & mask) != 0 ||
                (next.to_uint() | mask) == 0xffffffffU)
                return;
            cost = metric;
            best = Route{
                address, next, {ip::make_address_v4("239.255.255.250"), 1900}
            };
        };
#ifdef _WIN32
        MIB_IPFORWARD_TABLE2* routes{};
        MIB_UNICASTIPADDRESS_TABLE* addresses{};
        if (GetIpForwardTable2(AF_INET, &routes) == NO_ERROR)
        {
            if (GetUnicastIpAddressTable(AF_INET, &addresses) == NO_ERROR)
            {
                for (ULONG i = 0; i < routes->NumEntries; ++i)
                {
                    const auto& path = routes->Table[i];
                    if (path.DestinationPrefix.PrefixLength || path.Loopback || !path.ValidLifetime)
                        continue;
                    MIB_IPINTERFACE_ROW row{};
                    row.Family = AF_INET;
                    row.InterfaceLuid = path.InterfaceLuid;
                    if (GetIpInterfaceEntry(&row) != NO_ERROR || !row.Connected)
                        continue;
                    for (ULONG j = 0; j < addresses->NumEntries; ++j)
                    {
                        const auto& addr = addresses->Table[j];
                        const auto prefix = addr.OnLinkPrefixLength;
                        if (addr.InterfaceIndex != path.InterfaceIndex || addr.SkipAsSource ||
                            addr.DadState != IpDadStatePreferred || !prefix || prefix > 32)
                            continue;
                        consider(Address(ntohl(addr.Address.Ipv4.sin_addr.s_addr)),
                                 Address(ntohl(path.NextHop.Ipv4.sin_addr.s_addr)),
                                 0xffffffffU << (32 - prefix),
                                 static_cast<std::uint64_t>(path.Metric) + row.Metric);
                    }
                }
                FreeMibTable(addresses);
            }
            FreeMibTable(routes);
        }
#elif defined(__linux__)
        std::ifstream table("/proc/net/route");
        std::string line;
        ifaddrs* addresses{};
        if (getifaddrs(&addresses) == 0)
        {
            while (std::getline(table, line))
            {
                std::istringstream in(line);
                std::string device;
                std::uint32_t dest, next, flags, refs, use, metric, mask;
                if (!(in >> device >> std::hex >> dest >> next >> flags >> std::dec >> refs >>
                      use >> metric >> std::hex >> mask) ||
                    dest || mask || (flags & 3) != 3)
                    continue;
                auto value = [](const sockaddr* a)
                { return ntohl(reinterpret_cast<const sockaddr_in*>(a)->sin_addr.s_addr); };
                for (auto* a = addresses; a; a = a->ifa_next)
                    if (a->ifa_addr && a->ifa_netmask && a->ifa_addr->sa_family == AF_INET &&
                        device == a->ifa_name && (a->ifa_flags & IFF_UP))
                        consider(Address(value(a->ifa_addr)), Address(ntohl(next)),
                                 value(a->ifa_netmask), metric);
            }
            freeifaddrs(addresses);
        }
#else
        (void)consider;
#endif
        if (!best)
            throw std::runtime_error("No eligible IPv4 gateway");
        return *best;
    }
} // namespace aria2_next::bt::upnp
