#include "protocol/bt/native/NativeLpd.hpp"

#include "core/BlockingPool.hpp"

#include <array>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>

#ifdef _WIN32
    #include <iphlpapi.h>
    #include <netioapi.h>
#else
    #include <ifaddrs.h>
    #include <net/if.h>
#endif

namespace aria2_next::bt::native
{
    namespace
    {
        namespace ip = boost::asio::ip;
        using Address = ip::address;
        using Interfaces = std::array<std::optional<LpdInterface>, 2>;

        auto localAddress(const sockaddr& sa) -> Address
        {
            ip::udp::endpoint ep;
            const auto length =
                sa.sa_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
            std::memcpy(ep.data(), &sa, length);
            return ep.address();
        }

        // Only consult the kernel routing table. No discovery packet is sent here.
#ifdef _WIN32
        auto route(bool v6) -> unsigned
        {
            ip::udp::endpoint to(ip::make_address(v6 ? lpd_group6 : lpd_group4), lpd_port);
            DWORD index{};
            return GetBestInterfaceEx(to.data(), &index) == NO_ERROR ? index : 0;
        }

        auto friendlyName(const wchar_t* name) -> std::string
        {
            if (!name)
                return {};
            const int size =
                WideCharToMultiByte(CP_UTF8, 0, name, -1, nullptr, 0, nullptr, nullptr);
            if (!size)
                return {};
            std::string out(size, '\0');
            WideCharToMultiByte(CP_UTF8, 0, name, -1, out.data(), size, nullptr, nullptr);
            out.pop_back();
            return out;
        }
#else
        auto route(bool v6) -> Address
        {
            boost::asio::io_context io;
            ip::udp::socket socket(io);
            boost::system::error_code ec;
            socket.connect({ip::make_address(v6 ? lpd_group6 : lpd_group4), lpd_port}, ec);
            if (ec)
                return {};
            const auto local = socket.local_endpoint(ec);
            return ec ? Address{} : local.address();
        }
#endif

        auto resolve(std::string_view device) -> Interfaces
        {
            Interfaces selected;
            boost::system::error_code ec;
            const auto wanted = ip::make_address(device, ec);
            const bool numeric = !ec;
            using Route = decltype(route(false));
            const auto routes =
                device.empty() ? std::array{route(false), route(true)} : std::array<Route, 2>{};
            auto consider = [&](const sockaddr* sa, unsigned index, bool named)
            {
                if (!sa || !index || (sa->sa_family != AF_INET && sa->sa_family != AF_INET6))
                    return;
                auto addr = localAddress(*sa);
                const bool v6 = addr.is_v6();
                if (addr.is_unspecified() || addr.is_multicast() ||
                    (v6 && addr.to_v6().is_v4_mapped()))
                    return;
                if (device.empty())
                {
#ifdef _WIN32
                    if (routes[v6] != index)
#else
                    if (routes[v6] != addr)
#endif
                        return;
                }
                else if (numeric)
                {
                    if (addr != wanted &&
                        !(v6 && wanted.is_v6() &&
                          addr.to_v6().to_bytes() == wanted.to_v6().to_bytes() &&
                          (!wanted.to_v6().scope_id() || wanted.to_v6().scope_id() == index)))
                        return;
                }
                else if (!named)
                    return;
                auto& slot = selected[v6];
                if (slot && slot->index_ != index)
                    throw std::invalid_argument("Ambiguous LPD interface");
                if (!slot ||
                    (v6 && slot->address_.to_v6().is_link_local() && !addr.to_v6().is_link_local()))
                    slot = LpdInterface{addr, index};
            };
#ifdef _WIN32
            ULONG size = 16384;
            std::vector<unsigned char> buffer;
            IP_ADAPTER_ADDRESSES* adapters{};
            ULONG result{};
            for (int attempt = 0; attempt < 3; ++attempt)
            {
                buffer.resize(size);
                adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
                result = GetAdaptersAddresses(AF_UNSPEC,
                                              GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                                  GAA_FLAG_SKIP_DNS_SERVER,
                                              nullptr, adapters, &size);
                if (result != ERROR_BUFFER_OVERFLOW)
                    break;
            }
            if (result != NO_ERROR)
                throw std::runtime_error("Cannot enumerate LPD interfaces");
            for (auto* a = adapters; a; a = a->Next)
            {
                if (a->OperStatus != IfOperStatusUp || ((a->Flags & IP_ADAPTER_NO_MULTICAST) &&
                                                        a->IfType != IF_TYPE_SOFTWARE_LOOPBACK))
                    continue;
                char name[IF_MAX_STRING_SIZE + 1]{};
                const bool named =
                    !device.empty() && !numeric &&
                    (device == a->AdapterName || device == friendlyName(a->FriendlyName) ||
                     (if_indextoname(a->IfIndex ? a->IfIndex : a->Ipv6IfIndex, name) &&
                      device == name));
                for (auto* u = a->FirstUnicastAddress; u; u = u->Next)
                {
                    const auto* sa = u->Address.lpSockaddr;
                    if (sa && u->DadState == IpDadStatePreferred)
                        consider(sa, sa->sa_family == AF_INET ? a->IfIndex : a->Ipv6IfIndex, named);
                }
            }
#else
            ifaddrs* list{};
            if (getifaddrs(&list) != 0)
                throw std::runtime_error("Cannot enumerate LPD interfaces");
            const std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> owner(list, freeifaddrs);
            for (auto* a = list; a; a = a->ifa_next)
                if ((a->ifa_flags & IFF_UP) && (a->ifa_flags & (IFF_MULTICAST | IFF_LOOPBACK)))
                    consider(a->ifa_addr, if_nametoindex(a->ifa_name), device == a->ifa_name);
#endif
            if (!selected[0] && !selected[1])
                throw std::invalid_argument("No usable local LPD interface");
            return selected;
        }
    } // namespace

    auto NativeLpd::start(core::BlockingPool& pool, std::string_view device)
        -> boost::cobalt::promise<LpdSession*>
    {
        if (!session_)
        {
            Interfaces local;
            co_await pool.asyncRun([&] { local = resolve(device); });
            // A second task may have completed its lookup while we were suspended.
            if (!session_)
            {
                if (local[0] && local[1])
                    session_ = std::make_unique<LpdSession>(
                        std::initializer_list<LpdInterface>{*local[0], *local[1]});
                else
                {
                    const auto& only = local[0] ? *local[0] : *local[1];
                    session_ =
                        std::make_unique<LpdSession>(std::initializer_list<LpdInterface>{only});
                }
            }
        }
        co_return session_.get();
    }

    auto NativeLpd::shutdown() -> boost::cobalt::promise<void>
    {
        if (session_)
            co_await session_->shutdown();
        session_.reset();
    }
} // namespace aria2_next::bt::native
