#include "protocol/bt/upnp/Service.hpp"

#include "core/BlockingPool.hpp"
#include "core/StreamDownloadTask.hpp"
#include "protocol/bt/upnp/Client.hpp"
#include "protocol/bt/upnp/PortMap.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <map>
#include <optional>
#include <set>
#include <utility>

#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>

namespace aria2_next::bt::upnp
{
    namespace
    {
        namespace co = boost::cobalt;
        using Clock = std::chrono::steady_clock;
        using namespace std::chrono_literals;
        struct Binding
        {
                unsigned users_{};
                std::map<std::string, std::uint16_t> ports_;
        };

        struct Lease
        {
                Clock::time_point due_{}, expires_{};
                bool attempted_{};
                std::string state_{"pending"}, error_;
                std::uint16_t external_port_{};
                std::string method_;
                PcpNonce nonce_{};
                bool has_nonce_{false};

                void fail(std::string reason)
                {
                    error_ = std::move(reason);
                    state_ = "failed";
                    due_ = Clock::now() + 60s;
                }

                void fault(unsigned code)
                {
                    if (code == 725)
                        fail("Gateway requires permanent leases");
                    else if (code == 718)
                        fail("Port mapping conflict");
                    else
                        fail("UPnP error " + std::to_string(code));
                }
        };
    } // namespace

    struct Service::Impl
    {
            core::BlockingPool& pool_;
            const std::string interface_;
            const std::string owner_ = "aria2-" + core::generateGid();
            std::array<Binding, 4> sources_{};
            std::unique_ptr<Client> client_;
            std::optional<Control> control_;
            std::unique_ptr<PortMapClient> portmap_;
            PortMapProtocol portmap_proto_{PortMapProtocol::none};
            bool using_portmap_{};
            std::map<Key, Lease> leases_;
            boost::asio::steady_timer wake_{co::this_thread::get_executor()};
            std::optional<co::promise<void>> worker_;
            bool closing_{}, expired_{}, discovering_{}, stale_{};

            Impl(core::BlockingPool& pool, std::string local)
                : pool_(pool), interface_(std::move(local))
            {
            }

            auto source(Source id) -> Binding& { return sources_[static_cast<unsigned>(id)]; }

            auto desired() const -> std::set<Key>
            {
                std::set<Key> keys;
                if (closing_)
                    return keys;
                for (auto id :
                     {Source::nativeTcp, Source::nativeUdp, Source::legacyTcp, Source::legacyUdp})
                {
                    const auto& binding = sources_[static_cast<unsigned>(id)];
                    if (!binding.users_)
                        continue;
                    for (const auto& [host, port] : binding.ports_)
                        if (host.empty() || host == "0.0.0.0" || !client_ ||
                            host == client_->route_.local_.to_string())
                            keys.insert({id == Source::nativeUdp || id == Source::legacyUdp, port});
                }
                return keys;
            }

            void changed()
            {
                if (closing_)
                    return;
                if (!worker_)
                {
                    if (!desired().empty())
                        worker_.emplace(run());
                    return;
                }
                if (discovering_ && client_ && desired().empty())
                    client_->cancel();
                wake_.cancel();
            }

            auto owns(const Lease& entry, Key key, const Reply& row) const -> bool
            {
                return entry.attempted_ && !row.fault_ && row.description_ == owner_ &&
                       row.client_ == client_->route_.local_.to_string() && row.port_ == key.port_;
            }

            auto clear(Key key, const Lease& entry) -> co::promise<void>
            {
                // A lost Add reply can still have created a lease. Never delete solely on the
                // strength of a previous observation, even during process shutdown.
                if (!entry.attempted_ || !client_ || expired_)
                    co_return;
                if (using_portmap_)
                {
                    if (!portmap_ || portmap_proto_ == PortMapProtocol::none)
                        co_return;
                    try
                    {
                        static_cast<void>(co_await portmap_->map(portmap_proto_, key.udp_,
                                                                 key.port_, 0U, entry.nonce_));
                    }
                    catch (...)
                    {
                        // Best-effort release; the gateway lease will expire on its own.
                    }
                    co_return;
                }
                if (!control_)
                    co_return;
                try
                {
                    auto current = co_await client_->request(*control_, lookup, key, owner_);
                    if (!expired_ && owns(entry, key, current) && !desired().contains(key))
                        co_await client_->request(*control_, removeMapping, key, owner_);
                }
                catch (...)
                {
                    // Never retry a delete without rechecking ownership. The lease will expire.
                }
            }

            auto maintain(Key key, Lease& entry) -> co::promise<void>
            {
                entry.state_ = "checking";
                if (using_portmap_)
                {
                    if (!entry.has_nonce_)
                    {
                        entry.nonce_ = generatePcpNonce();
                        entry.has_nonce_ = true;
                    }
                    const auto res = co_await portmap_->map(portmap_proto_, key.udp_, key.port_,
                                                            3600U, entry.nonce_);
                    if (expired_ || !desired().contains(key))
                        co_return;
                    if (res.result_code_ != 0)
                    {
                        entry.fail((res.protocol_ == PortMapProtocol::pcp ? "PCP error "
                                                                          : "NAT-PMP error ") +
                                   std::to_string(res.result_code_));
                        co_return;
                    }
                    if (!res.lifetime_)
                    {
                        entry.fail("Zero lease returned");
                        co_return;
                    }
                    portmap_proto_ = res.protocol_;
                    entry.attempted_ = true;
                    entry.external_port_ = res.external_port_ ? res.external_port_ : key.port_;
                    entry.method_ = res.protocol_ == PortMapProtocol::pcp ? "pcp" : "natpmp";
                    const auto duration = client_->route_.second_ * std::min(res.lifetime_, 3600U);
                    const auto now = Clock::now();
                    entry.expires_ = now + duration;
                    entry.due_ = now + duration / 2;
                    entry.error_.clear();
                    entry.state_ = "mapped";
                    co_return;
                }
                auto current = co_await client_->request(*control_, lookup, key, owner_);
                if (expired_ || !desired().contains(key))
                    co_return;
                if (current.fault_ && current.fault_ != 714)
                {
                    entry.fault(current.fault_);
                    co_return;
                }
                if (!current.fault_ && !owns(entry, key, current))
                {
                    entry.expires_ = {};
                    entry.attempted_ = false;
                    entry.fail("Port mapping owned by another client");
                    co_return;
                }
                if (!current.fault_ && !current.lease_)
                {
                    entry.fail("Permanent mapping rejected");
                    co_return;
                }

                if (current.fault_ == 714)
                    entry.expires_ = {};
                entry.attempted_ = true;
                auto result = co_await client_->request(*control_, add, key, owner_);
                if (result.fault_)
                {
                    if (current.fault_ == 714)
                        entry.attempted_ = false;
                    entry.fault(result.fault_);
                    co_return;
                }
                if (expired_ || !desired().contains(key))
                    co_return;
                auto confirmed = co_await client_->request(*control_, lookup, key, owner_);
                if (!owns(entry, key, confirmed) || !confirmed.enabled_)
                {
                    entry.expires_ = {};
                    entry.fail("Could not verify port mapping");
                    co_return;
                }
                if (!confirmed.lease_)
                {
                    entry.fail("Permanent mapping rejected");
                    // A gateway silently ignored the finite lease. Roll back only our verified row.
                    if (!expired_)
                        co_await client_->request(*control_, removeMapping, key, owner_);
                    entry.attempted_ = false;
                    co_return;
                }
                const auto duration = client_->route_.second_ * std::min(confirmed.lease_, 3600U);
                const auto now = Clock::now();
                entry.expires_ = now + duration;
                entry.due_ = now + duration / 2;
                entry.external_port_ = key.port_;
                entry.method_ = "upnp";
                entry.error_.clear();
                entry.state_ = "mapped";
            }

            auto discover() -> co::promise<void>
            {
                discovering_ = true;
                std::optional<Route> route;
                try
                {
                    co_await pool_.asyncRun([&] { route = selectGateway(interface_); });
                    if (!closing_ && !desired().empty())
                    {
                        // Keep the previous endpoint for best-effort release after a lost
                        // response. Never carry ownership across interfaces or gateways.
                        if (!client_ || route->local_ != client_->route_.local_ ||
                            route->gateway_ != client_->route_.gateway_ ||
                            route->portmap_port_ != client_->route_.portmap_port_)
                        {
                            control_.reset();
                            portmap_.reset();
                            portmap_proto_ = PortMapProtocol::none;
                            using_portmap_ = false;
                            client_ = std::make_unique<Client>(*route);
                            for (auto& [_, entry] : leases_)
                                entry = {};
                        }
                        if (!desired().empty())
                        {
                            try
                            {
                                control_ = co_await client_->discover();
                                using_portmap_ = false;
                                portmap_.reset();
                                portmap_proto_ = PortMapProtocol::none;
                                stale_ = false;
                            }
                            catch (...)
                            {
                                if (expired_ || closing_ || desired().empty() ||
                                    !client_->route_.portmap_port_)
                                    throw;
                                control_.reset();
                                if (!portmap_)
                                    portmap_ = std::make_unique<PortMapClient>(client_->route_);
                                portmap_proto_ = PortMapProtocol::none;
                                using_portmap_ = true;
                                stale_ = false;
                            }
                        }
                    }
                }
                catch (...)
                {
                    for (auto& [_, entry] : leases_)
                        if (entry.due_ <= Clock::now())
                        {
                            entry.fail(route ? "Gateway discovery failed"
                                             : "No eligible IPv4 gateway");
                            entry.due_ = Clock::now() + 30s;
                        }
                }
                discovering_ = false;
            }

            // Only this coroutine changes the lease table. Binding callbacks can run
            // at any suspension point, so re-evaluate demand after each transaction.
            auto run() -> co::promise<void>
            {
                while (!expired_)
                {
                    const auto wanted = desired();
                    auto gone = std::ranges::find_if(leases_, [&](const auto& pair)
                                                     { return !wanted.contains(pair.first); });
                    if (gone != leases_.end())
                    {
                        gone->second.state_ = "releasing";
                        co_await clear(gone->first, gone->second);
                        if (desired().contains(gone->first))
                            gone->second.due_ = {};
                        else
                            leases_.erase(gone);
                        continue;
                    }
                    if (closing_)
                        co_return;
                    for (auto key : wanted)
                        leases_.try_emplace(key);
                    auto next = Clock::time_point::max();
                    if (leases_.empty())
                    {
                        client_.reset();
                        control_.reset();
                        portmap_.reset();
                        portmap_proto_ = PortMapProtocol::none;
                        using_portmap_ = false;
                    }
                    else
                    {
                        auto it = std::ranges::min_element(leases_, {}, [](const auto& pair)
                                                           { return pair.second.due_; });
                        next = it->second.due_;
                        if (Clock::now() >= next)
                        {
                            if (stale_ || (!control_ && !using_portmap_))
                            {
                                it->second.state_ = "discovering";
                                co_await discover();
                                continue;
                            }
                            try
                            {
                                co_await maintain(it->first, it->second);
                            }
                            catch (...)
                            {
                                // A reboot may have moved the control endpoint. Back off
                                // without discarding another listener's verified lease.
                                it->second.fail("Gateway request failed");
                                it->second.due_ = Clock::now() + 5s;
                                stale_ = true;
                            }
                            continue;
                        }
                    }
                    wake_.expires_at(next);
                    static_cast<void>(co_await co::as_tuple(wake_.async_wait(co::use_op)));
                }
            }

            auto limit(boost::asio::steady_timer& alarm) -> co::promise<void>
            {
                const auto [ec] = co_await co::as_tuple(alarm.async_wait(co::use_op));
                if (!ec)
                {
                    expired_ = true;
                    if (client_)
                        client_->cancel();
                    if (portmap_)
                        portmap_->cancel();
                    wake_.cancel();
                }
            }
    };

    Service::Service(core::BlockingPool& pool, std::string local)
        : impl_(std::make_unique<Impl>(pool, std::move(local)))
    {
    }
    Service::~Service() = default;

    void Service::bound(Source source, std::uint16_t port, std::string address)
    {
        auto& ports = impl_->source(source).ports_;
        if (port)
            ports[std::move(address)] = port;
        else
            ports.erase(address);
        impl_->changed();
    }

    void Service::interest(bool native, bool tcp, bool udp, bool acquire)
    {
        auto update = [&](Source source)
        {
            auto& users = impl_->source(source).users_;
            if (acquire)
                ++users;
            else
                --users;
        };
        if (tcp)
            update(native ? Source::nativeTcp : Source::legacyTcp);
        if (udp)
            update(native ? Source::nativeUdp : Source::legacyUdp);
        impl_->changed();
    }

    auto Service::status() const -> std::vector<Mapping>
    {
        std::vector<Mapping> result;
        const auto now = Clock::now();
        for (const auto& [key, entry] : impl_->leases_)
        {
            unsigned remaining{};
            if (impl_->client_ && entry.expires_ > now)
                remaining =
                    static_cast<unsigned>((entry.expires_ - now) / impl_->client_->route_.second_);
            result.push_back({key.udp_, key.port_, remaining, entry.state_, entry.error_,
                              entry.external_port_ ? entry.external_port_ : key.port_,
                              entry.method_});
        }
        return result;
    }

    auto Service::shutdown() -> co::promise<void>
    {
        auto& s = *impl_;
        s.closing_ = true;
        if (!s.worker_)
            co_return;
        boost::asio::steady_timer alarm(co::this_thread::get_executor(), 2s);
        auto limit = s.limit(alarm);
        if (s.discovering_ && s.client_)
            s.client_->cancel();
        if (s.portmap_)
            s.portmap_->cancel();
        s.wake_.cancel();
        static_cast<void>(co_await co::as_tuple(*s.worker_));
        s.worker_.reset();
        alarm.cancel();
        co_await limit;
    }
} // namespace aria2_next::bt::upnp
