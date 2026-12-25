#include "protocol/bt/native/UdpTracker.hpp"

#include "net/DnsResolver.hpp"
#include "net/ProxyTunnel.hpp"
#include "protocol/bt/native/BtHttpConnection.hpp"
#include "protocol/bt/native/TrackerSession.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <exception>
#include <memory>
#include <random>
#include <span>

#include <boost/asio/buffer.hpp>
#include <boost/asio/cancel_at.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/endian/conversion.hpp>
#include <boost/system/system_error.hpp>
#include <boost/url/parse.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace asio = boost::asio;
        namespace co = boost::cobalt;
        namespace be = boost::endian;
        using Udp = asio::ip::udp;
        using Clock = std::chrono::steady_clock;
        using namespace std::chrono_literals;
        constexpr std::size_t announce_size = 98;
        constexpr std::uint64_t protocol_id = 0x41727101980ULL;

        auto eventCode(std::string_view event) -> std::uint32_t
        {
            if (event.empty())
                return 0;
            if (event == "completed")
                return 1;
            if (event == "started")
                return 2;
            if (event == "stopped")
                return 3;
            throw ProtocolError("Unknown UDP tracker event");
        }
    } // namespace

    auto UdpTracker::parse(std::string_view url) -> Target
    {
        const auto parsed = boost::urls::parse_uri(url);
        if (!parsed || !util::iequalsAscii(parsed->scheme(), "udp") || !parsed->has_authority() ||
            parsed->has_userinfo() || parsed->has_fragment() || parsed->host_address().empty() ||
            !parsed->port_number())
            throw ProtocolError("Expected a UDP tracker URL with a port");
        Target target{parsed->host_address(), std::to_string(parsed->port_number()), {}};
        // BEP 41 URLData preserves the original escapes and query delimiter.
        const auto path = parsed->encoded_target();
        if (path.size() > 65507 - announce_size ||
            path.size() + 2 * ((path.size() + 254) / 255) > 65507 - announce_size)
            throw ProtocolError("UDP tracker URL too long");
        for (std::size_t i = 0; i < path.size(); i += 255)
        {
            const auto count = std::min<std::size_t>(255, path.size() - i);
            target.options_.push_back(2);
            target.options_.push_back(static_cast<unsigned char>(count));
            target.options_.insert(target.options_.end(), path.data() + i, path.data() + i + count);
        }
        return target;
    }

    struct UdpTracker::Impl
    {
            Udp::resolver resolver_{co::this_thread::get_executor()};
            Udp::socket socket_{co::this_thread::get_executor()};
            net::CobaltTcpSocket control_{co::this_thread::get_executor()};
            asio::steady_timer timer_{co::this_thread::get_executor()};
            asio::steady_timer retry_{co::this_thread::get_executor()};
            std::random_device random_;
            const InfoHash hash_;
            const PeerId id_;
            const std::uint16_t port_;
            const std::uint32_t key_{random_()};
            std::shared_ptr<const BtNetworkOptions> network_;
            std::string host_, service_, proxy_target_host_;
            std::uint16_t proxy_target_port_{};
            Clock::time_point expires_{};
            std::uint64_t connection_{};
            bool ipv6_{}, via_proxy_{}, active_{}, stopped_{};

            Impl(const InfoHash& hash, const PeerId& id, std::uint16_t port,
                 std::shared_ptr<const BtNetworkOptions> network)
                : hash_(hash), id_(id), port_(port), network_(std::move(network))
            {
                if (!port)
                    throw ProtocolError("Expected an announce port");
            }

            void disconnect() noexcept
            {
                expires_ = {};
                via_proxy_ = false;
                boost::system::error_code ignored;
                socket_.close(ignored);
                control_.close(ignored);
            }

            void stop() noexcept
            {
                stopped_ = true;
                resolver_.cancel();
                // cancel_at can still deliver its own cancellation for this receive.
                // Keep the Windows socket handle valid until both completions drain.
                boost::system::error_code ignored;
                if (socket_.is_open())
                    socket_.cancel(ignored);
                if (control_.is_open())
                    control_.close(ignored);
                timer_.cancel();
            }

            void check(Clock::time_point deadline) const
            {
                if (stopped_ || Clock::now() >= deadline)
                    throw ProtocolError("UDP tracker timed out or cancelled");
            }

            // A single outer deadline covers resolution, address selection and every retry.
            auto deadline() -> co::promise<void>
            {
                const auto [ec] = co_await co::as_tuple(timer_.async_wait(co::use_op));
                if (!ec)
                    stop();
            }

            auto packet(const Target& target, std::string_view event, AnnounceStats stats) const
                -> std::vector<unsigned char>
            {
                std::vector<unsigned char> out(announce_size + target.options_.size());
                be::store_big_u32(out.data() + 8, 1);
                std::memcpy(out.data() + 16, hash_.data(), hash_.size());
                std::memcpy(out.data() + 36, id_.data(), id_.size());
                be::store_big_u64(out.data() + 56, stats.downloaded_);
                be::store_big_u64(out.data() + 64, stats.left_);
                be::store_big_u64(out.data() + 72, stats.uploaded_);
                be::store_big_u32(out.data() + 80, eventCode(event));
                // BEP 15 IP field is 4 bytes (IPv4 only). Leave zero for IPv6 or unset.
                if (network_ && !network_->external_ip_.empty())
                {
                    boost::system::error_code ec;
                    const auto addr = asio::ip::make_address_v4(network_->external_ip_, ec);
                    if (!ec)
                    {
                        const auto b = addr.to_bytes();
                        std::memcpy(out.data() + 84, b.data(), b.size());
                    }
                }
                be::store_big_u32(out.data() + 88, key_);
                be::store_big_u32(out.data() + 92, 64);
                be::store_big_u16(out.data() + 96, port_);
                std::copy(target.options_.begin(), target.options_.end(),
                          out.begin() + announce_size);
                return out;
            }

            auto exchange(std::span<const unsigned char> request, std::span<unsigned char> reply,
                          Clock::time_point until) -> co::promise<std::size_t>
            {
                std::vector<unsigned char> wrapped;
                std::span<const unsigned char> wire = request;
                if (via_proxy_)
                {
                    wrapped = net::encodeSocks5UdpDatagram(proxy_target_host_, proxy_target_port_,
                                                           request);
                    wire = wrapped;
                }
                const auto sent =
                    co_await socket_.async_send(asio::buffer(wire.data(), wire.size()), co::use_op);
                if (sent != wire.size())
                    throw ProtocolError("Short UDP tracker send");
                const auto action = be::load_big_u32(request.data() + 8);
                const auto transaction = be::load_big_u32(request.data() + 12);
                // The connected socket filters by source address and port. A late reply
                // from a previous exchange must not reset the retransmission clock.
                while (!stopped_ && Clock::now() < until)
                {
                    const auto [ec, raw_size] = co_await co::as_tuple(
                        socket_.async_receive(asio::buffer(reply.data(), reply.size()),
                                              asio::cancel_at(retry_, until, co::use_op)));
                    if (ec == asio::error::operation_aborted)
                        break;
                    if (ec)
                        throw boost::system::system_error(ec);
                    std::span<const unsigned char> payload(reply.data(), raw_size);
                    if (via_proxy_)
                    {
                        payload = net::decodeSocks5UdpDatagram(payload);
                        if (payload.empty())
                            continue;
                    }
                    const auto size = payload.size();
                    if (size < 8 || be::load_big_u32(payload.data() + 4) != transaction)
                        continue;
                    const auto received = be::load_big_u32(payload.data());
                    if (received == 3)
                        throw ProtocolError("UDP tracker error");
                    if (received != action)
                        continue;
                    if (size < (action == 0 ? 16U : 20U))
                        throw ProtocolError("Short UDP tracker reply");
                    if (via_proxy_)
                        std::memmove(reply.data(), payload.data(), size);
                    co_return size;
                }
                co_return 0;
            }

            auto announce(std::span<unsigned char> out, std::span<unsigned char> reply,
                          Clock::time_point end) -> co::promise<TrackerReply>
            {
                std::array<unsigned char, 16> connect{};
                be::store_big_u64(connect.data(), protocol_id);
                be::store_big_u32(connect.data() + 12, random_());
                be::store_big_u32(out.data() + 12, random_());
                auto delay = 15s;
                for (;;)
                {
                    check(end);
                    const auto now = Clock::now();
                    const bool connecting = now >= expires_;
                    if (!connecting)
                        be::store_big_u64(out.data(), connection_);
                    const auto size =
                        co_await exchange(connecting ? std::span<unsigned char>(connect) : out,
                                          reply, std::min(end, now + delay));
                    check(end);
                    if (!size)
                    {
                        delay = std::min(2 * delay, 3840s);
                        continue;
                    }
                    if (connecting)
                    {
                        connection_ = be::load_big_u64(reply.data() + 8);
                        expires_ = Clock::now() + 60s;
                        delay = 15s;
                        // Future connect attempts must not accept a delayed duplicate.
                        be::store_big_u32(connect.data() + 12, random_());
                        continue;
                    }
                    const auto* peers = reinterpret_cast<const char*>(reply.data() + 20);
                    co_return decodeUdpPeers({peers, size - 20}, ipv6_,
                                             be::load_big_u32(reply.data() + 8));
                }
            }

            auto scrapeExchange(const Target& target, Clock::time_point end)
                -> co::promise<ScrapeResult>
            {
                if (host_ != target.host_ || service_ != target.service_)
                {
                    disconnect();
                    host_ = target.host_;
                    service_ = target.service_;
                }
                const auto endpoints =
                    co_await resolver_.async_resolve(host_, service_, co::use_op);
                std::exception_ptr failure;
                for (const auto& address : endpoints)
                {
                    check(end);
                    const auto endpoint = address.endpoint();
                    if (network_ && network_->disable_ipv6_ && endpoint.address().is_v6())
                        continue;
                    try
                    {
                        co_await socket_.async_connect(endpoint, co::use_op);
                        ipv6_ = endpoint.address().is_v6();
                        std::array<unsigned char, 16> connect{};
                        be::store_big_u64(connect.data(), protocol_id);
                        be::store_big_u32(connect.data() + 12, random_());
                        std::array<unsigned char, 64> reply{};
                        if (Clock::now() >= expires_)
                        {
                            const auto csz = co_await exchange(connect, reply, end);
                            if (csz < 16)
                                throw ProtocolError("Short UDP connect reply for scrape");
                            connection_ = be::load_big_u64(reply.data() + 8);
                            expires_ = Clock::now() + 60s;
                        }
                        std::array<unsigned char, 36> req{};
                        const std::uint32_t tx = random_();
                        be::store_big_u64(req.data(), connection_);
                        be::store_big_u32(req.data() + 8, 2U); // BEP 15 scrape action
                        be::store_big_u32(req.data() + 12, tx);
                        std::memcpy(req.data() + 16, hash_.data(), hash_.size());
                        const auto ssz = co_await exchange(req, reply, end);
                        if (ssz < 20)
                            throw ProtocolError("Short UDP scrape reply");
                        co_return decodeUdpScrapeReply(std::span(reply.data(), ssz), tx);
                    }
                    catch (...)
                    {
                        failure = std::current_exception();
                        disconnect();
                    }
                }
                if (failure)
                    std::rethrow_exception(failure);
                throw ProtocolError("No UDP tracker address for scrape");
            }

            auto request(const Target& target, std::string_view event, AnnounceStats stats,
                         Clock::time_point end) -> co::promise<TrackerReply>
            {
                auto out = packet(target, event, stats);
                // Receive one complete datagram. Retain neither the buffer nor an open
                // socket per URL in a large announce-list.
                auto bytes = std::make_unique_for_overwrite<unsigned char[]>(65536);
                const std::span<unsigned char> reply(bytes.get(), 65536);
                if (socket_.is_open() && host_ == target.host_ && service_ == target.service_ &&
                    Clock::now() < expires_)
                    co_return co_await announce(out, reply, end);

                disconnect();
                host_ = target.host_;
                service_ = target.service_;
                if (network_ && network_->udp_socks_proxy_.kind_ != net::ProxyKind::none &&
                    !net::matchesNoProxy(host_, network_->no_proxy_))
                {
                    const auto& proxy = network_->udp_socks_proxy_;
                    net::DnsConfig dns_cfg{network_->async_dns_, network_->disable_ipv6_,
                                           network_->async_dns_server_};
                    net::DnsResolver dns(dns_cfg);
                    const auto* local = network_->bindAddress(false, 0);
                    if (!local)
                        local = network_->bindAddress(true, 0);
                    const auto relay =
                        co_await net::openSocks5UdpAssociate(control_, dns, proxy, local);
                    check(end);
                    proxy_target_port_ = static_cast<std::uint16_t>(std::stoul(service_));
                    if (proxy.kind_ == net::ProxyKind::socks5h)
                    {
                        proxy_target_host_ = host_;
                        ipv6_ = proxy_target_host_.contains(':');
                    }
                    else
                    {
                        const auto resolved =
                            co_await resolver_.async_resolve(host_, service_, co::use_op);
                        check(end);
                        bool found = false;
                        for (const auto& entry : resolved)
                        {
                            const auto addr = entry.endpoint().address();
                            if (network_->disable_ipv6_ && addr.is_v6())
                                continue;
                            proxy_target_host_ = addr.to_string();
                            ipv6_ = addr.is_v6();
                            found = true;
                            break;
                        }
                        if (!found)
                            throw ProtocolError("No UDP tracker address");
                    }
                    socket_.open(relay.protocol());
                    if (const auto* udp_local = network_->bindAddress(relay.address().is_v6(), 0))
                        socket_.bind({*udp_local, 0});
                    co_await socket_.async_connect(relay, co::use_op);
                    via_proxy_ = true;
                    co_return co_await announce(out, reply, end);
                }
                const auto endpoints =
                    co_await resolver_.async_resolve(host_, service_, co::use_op);
                auto remaining = endpoints.size();
                std::exception_ptr failure;
                for (const auto& address : endpoints)
                {
                    check(end);
                    const auto endpoint = address.endpoint();
                    if (network_ && network_->disable_ipv6_ && endpoint.address().is_v6())
                    {
                        --remaining;
                        continue;
                    }
                    const auto now = Clock::now();
                    const auto bound = now + (end - now) / static_cast<std::int64_t>(remaining--);
                    try
                    {
                        if (network_)
                        {
                            if (const auto* local =
                                    network_->bindAddress(endpoint.address().is_v6(), 0))
                            {
                                socket_.open(endpoint.protocol());
                                socket_.bind({*local, 0});
                            }
                        }
                        co_await socket_.async_connect(endpoint, co::use_op);
                        ipv6_ = endpoint.address().is_v6();
                        co_return co_await announce(out, reply, bound);
                    }
                    catch (...)
                    {
                        failure = std::current_exception();
                        disconnect();
                    }
                }
                if (failure)
                    std::rethrow_exception(failure);
                throw ProtocolError("No UDP tracker address");
            }
    };

    UdpTracker::UdpTracker(const InfoHash& hash, const PeerId& id, std::uint16_t port,
                           std::shared_ptr<const BtNetworkOptions> network)
        : impl_(std::make_unique<Impl>(hash, id, port, std::move(network)))
    {
    }

    UdpTracker::~UdpTracker() = default;

    void UdpTracker::cancel() noexcept
    {
        if (impl_->active_)
            impl_->stop();
    }

    auto UdpTracker::announce(const Target& target, std::string_view event, AnnounceStats stats,
                              std::chrono::milliseconds timeout) -> co::promise<TrackerReply>
    {
        auto& state = *impl_;
        if (state.active_)
            throw std::logic_error("Overlapping UDP tracker requests");
        state.stopped_ = false;
        state.active_ = true;
        const auto end = Clock::now() + timeout;
        state.timer_.expires_at(end);
        auto timer = state.deadline();
        TrackerReply result;
        std::exception_ptr failure;
        try
        {
            result = co_await state.request(target, event, stats, end);
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        state.timer_.cancel();
        co_await timer;
        state.active_ = false;
        if (failure || state.stopped_)
            state.disconnect();
        if (state.stopped_)
            throw ProtocolError("UDP tracker timed out or cancelled");
        if (failure)
            std::rethrow_exception(failure);
        co_return result;
    }

    auto UdpTracker::scrape(const Target& target, std::chrono::milliseconds timeout)
        -> co::promise<ScrapeResult>
    {
        auto& state = *impl_;
        if (state.active_)
            throw std::logic_error("Overlapping UDP tracker requests");
        state.stopped_ = false;
        state.active_ = true;
        const auto end = Clock::now() + timeout;
        state.timer_.expires_at(end);
        auto timer = state.deadline();
        ScrapeResult result;
        std::exception_ptr failure;
        try
        {
            result = co_await state.scrapeExchange(target, end);
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        state.timer_.cancel();
        co_await timer;
        state.active_ = false;
        if (failure || state.stopped_)
            state.disconnect();
        if (state.stopped_)
            throw ProtocolError("UDP tracker scrape timed out or cancelled");
        if (failure)
            std::rethrow_exception(failure);
        co_return result;
    }
} // namespace aria2_next::bt::native
