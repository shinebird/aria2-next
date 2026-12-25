#include "protocol/bt/native/SeedListener.hpp"
#include "net/ProxyTunnel.hpp"
#include "net/UtpContext.hpp"
#include "protocol/bt/native/SeedSession.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <map>
#include <optional>
#include <span>
#include <utility>

#include <boost/asio/ip/v6_only.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::bt::native
{
    namespace asio = boost::asio;
    namespace co = boost::cobalt;
    using asio::ip::tcp;

    void UploadBudget::setRate(std::uint64_t rate, bool blocked)
    {
        if (rate_.rate() == rate && blocked_ == blocked)
            return;
        rate_.setRate(rate);
        blocked_ = blocked;
        if (!waiters_.empty())
            waiters_.front()->cancel();
    }

    auto UploadBudget::acquire(std::size_t size) -> bool
    {
        if (connections_ >= 256)
            return false;
        ++connections_;
        capacity_ += size;
        return true;
    }

    void UploadBudget::release(std::size_t size) noexcept
    {
        assert(connections_ && size <= capacity_);
        --connections_;
        capacity_ -= size;
        assert(bytes_ <= capacity_);
    }

    auto UploadBudget::reservePiece(std::size_t size) -> bool
    {
        assert(bytes_ + size <= capacity_);
        if (bytes_ + size > 64U * 1024 * 1024)
            return false;
        bytes_ += size;
        return true;
    }

    void UploadBudget::releasePiece(std::size_t size) noexcept
    {
        assert(bytes_ >= size);
        bytes_ -= size;
    }

    struct SeedListener::Impl
    {
            struct Route
            {
                    std::uint64_t generation_;
                    Accept accept_;
                    std::function<bool()> available_;
                    std::function<void(std::exception_ptr)> fail_;
                    std::function<void()> released_;
                    CryptoPolicy crypto_{};
                    InfoHash req2_{};
            };
            struct Pending
            {
                    net::AnyStream raw_;
                    std::unique_ptr<PeerWire> wire_;
                    asio::steady_timer timer_{co::this_thread::get_executor()};
                    std::optional<co::promise<void>> job_;

                    auto deadline() -> co::promise<void>
                    {
                        const auto [ec] = co_await co::as_tuple(timer_.async_wait(co::use_op));
                        if (!ec)
                        {
                            if (wire_)
                                wire_->cancel();
                            else
                                raw_.close();
                        }
                    }
            };
            std::function<void(std::uint16_t)> observer_;
            tcp::acceptor v4_{co::this_thread::get_executor()},
                v6_{co::this_thread::get_executor()};
            std::unique_ptr<net::UtpContext> utp_;
            std::optional<co::promise<void>> accept4_, accept6_, accept_utp_;
            std::array<Pending, 8> pending_;
            std::map<InfoHash, Route> routes_;
            std::chrono::milliseconds timeout_;
            std::size_t recv_buffer_size_{};
            std::exception_ptr failure_;
            std::uint64_t generation_{};
            std::uint16_t port_{};
            unsigned users_{}, required_{};
            bool closing_{};

            auto handshake(Pending& p, tcp::endpoint endpoint, std::uint64_t generation)
                -> co::promise<void>
            {
                p.timer_.expires_after(timeout_);
                auto timer = p.deadline();
                try
                {
                    bool plain_inbound = p.wire_ != nullptr;
                    std::optional<InfoHash> mse_hash;
                    if (!p.wire_)
                    {
                        std::array<std::byte, 20> first{};
                        std::size_t got = 0;
                        while (got < first.size())
                        {
                            const auto n = co_await p.raw_.readSome(std::span(first).subspan(got));
                            if (!n)
                                throw ProtocolError("Incoming handshake EOF");
                            got += n;
                        }
                        constexpr std::string_view proto = "\x13"
                                                           "BitTorrent protocol";
                        plain_inbound = std::equal(proto.begin(), proto.end(),
                                                   reinterpret_cast<const char*>(first.data()));
                        if (plain_inbound)
                        {
                            std::vector<std::byte> prefix(first.begin(), first.end());
                            p.wire_ = std::make_unique<PeerWire>(
                                wrapPrefixedStream(std::move(p.raw_), std::move(prefix)));
                        }
                        else
                        {
                            auto res = co_await acceptMseHandshake(
                                std::move(p.raw_), first,
                                [this](const InfoHash& req2)
                                    -> std::optional<std::pair<InfoHash, CryptoPolicy>>
                                {
                                    for (const auto& [hash, route] : routes_)
                                        if (route.req2_ == req2)
                                            return std::pair{hash, route.crypto_};
                                    return std::nullopt;
                                });
                            mse_hash = res.info_hash_;
                            p.wire_ = std::make_unique<PeerWire>(std::move(res.stream_));
                        }
                    }
                    const auto hello = co_await p.wire_->readHandshake();
                    auto pos = routes_.find(hello.info_hash_);
                    // A paused GID can re-register while an old handshake is still in flight.
                    const bool allowed = !closing_ && pos != routes_.end() &&
                                         pos->second.generation_ <= generation &&
                                         (!mse_hash || hello.info_hash_ == *mse_hash) &&
                                         (!plain_inbound || !pos->second.crypto_.enabled());
                    if (allowed)
                        pos->second.accept_(std::move(p.wire_), hello, endpoint);
                }
                catch (const ProtocolError&)
                {
                }
                catch (const boost::system::system_error&)
                {
                }
                catch (...)
                {
                    fail(std::current_exception());
                }
                p.timer_.cancel();
                co_await timer;
                p.wire_.reset();
                p.raw_.close();
            }

            void shutdown() noexcept
            {
                if (!closing_ && observer_)
                    observer_(0);
                closing_ = true;
                boost::system::error_code ignored;
                v4_.close(ignored);
                v6_.close(ignored);
                for (auto& p : pending_)
                {
                    if (p.wire_)
                        p.wire_->cancel();
                    else
                        p.raw_.close();
                }
            }

            void fail(std::exception_ptr failure)
            {
                if (closing_)
                    return;
                failure_ = failure;
                shutdown();
                for (auto& [hash, route] : routes_)
                    route.fail_(failure);
            }

            auto dispatchAccepted(net::AnyStream raw, tcp::endpoint remote) -> co::promise<void>
            {
                if (closing_ || std::ranges::none_of(routes_, [](const auto& entry)
                                                     { return entry.second.available_(); }))
                {
                    raw.close();
                    co_return;
                }
                for (auto& p : pending_)
                {
                    if (p.job_ && !p.job_->ready())
                        continue;
                    if (p.job_)
                        co_await *p.job_;
                    const bool sniff_mse = std::ranges::any_of(
                        routes_, [](const auto& entry) { return entry.second.crypto_.enabled(); });
                    if (sniff_mse)
                        p.raw_ = std::move(raw);
                    else
                        p.wire_ = std::make_unique<PeerWire>(std::move(raw));
                    p.job_.emplace(handshake(p, remote, generation_));
                    co_return;
                }
                raw.close();
            }

            auto accept(tcp::acceptor& listener) -> co::promise<void>
            {
                try
                {
                    while (!closing_)
                    {
                        net::CobaltTcpSocket socket(co::this_thread::get_executor());
                        tcp::endpoint remote;
                        co_await listener.async_accept(socket, remote, co::use_op);
                        net::applySocketRecvBufferSize(socket, recv_buffer_size_);
                        co_await dispatchAccepted(net::wrapTcpSocket(std::move(socket)), remote);
                    }
                }
                catch (...)
                {
                    fail(std::current_exception());
                }
            }

            auto acceptUtp() -> co::promise<void>
            {
                try
                {
                    while (!closing_ && utp_)
                    {
                        auto accepted = co_await utp_->asyncAcceptWithEndpoint();
                        const tcp::endpoint remote{accepted.remote_.address(),
                                                   accepted.remote_.port()};
                        co_await dispatchAccepted(std::move(accepted.stream_), remote);
                    }
                }
                catch (const boost::system::system_error&)
                {
                    // Closing/shutdown cancels asyncAcceptWithEndpoint().
                }
                catch (...)
                {
                    fail(std::current_exception());
                }
            }

            void bind(const SeedOptions& options)
            {
                timeout_ = options.peer_timeout_;
                recv_buffer_size_ = options.tracker_tls_.network_
                                        ? options.tracker_tls_.network_->socket_recv_buffer_size_
                                        : 0U;
                const auto single = std::pair<std::uint16_t, std::uint16_t>{
                    options.port_, options.last_port_ ? options.last_port_ : options.port_};
                const auto ranges =
                    options.port_ranges_.empty()
                        ? std::span<const std::pair<std::uint16_t, std::uint16_t>>(&single, 1)
                        : std::span<const std::pair<std::uint16_t, std::uint16_t>>(
                              options.port_ranges_);
                // Try the high end of each segment first. libtorrent starts at the low end.
                for (std::size_t idx = 0; idx < ranges.size(); ++idx)
                {
                    const auto [first, last] = ranges[idx];
                    const bool more_ranges = idx + 1 < ranges.size();
                    for (unsigned n = last;; --n)
                    {
                        try
                        {
                            v4_.open(tcp::v4());
                            v4_.bind({options.address_, static_cast<std::uint16_t>(n)});
                            port_ = v4_.local_endpoint().port();
                            if (options.ipv6_)
                            {
                                v6_.open(tcp::v6());
                                v6_.set_option(asio::ip::v6_only(true));
                                v6_.bind({options.address6_, port_});
                                v6_.listen();
                            }
                            v4_.listen();
                            if (options.enable_utp_)
                            {
                                net::UtpOptions utp_opts;
                                utp_opts.listen_port_ = port_;
                                utp_opts.bind_address_v4_ = options.address_;
                                utp_opts.bind_address_v6_ = options.address6_;
                                utp_opts.enable_ipv6_ = options.ipv6_;
                                utp_opts.recv_buffer_size_ = recv_buffer_size_;
                                utp_opts.max_retransmissions_ = 4U;
                                try
                                {
                                    utp_ = std::make_unique<net::UtpContext>(std::move(utp_opts));
                                    utp_->open();
                                }
                                catch (const boost::system::system_error&)
                                {
                                    utp_.reset();
                                }
                            }
                            return;
                        }
                        catch (const boost::system::system_error& ex)
                        {
                            const bool can_retry = (ex.code() == asio::error::address_in_use ||
                                                    ex.code() == asio::error::access_denied) &&
                                                   (n > first || more_ranges);
                            if (!can_retry)
                                throw;
                            boost::system::error_code ignored;
                            v4_.close(ignored);
                            v6_.close(ignored);
                            if (n <= first)
                                break;
                        }
                    }
                }
            }
    };

    SeedListener::SeedListener() = default;
    SeedListener::~SeedListener() = default;
    void SeedListener::observePort(std::function<void(std::uint16_t)> callback)
    {
        observer_ = std::move(callback);
    }

    auto SeedListener::port() const noexcept -> std::uint16_t { return impl_ ? impl_->port_ : 0; }

    auto SeedListener::utpContext() const noexcept -> net::UtpContext*
    {
        return (impl_ && !impl_->closing_) ? impl_->utp_.get() : nullptr;
    }

    auto SeedListener::open(const SeedOptions& options, bool required) -> std::uint16_t
    {
        if (!impl_)
        {
            auto state = std::make_unique<Impl>();
            state->bind(options);
            state->observer_ = observer_;
            if (observer_)
                observer_(state->port_);
            state->accept4_.emplace(state->accept(state->v4_));
            if (options.ipv6_)
                state->accept6_.emplace(state->accept(state->v6_));
            if (state->utp_)
                state->accept_utp_.emplace(state->acceptUtp());
            impl_ = std::move(state);
        }
        if (impl_->failure_)
            std::rethrow_exception(impl_->failure_);
        const bool port_allowed = [&]
        {
            if (!options.port_ranges_.empty())
            {
                return std::ranges::any_of(options.port_ranges_, [&](const auto& r)
                                           { return port() >= r.first && port() <= r.second; });
            }
            return !options.port_ ||
                   (port() >= options.port_ &&
                    port() <= (options.last_port_ ? options.last_port_ : options.port_));
        }();
        if (!port_allowed)
            throw ProtocolError("Incompatible native listen port");
        if (impl_->closing_)
            throw ProtocolError("Native listen port released");
        if (required)
            ++impl_->required_;
        ++impl_->users_;
        return port();
    }

    auto SeedListener::yieldPort() -> bool
    {
        if (!impl_ || impl_->required_)
            return false;
        impl_->shutdown();
        impl_->utp_.reset();
        impl_->port_ = 0;
        for (auto& entry : impl_->routes_)
            if (entry.second.released_)
                entry.second.released_();
        return true;
    }

    auto SeedListener::close(bool required) -> co::promise<void>
    {
        if (required)
            --impl_->required_;
        if (--impl_->users_)
            co_return;
        auto state = std::move(impl_);
        state->shutdown();
        if (state->utp_)
            co_await state->utp_->shutdown();
        if (state->accept4_)
            co_await *state->accept4_;
        if (state->accept6_)
            co_await *state->accept6_;
        if (state->accept_utp_)
            co_await *state->accept_utp_;
        for (auto& p : state->pending_)
            if (p.job_)
                co_await *p.job_;
    }

    void SeedListener::attach(const InfoHash& hash, Accept accept, std::function<bool()> available,
                              std::function<void(std::exception_ptr)> fail,
                              std::function<void()> released, CryptoPolicy crypto)
    {
        if (impl_->failure_)
            std::rethrow_exception(impl_->failure_);
        if (!impl_->routes_
                 .emplace(hash, Impl::Route{++impl_->generation_, std::move(accept),
                                            std::move(available), std::move(fail),
                                            std::move(released), crypto, computeMseReq2(hash)})
                 .second)
            throw ProtocolError("Duplicate native seed");
    }
    void SeedListener::detach(const InfoHash& hash) noexcept { impl_->routes_.erase(hash); }

    void SeedListener::attachSeed(const InfoHash& hash, const std::optional<InfoHash>& alias,
                                  Accept accept, std::function<bool()> available,
                                  std::function<void(std::exception_ptr)> fail,
                                  std::function<void()> released, CryptoPolicy crypto)
    {
        if (!alias)
            return attach(hash, std::move(accept), std::move(available), std::move(fail),
                          std::move(released), crypto);
        // Port release and failure are per transfer, not per identity.
        attach(hash, accept, available, std::move(fail), std::move(released), crypto);
        try
        {
            // Listener failure is already delivered through the primary route.
            attach(
                *alias, std::move(accept), std::move(available), [](std::exception_ptr) {}, {},
                crypto);
        }
        catch (...)
        {
            detach(hash);
            throw;
        }
    }

    void SeedListener::detachSeed(const InfoHash& hash,
                                  const std::optional<InfoHash>& alias) noexcept
    {
        if (alias)
            detach(*alias);
        detach(hash);
    }
} // namespace aria2_next::bt::native
