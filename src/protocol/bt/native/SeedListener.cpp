#include "protocol/bt/native/SeedListener.hpp"
#include "net/ProxyTunnel.hpp"
#include "net/SamClient.hpp"
#include "net/UtpContext.hpp"
#include "pal/Platform.hpp"
#include "protocol/bt/native/IpFilter.hpp"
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

    auto SeedPressureMonitor::state(Clock::time_point now) const noexcept -> SeedPressure
    {
        if (now < nobufs_until_)
            return SeedPressure::critical;
        return state_;
    }

    auto SeedPressureMonitor::reason(Clock::time_point now) const noexcept -> std::string_view
    {
        if (now < nobufs_until_)
            return "ENOBUFS";
        return reason_;
    }

    auto SeedPressureMonitor::notifyNoBufs(Clock::time_point now,
                                           std::chrono::seconds cooldown) noexcept -> bool
    {
        const auto prev = state(now);
        const auto until = now + cooldown;
        if (until > nobufs_until_)
            nobufs_until_ = until;
        return state(now) != prev;
    }

    auto SeedPressureMonitor::reset() noexcept -> bool
    {
        const bool changed = state_ != SeedPressure::normal || nobufs_until_ != Clock::time_point{};
        state_ = SeedPressure::normal;
        reason_ = "none";
        nobufs_until_ = {};
        has_prev_fails_ = false;
        prev_attempt_fails_ = 0U;
        fail_samples_.clear();
        return changed;
    }

    auto SeedPressureMonitor::update(const pal::SocketPressureSnapshot& snapshot,
                                     const SeedPressureThresholds& thresholds,
                                     Clock::time_point now) noexcept -> bool
    {
        const auto prev_effective = state(now);
        if (!snapshot.supported_)
            return false;

        bool need_crit = false;
        bool need_soft = false;
        bool can_recover_soft = true;
        bool can_recover_normal = true;
        std::string_view top_reason = "none";
        auto escalate =
            [&](bool crit, bool soft, bool rec_soft, bool rec_norm, std::string_view label)
        {
            if (crit)
            {
                if (!need_crit)
                    top_reason = label;
                need_crit = true;
            }
            else if (soft)
            {
                if (!need_crit && !need_soft)
                    top_reason = label;
                need_soft = true;
            }
            if (!rec_soft)
                can_recover_soft = false;
            if (!rec_norm)
                can_recover_normal = false;
        };

        if (thresholds.max_time_wait_ > 0U)
        {
            const auto limit = thresholds.max_time_wait_;
            const auto soft = limit * 4U / 5U;
            const auto rec = limit * 3U / 5U;
            const auto tw = snapshot.time_wait_count_;
            escalate(tw >= limit, tw >= soft, tw <= soft, tw <= rec, "TIME_WAIT");
        }

        const std::uint64_t nonpaged_limit = thresholds.max_nonpaged_mib_ > 0U
                                                 ? thresholds.max_nonpaged_mib_ * 1024U * 1024U
                                                 : snapshot.nonpaged_limit_bytes_;
        if (nonpaged_limit > 0U && snapshot.nonpaged_used_bytes_ > 0U)
        {
            const auto used = snapshot.nonpaged_used_bytes_;
            const auto crit = nonpaged_limit * 90U / 100U;
            const auto soft = nonpaged_limit * 82U / 100U;
            const auto rec = nonpaged_limit * 75U / 100U;
            escalate(used >= crit, used >= soft, used <= soft, used <= rec, "NonPagedPool");
        }

        if (snapshot.tcp_mem_high_bytes_ > 0U)
        {
            const auto used = snapshot.tcp_mem_used_bytes_;
            const auto high = snapshot.tcp_mem_high_bytes_;
            const auto crit = high * 90U / 100U;
            const auto soft = high * 75U / 100U;
            const auto rec = high * 65U / 100U;
            escalate(used >= crit, used >= soft, used <= soft, used <= rec, "TcpMem");
        }

        constexpr auto kFailWindow = std::chrono::seconds{10};
        while (!fail_samples_.empty() && now - fail_samples_.front().at_ > kFailWindow)
            fail_samples_.pop_front();
        if (!has_prev_fails_)
        {
            has_prev_fails_ = true;
            prev_attempt_fails_ = snapshot.tcp_attempt_fails_;
        }
        else
        {
            const auto delta = snapshot.tcp_attempt_fails_ >= prev_attempt_fails_
                                   ? (snapshot.tcp_attempt_fails_ - prev_attempt_fails_)
                                   : 0U;
            prev_attempt_fails_ = snapshot.tcp_attempt_fails_;
            if (delta > 0U)
            {
                if (fail_samples_.size() >= 32U)
                    fail_samples_.pop_front();
                fail_samples_.push_back(FailSample{.at_ = now, .delta_ = delta});
            }
        }
        if (thresholds.max_tcp_fail_rate_ > 0U)
        {
            std::uint64_t fail_sum = 0U;
            for (const auto& sample : fail_samples_)
                fail_sum += sample.delta_;
            const auto limit = thresholds.max_tcp_fail_rate_;
            const auto soft = std::max<std::uint64_t>(1U, limit / 2U);
            const auto rec = limit / 4U;
            escalate(fail_sum >= limit, fail_sum >= soft, fail_sum <= soft, fail_sum <= rec,
                     "TcpFailDelta");
        }

        if (thresholds.min_avail_mem_mib_ > 0U && snapshot.avail_phys_bytes_ > 0U)
        {
            const auto floor = thresholds.min_avail_mem_mib_ * 1024U * 1024U;
            const auto soft = floor * 125U / 100U;
            const auto rec = floor * 150U / 100U;
            const auto avail = snapshot.avail_phys_bytes_;
            escalate(avail <= floor, avail <= soft, avail >= soft, avail >= rec, "AvailMem");
        }

        if (need_crit)
        {
            state_ = SeedPressure::critical;
            reason_ = top_reason;
        }
        else if (need_soft)
        {
            if (state_ != SeedPressure::critical || can_recover_soft)
            {
                state_ = SeedPressure::soft;
                reason_ = top_reason;
            }
        }
        else if (state_ == SeedPressure::critical)
        {
            if (can_recover_normal)
            {
                state_ = SeedPressure::normal;
                reason_ = "none";
            }
            else if (can_recover_soft)
            {
                state_ = SeedPressure::soft;
            }
        }
        else if (state_ == SeedPressure::soft && can_recover_normal)
        {
            state_ = SeedPressure::normal;
            reason_ = "none";
        }
        return state(now) != prev_effective;
    }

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
        if (bytes_ + size > 128U * 1024 * 1024)
            return false;
        bytes_ += size;
        return true;
    }

    void UploadBudget::releasePiece(std::size_t size) noexcept
    {
        assert(bytes_ >= size);
        bytes_ -= size;
    }

    auto UploadBudget::tryAcquireUnchoke() noexcept -> bool
    {
        if (max_global_unchoked_ > 0 && active_unchoked_ >= max_global_unchoked_)
            return false;
        ++active_unchoked_;
        return true;
    }

    void UploadBudget::releaseUnchoke() noexcept
    {
        if (active_unchoked_ > 0)
            --active_unchoked_;
    }

    auto UploadBudget::adaptiveSendWatermark(std::uint64_t rate_bps,
                                             std::chrono::milliseconds rtt) noexcept -> std::size_t
    {
        constexpr std::size_t min_bytes = 64U * 1024U;
        constexpr std::size_t max_bytes = 2U * 1024U * 1024U;
        if (!rate_bps || rtt.count() <= 0)
            return min_bytes;
        const double bdp =
            static_cast<double>(rate_bps) * (static_cast<double>(rtt.count()) / 1000.0) * 1.5;
        if (bdp <= static_cast<double>(min_bytes))
            return min_bytes;
        if (bdp >= static_cast<double>(max_bytes))
            return max_bytes;
        return static_cast<std::size_t>(bdp);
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
            UploadBudget* uploads_{};
            tcp::acceptor v4_{co::this_thread::get_executor()},
                v6_{co::this_thread::get_executor()};
            std::unique_ptr<net::UtpContext> utp_;
            net::SamClient* sam_{};
            const IpFilter* ip_filter_{};
            std::optional<co::promise<void>> accept4_, accept6_, accept_utp_, accept_sam_;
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
                if (sam_)
                    sam_->close();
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
                if (closing_ ||
                    (ip_filter_ && remote != tcp::endpoint{} &&
                     ip_filter_->isBlocked(remote.address())) ||
                    std::ranges::none_of(routes_, [](const auto& entry)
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
                while (!closing_)
                {
                    bool nobufs_backoff = false;
                    try
                    {
                        net::CobaltTcpSocket socket(co::this_thread::get_executor());
                        tcp::endpoint remote;
                        co_await listener.async_accept(socket, remote, co::use_op);
                        boost::system::error_code ignored;
                        socket.set_option(tcp::no_delay(true), ignored);
                        socket.set_option(asio::socket_base::send_buffer_size(1024 * 1024),
                                          ignored);
                        net::applySocketRecvBufferSize(socket, recv_buffer_size_);
                        co_await dispatchAccepted(net::wrapTcpSocket(std::move(socket)), remote);
                    }
                    catch (const boost::system::system_error& ex)
                    {
                        if (ex.code() == asio::error::no_buffer_space && !closing_)
                        {
                            if (uploads_)
                                uploads_->notifyNoBufs(std::chrono::steady_clock::now());
                            nobufs_backoff = true;
                        }
                        else
                        {
                            fail(std::current_exception());
                            break;
                        }
                    }
                    catch (...)
                    {
                        fail(std::current_exception());
                        break;
                    }
                    if (nobufs_backoff)
                    {
                        asio::steady_timer backoff(co::this_thread::get_executor());
                        backoff.expires_after(std::chrono::milliseconds(250));
                        static_cast<void>(co_await co::as_tuple(backoff.async_wait(co::use_op)));
                    }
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
            state->uploads_ = &uploads_;
            state->ip_filter_ = ip_filter_;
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
        if (state->accept_sam_)
            co_await *state->accept_sam_;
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

    auto SeedListener::hasSamAcceptor() const noexcept -> bool
    {
        return impl_ && impl_->accept_sam_.has_value();
    }

    void SeedListener::setIpFilter(const IpFilter* filter) noexcept
    {
        ip_filter_ = filter;
        if (impl_)
            impl_->ip_filter_ = filter;
    }

    void SeedListener::attachSamAcceptor(net::SamClient& sam)
    {
        if (!impl_ || impl_->closing_ || impl_->accept_sam_)
            return;
        auto* state = impl_.get();
        state->sam_ = &sam;
        auto loop = [state, &sam]() -> co::promise<void>
        {
            while (!state->closing_)
            {
                bool error_backoff = false;
                try
                {
                    auto accepted = co_await sam.asyncAcceptStream();
                    if (state->closing_)
                    {
                        accepted.stream_.close();
                        break;
                    }
                    co_await state->dispatchAccepted(std::move(accepted.stream_), {});
                }
                catch (...)
                {
                    if (state->closing_)
                        break;
                    error_backoff = true;
                }
                if (error_backoff)
                {
                    asio::steady_timer backoff(co::this_thread::get_executor());
                    backoff.expires_after(std::chrono::milliseconds(250));
                    static_cast<void>(co_await co::as_tuple(backoff.async_wait(co::use_op)));
                }
            }
        };
        state->accept_sam_.emplace(loop());
    }
} // namespace aria2_next::bt::native
