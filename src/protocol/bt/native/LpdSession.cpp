#include "protocol/bt/native/LpdSession.hpp"

#include <algorithm>
#include <array>
#include <deque>
#include <format>
#include <optional>
#include <random>
#include <stdexcept>
#include <utility>

#include <boost/asio/buffer.hpp>
#include <boost/asio/ip/multicast.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/ip/v6_only.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/detached.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_coro.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/scope/scope_exit.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace asio = boost::asio;
        namespace co = boost::cobalt;
        using namespace std::chrono_literals;
        using Clock = LpdSchedule::Clock;
        using Udp = asio::ip::udp;
        using Peer = asio::ip::tcp::endpoint;

        auto cookie() -> std::string
        {
            std::random_device random;
            return std::format("{:08x}{:08x}", random(), random());
        }

        struct Channel
        {
                LpdInterface local_;
                Udp::endpoint group_;
                Udp::socket input_{co::this_thread::get_executor()};
                Udp::socket output_{co::this_thread::get_executor()};
                asio::steady_timer wake_{co::this_thread::get_executor()};
                LpdSchedule schedule_;

                Channel(LpdInterface local, std::uint16_t port) : local_(local)
                {
                    namespace multicast = asio::ip::multicast;
                    const auto& addr = local.address_;
                    const bool v6 = addr.is_v6();
                    if (addr.is_unspecified() || addr.is_multicast() ||
                        (v6 && (!local.index_ || addr.to_v6().is_v4_mapped())))
                        throw std::invalid_argument("Invalid LPD interface");
                    group_ = {asio::ip::make_address(v6 ? lpd_group6 : lpd_group4), port};
                    const auto family = group_.protocol();
                    input_.open(family);
                    output_.open(family);
                    if (v6)
                    {
                        input_.set_option(asio::ip::v6_only(true));
                        output_.set_option(asio::ip::v6_only(true));
                    }
                    input_.set_option(Udp::socket::reuse_address(true));
                    input_.bind({family, port});
                    output_.bind({addr, 0});
                    if (v6)
                    {
                        input_.set_option(
                            multicast::join_group(group_.address().to_v6(), local.index_));
                        output_.set_option(multicast::outbound_interface(local.index_));
                    }
                    else
                    {
                        input_.set_option(
                            multicast::join_group(group_.address().to_v4(), addr.to_v4()));
                        output_.set_option(multicast::outbound_interface(addr.to_v4()));
                    }
                    output_.set_option(multicast::hops(addr.is_loopback() ? 0 : 1));
                    output_.set_option(multicast::enable_loopback(true));
                }

                void close() noexcept
                {
                    boost::system::error_code ignored;
                    input_.close(ignored);
                    output_.close(ignored);
                    wake_.cancel();
                }
        };

        struct Route
        {
                LpdSession::Receive receive_;
                std::optional<InfoHash> partner_;
                std::deque<std::pair<Peer, Clock::time_point>> recent_;

                auto accept(const Peer& peer, Clock::time_point now) -> bool
                {
                    while (!recent_.empty() && recent_.front().second <= now)
                        recent_.pop_front();
                    if (std::ranges::any_of(recent_,
                                            [&](const auto& item) { return item.first == peer; }))
                        return false;
                    if (recent_.size() == 64)
                        recent_.pop_front();
                    recent_.emplace_back(peer, now + 1min);
                    return true;
                }
        };

        constexpr auto deadline = [](const auto& item) { return item.second.due_; };
    } // namespace

    void LpdSchedule::add(const InfoHash& hash, Clock::time_point now,
                          std::optional<InfoHash> alias)
    {
        due_.try_emplace(hash, now, alias);
    }

    void LpdSchedule::remove(const InfoHash& hash) { due_.erase(hash); }

    auto LpdSchedule::next() const -> Clock::time_point
    {
        if (due_.empty())
            return Clock::time_point::max();
        const auto first = std::ranges::min_element(due_, {}, deadline);
        return std::max(allowed_, first->second.due_);
    }

    auto LpdSchedule::take(Clock::time_point now) -> std::vector<InfoHash>
    {
        std::vector<InfoHash> result;
        // Rotate tasks over five send slots. Even with an IPv6 Host, 24 hashes fit.
        // Leave a pair together for the next slot if only one field remains.
        const auto batch = (due_.size() + 4) / 5;
        for (std::size_t i = 0; i < batch && now >= allowed_; ++i)
        {
            auto it = std::ranges::min_element(due_, {}, deadline);
            auto& entry = it->second;
            if (entry.due_ > now || result.size() + (entry.alias_ ? 2 : 1) > 24)
                break;
            result.push_back(it->first);
            if (entry.alias_)
                result.push_back(*entry.alias_);
            entry.due_ = now + 5min;
        }
        if (!result.empty())
            allowed_ = now + 1min;
        return result;
    }

    struct LpdSession::Impl
    {
            std::optional<Channel> channels_[2];
            std::map<InfoHash, Route> routes_;
            const std::string cookie_ = cookie();
            std::uint16_t port_{};
            asio::steady_timer drained_{co::this_thread::get_executor(), Clock::time_point::max()};
            unsigned workers_{};
            bool closing_{};
            std::exception_ptr failure_;

            void stop() noexcept
            {
                if (std::exchange(closing_, true))
                    return;
                routes_.clear();
                for (auto& c : channels_)
                    if (c)
                        c->close();
            }

            void deliver(const Channel& c, const Udp::endpoint& from, std::string_view bytes)
            {
                const auto addr = from.address();
                if (addr.is_unspecified() || addr.is_multicast() ||
                    addr.is_loopback() != c.local_.address_.is_loopback() ||
                    (addr.is_v4() && addr.to_v4() == asio::ip::address_v4::broadcast()))
                    return;
                const auto message = decodeLpd(bytes, addr.is_v6(), c.group_.port());
                if (!message || message->cookie_ == cookie_ ||
                    (addr == c.local_.address_ && message->port_ == port_))
                    return;
                const Peer peer(addr, message->port_);
                const auto now = Clock::now();
                for (const auto& hash : message->hashes_)
                {
                    auto it = routes_.find(hash);
                    if (it == routes_.end() || !it->second.receive_ ||
                        !it->second.accept(peer, now))
                        continue;
                    // Callbacks may unregister themselves or stop the entire session.
                    auto receive = it->second.receive_;
                    receive(hash, peer);
                }
            }

            auto listen(Channel& c) -> co::promise<void>
            {
                std::array<char, max_lpd_bytes + 1> buffer;
                while (!closing_)
                {
                    Udp::endpoint from;
                    const auto [ec, n] = co_await co::as_tuple(
                        c.input_.async_receive_from(asio::buffer(buffer), from, co::use_op));
                    if (closing_)
                        co_return;
                    if (ec == asio::error::message_size || ec == asio::error::connection_reset)
                        continue;
                    if (ec)
                        throw boost::system::system_error(ec);
                    if (n && n <= max_lpd_bytes)
                        deliver(c, from, {buffer.data(), n});
                }
            }

            auto announce(Channel& c) -> co::promise<void>
            {
                while (!closing_)
                {
                    const auto due = port_ ? c.schedule_.next() : Clock::time_point::max();
                    const auto now = Clock::now();
                    if (now < due)
                    {
                        c.wake_.expires_at(due);
                        const auto [ec] = co_await co::as_tuple(c.wake_.async_wait(co::use_op));
                        if (ec && ec != asio::error::operation_aborted)
                            throw boost::system::system_error(ec);
                        continue;
                    }
                    const auto packet = encodeLpd({port_, c.schedule_.take(now), cookie_},
                                                  c.local_.address_.is_v6(), c.group_.port());
                    const auto [ec, n] = co_await co::as_tuple(
                        c.output_.async_send_to(asio::buffer(packet), c.group_, co::use_op));
                    // An unavailable route must not cause rapid retries.
                    if (!closing_ && ec && !failure_)
                        failure_ = std::make_exception_ptr(boost::system::system_error(ec));
                }
            }

            static auto run(std::shared_ptr<Impl> self, Channel& c, bool sending) -> co::detached
            {
                ++self->workers_;
                const boost::scope::scope_exit finish(
                    [&]
                    {
                        if (!--self->workers_)
                            self->drained_.cancel();
                    });
                try
                {
                    if (sending)
                        co_await self->announce(c);
                    else
                        co_await self->listen(c);
                }
                catch (...)
                {
                    if (!self->closing_ && !self->failure_)
                        self->failure_ = std::current_exception();
                }
            }
    };

    LpdSession::LpdSession(std::initializer_list<LpdInterface> interfaces, std::uint16_t groupPort)
        : impl_(std::make_shared<Impl>())
    {
        if (!groupPort || !interfaces.size())
            throw std::invalid_argument("Missing LPD interface or group port");
        for (const auto& local : interfaces)
        {
            auto& c = impl_->channels_[local.address_.is_v6()];
            if (c)
                throw std::invalid_argument("Duplicate LPD address family");
            c.emplace(local, groupPort);
        }
        try
        {
            for (auto& c : impl_->channels_)
                if (c)
                {
                    Impl::run(impl_, *c, false);
                    Impl::run(impl_, *c, true);
                }
        }
        catch (...)
        {
            impl_->stop();
            throw;
        }
    }

    LpdSession::~LpdSession() { stop(); }

    auto LpdSession::port() const noexcept -> std::uint16_t { return impl_->port_; }

    void LpdSession::setPort(std::uint16_t port)
    {
        if (impl_->closing_ || std::exchange(impl_->port_, port) == port)
            return;
        for (auto& c : impl_->channels_)
            if (c)
                c->wake_.cancel();
    }

    void LpdSession::attach(const InfoHash& hash, std::optional<InfoHash> alias, Receive receive,
                            bool advertise)
    {
        if (impl_->closing_)
            throw std::logic_error("Closed LPD session");
        auto& routes = impl_->routes_;
        const auto [primary, inserted] = routes.try_emplace(hash, std::move(receive));
        if (!inserted)
            throw std::logic_error("Duplicate LPD hash");
        try
        {
            if (alias)
            {
                if (!routes.try_emplace(*alias, primary->second.receive_, hash).second)
                    throw std::logic_error("Duplicate LPD alias");
                // Only link the routes after acquiring both keys. A conflicting
                // alias belongs to another task and must survive rollback.
                primary->second.partner_ = alias;
            }
            if (!advertise)
                return;
            const auto now = Clock::now();
            for (auto& c : impl_->channels_)
                if (c)
                {
                    c->schedule_.add(hash, now, alias);
                    c->wake_.cancel();
                }
        }
        catch (...)
        {
            detach(hash);
            throw;
        }
    }

    void LpdSession::detach(const InfoHash& hash)
    {
        auto& routes = impl_->routes_;
        const auto it = routes.find(hash);
        if (it == routes.end())
            return;
        const auto partner = it->second.partner_;
        routes.erase(it);
        if (partner)
            routes.erase(*partner);
        for (auto& c : impl_->channels_)
            if (c)
            {
                c->schedule_.remove(hash);
                if (partner)
                    c->schedule_.remove(*partner);
                c->wake_.cancel();
            }
    }

    auto LpdSession::error() const -> std::exception_ptr { return impl_->failure_; }

    void LpdSession::stop() noexcept { impl_->stop(); }

    auto LpdSession::shutdown() -> co::promise<void>
    {
        auto state = impl_;
        state->stop();
        co_await asio::this_coro::reset_cancellation_state(asio::disable_cancellation{});
        while (state->workers_)
            static_cast<void>(co_await co::as_tuple(state->drained_.async_wait(co::use_op)));
    }
} // namespace aria2_next::bt::native
