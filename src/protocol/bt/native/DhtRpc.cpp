#include "protocol/bt/native/DhtRpc.hpp"

#include "protocol/bt/native/DhtResponder.hpp"

#include <array>
#include <deque>
#include <map>
#include <random>
#include <stdexcept>
#include <utility>

#include <boost/asio/buffer.hpp>
#include <boost/asio/cancel_at.hpp>
#include <boost/asio/ip/v6_only.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/detached.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_coro.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/endian/conversion.hpp>
#include <boost/scope/scope_exit.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace asio = boost::asio;
        namespace co = boost::cobalt;
        using Udp = asio::ip::udp;
        using Clock = std::chrono::steady_clock;

        struct Channel
        {
                NodeId id_;
                std::deque<std::pair<Udp::endpoint, std::string>> replies_;
                Udp::socket socket_{co::this_thread::get_executor()};

                explicit Channel(const DhtNode& local) : id_(local.id_)
                {
                    const auto family = local.endpoint_.protocol();
                    socket_.open(family);
                    if (family == Udp::v6())
                        socket_.set_option(asio::ip::v6_only(true));
                    socket_.bind(local.endpoint_);
                }
        };

        struct Pending
        {
                Udp::endpoint remote_;
                DhtMethod method_;
                std::optional<NodeId> expected_;
                Clock::time_point deadline_;
                asio::steady_timer timer_{co::this_thread::get_executor()};
                std::optional<DhtReply> reply_{};
                bool waiting_{};
        };
    } // namespace

    struct DhtRpc::Impl
    {
            std::optional<Channel> v4_, v6_;
            std::map<std::string, Pending*> pending_;
            std::uint32_t next_{std::random_device{}()};
            asio::steady_timer drained_{co::this_thread::get_executor(), Clock::time_point::max()};
            unsigned workers_{};
            bool closing_{};
            DhtResponder* responder_{};

            auto channel(Udp family) -> Channel&
            {
                auto& c = family == Udp::v4() ? v4_ : v6_;
                if (!c)
                    throw std::invalid_argument("DHT address family not bound");
                return *c;
            }

            void finish() noexcept
            {
                if (!closing_ || workers_ || !pending_.empty())
                    return;
                // Windows needs a valid handle until the last cancel_at completion.
                boost::system::error_code ignored;
                for (auto* c : {&v4_, &v6_})
                    if (*c)
                        (*c)->socket_.close(ignored);
                drained_.cancel();
            }

            void stop() noexcept
            {
                if (closing_)
                    return;
                closing_ = true;
                responder_ = nullptr;
                boost::system::error_code ignored;
                for (auto* c : {&v4_, &v6_})
                    if (*c)
                        (*c)->socket_.cancel(ignored);
                for (auto& [transaction, op] : pending_)
                    if (op->waiting_)
                        op->timer_.cancel();
                finish();
            }

            static auto writeReplies(std::shared_ptr<Impl> state, Channel& channel) -> co::detached
            {
                ++state->workers_;
                const boost::scope::scope_exit done(
                    [&]
                    {
                        channel.replies_.clear();
                        --state->workers_;
                        state->finish();
                    });
                try
                {
                    while (!state->closing_ && !channel.replies_.empty())
                    {
                        const auto& [to, packet] = channel.replies_.front();
                        // UDP replies are best-effort. Never retry a failed send.
                        static_cast<void>(co_await co::as_tuple(
                            channel.socket_.async_send_to(asio::buffer(packet), to, co::use_op)));
                        channel.replies_.pop_front();
                    }
                }
                catch (...)
                {
                    state->stop();
                }
            }

            static void dispatch(const std::shared_ptr<Impl>& state, Channel& channel,
                                 const Udp::endpoint& from, std::string_view packet)
            {
                auto message = decodeDhtPacket(packet);
                if (auto* request = std::get_if<DhtRequest>(&message))
                {
                    if (!state->responder_ || channel.replies_.size() >= 16)
                        return;
                    auto payload = state->responder_->answer(from, *request, Clock::now());
                    if (!payload.empty())
                    {
                        channel.replies_.emplace_back(from, std::move(payload));
                        if (channel.replies_.size() == 1)
                            writeReplies(state, channel);
                    }
                    return;
                }
                auto& reply = std::get<DhtReply>(message);
                auto& pending = state->pending_;
                const auto it = pending.find(reply.transaction_);
                if (it == pending.end())
                    return;
                auto& op = *it->second;
                if (op.reply_ || op.remote_ != from || Clock::now() >= op.deadline_ ||
                    !reply.matches(op.method_) ||
                    (!reply.error_ && op.expected_ && *op.expected_ != reply.id_))
                    return;
                op.reply_.emplace(std::move(reply));
                if (op.waiting_)
                    op.timer_.cancel();
            }

            static auto receive(std::shared_ptr<Impl> state, Channel& channel) -> co::detached
            {
                ++state->workers_;
                const boost::scope::scope_exit done(
                    [&]
                    {
                        --state->workers_;
                        state->finish();
                    });
                // One extra byte distinguishes truncated datagrams on systems without EMSGSIZE.
                std::array<char, max_dht_reply_bytes + 1> packet;
                Udp::endpoint from;
                try
                {
                    while (!state->closing_)
                    {
                        const auto [ec, size] =
                            co_await co::as_tuple(channel.socket_.async_receive_from(
                                asio::buffer(packet), from, co::use_op));
                        if (state->closing_)
                            break;
                        // A late ICMP error on an unconnected UDP socket cannot identify a query.
                        if (ec == asio::error::message_size ||
                            ec == asio::error::connection_reset ||
                            ec == asio::error::connection_refused ||
                            ec == asio::error::host_unreachable ||
                            ec == asio::error::network_unreachable)
                            continue;
                        if (ec)
                        {
                            state->stop();
                            break;
                        }
                        if ((!state->responder_ && state->pending_.empty()) || !size ||
                            size > max_dht_reply_bytes)
                            continue;
                        try
                        {
                            dispatch(state, channel, from, {packet.data(), size});
                        }
                        catch (const ProtocolError&)
                        {
                            // Invalid packets never affect existing transactions.
                        }
                    }
                }
                catch (...)
                {
                    state->stop();
                }
            }
    };

    DhtRpc::DhtRpc(std::initializer_list<DhtNode> local) : DhtRpc(std::span<const DhtNode>(local))
    {
    }

    void DhtRpc::serve(DhtResponder& responder)
    {
        if (impl_->closing_ || impl_->responder_)
            throw std::logic_error("DHT responder already set or stopped");
        impl_->responder_ = &responder;
    }

    DhtRpc::DhtRpc(std::span<const DhtNode> local) : impl_(std::make_shared<Impl>())
    {
        if (local.size() == 0)
            throw std::invalid_argument("Expected a DHT bind address");
        for (const auto& node : local)
        {
            auto& c = node.endpoint_.protocol() == Udp::v4() ? impl_->v4_ : impl_->v6_;
            if (c)
                throw std::invalid_argument("Duplicate DHT address family");
            c.emplace(node);
        }
        try
        {
            for (auto* c : {&impl_->v4_, &impl_->v6_})
                if (*c)
                    Impl::receive(impl_, **c);
        }
        catch (...)
        {
            impl_->stop();
            throw;
        }
    }

    DhtRpc::~DhtRpc() { stop(); }
    void DhtRpc::stop() noexcept { impl_->stop(); }

    auto DhtRpc::localEndpoint(Udp family) const -> Udp::endpoint
    {
        return impl_->channel(family).socket_.local_endpoint();
    }

    auto DhtRpc::localNode(Udp family) const -> std::optional<DhtNode>
    {
        const auto& channel = family == Udp::v4() ? impl_->v4_ : impl_->v6_;
        if (!channel || impl_->closing_)
            return std::nullopt;
        return DhtNode{channel->id_, channel->socket_.local_endpoint()};
    }

    auto DhtRpc::query(Udp::endpoint remote, DhtQuery request, std::chrono::milliseconds timeout,
                       std::optional<NodeId> expected) -> co::promise<DhtReply>
    {
        auto state = impl_;
        if (state->closing_)
            throw boost::system::system_error(asio::error::operation_aborted);
        if (state->pending_.size() >= 32)
            throw std::length_error("DHT query limit reached");
        if (!remote.port() || remote.address().is_unspecified() || remote.address().is_multicast())
            throw std::invalid_argument("Invalid DHT destination");
        if (timeout.count() <= 0)
            throw boost::system::system_error(asio::error::timed_out);

        auto& channel = state->channel(remote.protocol());
        Pending op{remote, request.method_, expected, Clock::now() + timeout};
        std::string tx(4, '\0');
        boost::endian::store_big_u32(reinterpret_cast<unsigned char*>(tx.data()), state->next_++);
        const auto packet = encodeDhtQuery(request, channel.id_, tx, state->responder_ == nullptr);
        // Register before sending. The receive coroutine may finish first.
        const auto [it, inserted] = state->pending_.emplace(tx, &op);
        if (!inserted)
            throw std::logic_error("DHT transaction still pending");
        const boost::scope::scope_exit cleanup(
            [&]
            {
                state->pending_.erase(it);
                state->finish();
            });
        const auto [ec, sent] = co_await co::as_tuple(channel.socket_.async_send_to(
            asio::buffer(packet), remote, asio::cancel_at(op.timer_, op.deadline_, co::use_op)));
        if (state->closing_ || (co_await co::this_coro::cancelled) != asio::cancellation_type::none)
            throw boost::system::system_error(asio::error::operation_aborted);
        if (ec)
            throw boost::system::system_error(
                ec == asio::error::operation_aborted ? asio::error::timed_out : ec);
        if (sent != packet.size())
            throw ProtocolError("Short DHT send");
        if (!op.reply_)
        {
            op.waiting_ = true;
            op.timer_.expires_at(op.deadline_);
            static_cast<void>(co_await co::as_tuple(op.timer_.async_wait(co::use_op)));
        }
        if (state->closing_ || (co_await co::this_coro::cancelled) != asio::cancellation_type::none)
            throw boost::system::system_error(asio::error::operation_aborted);
        if (!op.reply_)
            throw boost::system::system_error(asio::error::timed_out);
        co_return std::move(*op.reply_);
    }

    auto DhtRpc::shutdown() -> co::promise<void>
    {
        auto state = impl_;
        state->stop();
        co_await asio::this_coro::reset_cancellation_state(asio::disable_cancellation{});
        while (state->workers_ || !state->pending_.empty())
            static_cast<void>(co_await co::as_tuple(state->drained_.async_wait(co::use_op)));
    }
} // namespace aria2_next::bt::native
