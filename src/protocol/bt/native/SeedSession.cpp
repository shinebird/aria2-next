#include "protocol/bt/native/SeedSession.hpp"

#include "protocol/bt/native/HttpTracker.hpp"
#include "protocol/bt/native/SeedPeer.hpp"

#include <array>
#include <chrono>
#include <exception>
#include <optional>
#include <stdexcept>
#include <utility>

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/v6_only.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>

namespace aria2_next::bt::native
{
    namespace co = boost::cobalt;
    namespace asio = boost::asio;
    using asio::ip::tcp;

    struct SeedSession::Impl
    {
            struct Slot
            {
                    std::optional<SeedPeer> peer_;
                    std::optional<co::promise<void>> task_;
            };

            SeedOptions options_;
            SeedSwarm swarm_;
            std::array<Slot, 4> slots_;
            tcp::acceptor v4_{co::this_thread::get_executor()},
                v6_{co::this_thread::get_executor()};
            asio::steady_timer update_{co::this_thread::get_executor()};
            std::optional<HttpTracker> tracker_;
            std::exception_ptr failure_;
            bool used_{}, stopping_{};

            Impl(const SeedSource& source, SeedOptions options)
                : options_(std::move(options)),
                  swarm_{source, options_, [this](std::exception_ptr e) { stop(e); }}
            {
                if (options_.peer_timeout_.count() <= 0 || options_.tracker_timeout_.count() <= 0)
                    throw std::invalid_argument("Invalid seed timeout");
            }

            void stop(std::exception_ptr failure = {}) noexcept
            {
                if (failure && !failure_)
                    failure_ = failure;
                if (std::exchange(stopping_, true))
                    return;
                boost::system::error_code ignored;
                v4_.close(ignored);
                v6_.close(ignored);
                update_.cancel();
                if (tracker_)
                    tracker_->cancel();
                for (auto& slot : slots_)
                    if (slot.peer_)
                        slot.peer_->stop();
            }

            auto accept(tcp::acceptor& listener) -> co::promise<void>
            {
                try
                {
                    while (!stopping_)
                    {
                        net::CobaltTcpSocket socket(co::this_thread::get_executor());
                        co_await listener.async_accept(socket, co::use_op);
                        if (stopping_)
                            break;
                        for (auto& slot : slots_)
                        {
                            if (slot.task_ && !slot.task_->ready())
                                continue;
                            if (slot.task_)
                                co_await *slot.task_;
                            slot.peer_.emplace(swarm_, std::move(socket));
                            slot.task_.emplace(slot.peer_->run());
                            break;
                        }
                        // An excess connection closes without allocating a wire or piece buffer.
                    }
                }
                catch (...)
                {
                    if (!stopping_)
                        stop(std::current_exception());
                }
            }

            void listen()
            {
                const auto& file = swarm_.source_.payload();
                const auto count = file.piece_hashes_.size();
                swarm_.bits_.assign((count + 7) / 8, std::byte{0xff});
                if (count % 8)
                    swarm_.bits_.back() <<= 8 - count % 8;
                v4_.open(tcp::v4());
                v4_.bind({options_.address_, options_.port_});
                const auto port = v4_.local_endpoint().port();
                if (options_.ipv6_)
                {
                    v6_.open(tcp::v6());
                    v6_.set_option(asio::ip::v6_only(true));
                    v6_.bind({options_.address6_, port});
                    v6_.listen();
                }
                v4_.listen();
                tracker_.emplace(options_.tracker_, file.info_hash_, options_.peer_id_, port);
            }

            auto announce() -> co::promise<void>
            {
                using namespace std::chrono_literals;
                auto reply =
                    co_await tracker_->announce("started", 0, 0, options_.tracker_timeout_);
                while (!stopping_)
                {
                    update_.expires_after(reply.interval_ > 0s ? reply.interval_ : 30min);
                    const auto [ec] = co_await co::as_tuple(update_.async_wait(co::use_op));
                    if (ec || stopping_)
                        break;
                    reply = co_await tracker_->announce("", 0, 0, options_.tracker_timeout_,
                                                        swarm_.uploaded_);
                }
            }

            auto run() -> co::promise<std::uint64_t>
            {
                if (std::exchange(used_, true))
                    throw std::logic_error("Seed session already used");
                co_await swarm_.source_.verify(stopping_);
                if (stopping_)
                    co_return 0;

                std::optional<co::promise<void>> accept4, accept6;
                try
                {
                    listen();
                    accept4.emplace(accept(v4_));
                    if (options_.ipv6_)
                        accept6.emplace(accept(v6_));
                    if (!stopping_)
                        co_await announce();
                }
                catch (...)
                {
                    if (!stopping_)
                        stop(std::current_exception());
                }
                stop();
                if (accept4)
                    co_await *accept4;
                if (accept6)
                    co_await *accept6;
                for (auto& slot : slots_)
                    if (slot.task_)
                        co_await *slot.task_;

                // The final counter includes writes that settled during shutdown.
                if (tracker_)
                {
                    try
                    {
                        co_await tracker_->announce("stopped", 0, 0, options_.tracker_timeout_,
                                                    swarm_.uploaded_);
                    }
                    catch (...)
                    {
                        if (!failure_)
                            throw;
                    }
                }
                if (failure_)
                    std::rethrow_exception(failure_);
                co_return swarm_.uploaded_;
            }
    };

    SeedSession::SeedSession(const SeedSource& source, SeedOptions options)
        : impl_(std::make_unique<Impl>(source, std::move(options)))
    {
    }
    SeedSession::~SeedSession() = default;
    auto SeedSession::run() -> co::promise<std::uint64_t> { return impl_->run(); }
    void SeedSession::cancel() noexcept { impl_->stop(); }
} // namespace aria2_next::bt::native
