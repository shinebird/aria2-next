#include "protocol/bt/native/SeedPeer.hpp"

#include <algorithm>
#include <limits>
#include <memory>
#include <span>
#include <utility>

#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::bt::native
{
    namespace co = boost::cobalt;
    namespace asio = boost::asio;

    SeedPeer::SeedPeer(SeedSwarm& swarm, std::unique_ptr<PeerWire> wire, const Handshake& hello,
                       const asio::ip::tcp::endpoint& endpoint)
        : swarm_(swarm), wire_(std::move(wire)), wake_(co::this_thread::get_executor()),
          timeout_(co::this_thread::get_executor()),
          deadline_(Clock::now() + swarm.options_.peer_timeout_)
    {
        stats_.address_ = endpoint.address().to_string();
        stats_.port_ = endpoint.port();
        stats_.incoming_ = stats_.am_choking_ = stats_.peer_choking_ = true;
        constexpr char digits[] = "0123456789abcdef";
        stats_.id_.reserve(40);
        for (auto b : hello.peer_id_)
        {
            const auto n = std::to_integer<unsigned>(b);
            stats_.id_ += digits[n >> 4];
            stats_.id_ += digits[n & 15];
        }
    }

    void SeedPeer::sample(Clock::time_point now)
    {
        if (now <= since_)
            return;
        const auto rate =
            static_cast<double>(sent_) / std::chrono::duration<double>(now - since_).count();
        stats_.up_ = static_cast<int>(std::min<double>(std::numeric_limits<int>::max(), rate));
        sent_ = 0;
        since_ = now;
    }

    void SeedPeer::discard() noexcept
    {
        queue_.clear();
        current_.reset();
        wake_.cancel();
    }

    void SeedPeer::stop() noexcept
    {
        if (!std::exchange(stopped_, true))
        {
            discard();
            wire_->cancel();
            timeout_.cancel();
        }
    }

    auto SeedPeer::watch() -> co::promise<void>
    {
        while (!stopped_)
        {
            timeout_.expires_at(deadline_);
            const auto [ec] = co_await co::as_tuple(timeout_.async_wait(co::use_op));
            if (ec || stopped_)
                break;
            if (pacing_)
                deadline_ = Clock::now() + swarm_.options_.peer_timeout_;
            else if (Clock::now() >= deadline_)
                stop();
        }
    }

    void SeedPeer::receive(MessageView message)
    {
        if (message.keepAlive())
            return;
        switch (*message.id_)
        {
        case MessageId::choke:
        case MessageId::unchoke:
            stats_.peer_choking_ = *message.id_ == MessageId::choke;
            swarm_.changed_();
            break;
        case MessageId::interested:
            if (!std::exchange(interested_, true))
                wake_.cancel();
            break;
        case MessageId::not_interested:
            interested_ = false;
            discard();
            break;
        case MessageId::cancel:
        {
            const auto r = message.request();
            std::erase(queue_, r);
            if (current_ == r)
            {
                current_.reset();
                wake_.cancel();
            }
            break;
        }
        case MessageId::request:
        {
            const auto r = message.request();
            if (!validRequest(r, swarm_.source_.pieceLength(r.piece_)))
                throw ProtocolError("Invalid seed request");
            if (!interested_ || !unchoked_)
                break;
            if (queue_.size() + current_.has_value() >= 64)
                throw ProtocolError("Too many seed requests");
            if (queue_.empty() && !current_)
                wake_.cancel();
            queue_.push_back(r);
            break;
        }
        case MessageId::piece:
            throw ProtocolError("Unexpected piece at seed");
        default:
            // The remote peer's choke and availability only affect downloads.
            break;
        }
    }

    auto SeedPeer::read() -> co::promise<void>
    {
        try
        {
            while (!stopped_)
                receive(co_await wire_->readMessage());
        }
        catch (const ProtocolError&)
        {
        }
        catch (const boost::system::system_error&)
        {
        }
        catch (...)
        {
            swarm_.fail_(std::current_exception());
        }
        stop();
    }

    auto SeedPeer::pace() -> co::promise<void>
    {
        // Only the task head competes for shared tokens. A slow task waits
        // outside the shared FIFO, without borrowing credit for a cancelled frame.
        auto& rate = swarm_.rate_;
        auto& local = swarm_.waiters_;
        auto& budget = *swarm_.budget_;
        auto& global = budget.waiters_;
        local.push_back(&wake_);
        pacing_ = true;
        bool queued = false;
        while (current_)
        {
            wake_.expires_at(Clock::time_point::max());
            if (local.front() == &wake_)
            {
                const auto n = current_->length_;
                const auto delay = rate.availableIn(n);
                if (delay.count() > 0)
                    wake_.expires_after(delay);
                else
                {
                    if (!queued)
                    {
                        global.push_back(&wake_);
                        queued = true;
                    }
                    if (global.front() == &wake_ && !budget.blocked_)
                    {
                        auto wait = budget.rate_.availableIn(n);
                        if (wait.count() <= 0)
                        {
                            (void)rate.reserve(n);
                            (void)budget.rate_.reserve(n);
                            break;
                        }
                        wake_.expires_after(wait);
                    }
                }
            }
            co_await co::as_tuple(wake_.async_wait(co::use_op));
        }
        auto leave = [&](std::deque<asio::steady_timer*>& list)
        {
            const bool first = list.front() == &wake_;
            std::erase(list, &wake_);
            if (first && !list.empty())
                list.front()->cancel();
        };
        if (queued)
            leave(global);
        leave(local);
        pacing_ = false;
        deadline_ = Clock::now() + swarm_.options_.peer_timeout_;
    }

    auto SeedPeer::write() -> co::promise<void>
    {
        const auto& source = swarm_.source_;
        std::unique_ptr<std::byte[]> bytes;
        std::optional<std::uint32_t> cached;
        while (!stopped_)
        {
            if (unchoked_ != interested_)
            {
                unchoked_ = interested_;
                stats_.am_choking_ = !unchoked_;
                swarm_.changed_();
                co_await wire_->writeControl(unchoked_ ? MessageId::unchoke : MessageId::choke);
                continue;
            }
            if (queue_.empty())
            {
                cached.reset();
                wake_.expires_at(Clock::time_point::max());
                co_await co::as_tuple(wake_.async_wait(co::use_op));
                continue;
            }
            const auto r = queue_.front();
            queue_.pop_front();
            current_ = r;
            if (cached != r.piece_)
            {
                if (!bytes)
                    bytes =
                        std::make_unique_for_overwrite<std::byte[]>(source.payload().piece_size_);
                try
                {
                    co_await source.readVerified(r.piece_,
                                                 {bytes.get(), source.pieceLength(r.piece_)});
                }
                catch (...)
                {
                    // No longer a complete seed. Withdraw the entire advertisement.
                    swarm_.fail_(std::current_exception());
                    co_return;
                }
                cached = r.piece_;
            }
            if (current_ && (!swarm_.rate_.unlimited() || !swarm_.budget_->rate_.unlimited() ||
                             swarm_.budget_->blocked_))
                co_await pace();
            if (!current_)
                continue;
            // A started frame must finish or the connection must close. The buffer
            // belongs to this writer and cannot be recycled by the reader.
            co_await wire_->writePiece(r, {bytes.get() + r.offset_, r.length_});
            swarm_.uploaded_ += r.length_;
            sent_ += r.length_;
            if (auto* status = swarm_.options_.status_)
                status->uploaded_ += r.length_;
            if (swarm_.options_.goal_reached_ && swarm_.options_.goal_reached_())
                swarm_.fail_(nullptr);
            current_.reset();
            deadline_ = Clock::now() + swarm_.options_.peer_timeout_;
        }
    }

    auto SeedPeer::run() -> co::promise<void>
    {
        auto watchdog = watch();
        std::optional<co::promise<void>> reader;
        try
        {
            const auto& hash = swarm_.source_.payload().info_hash_;
            const auto& id = swarm_.options_.peer_id_;
            co_await wire_->writeHandshake({{}, hash, id});
            co_await wire_->writeBitfield(swarm_.bits_);
            reader.emplace(read());
            co_await write();
        }
        catch (const ProtocolError&)
        {
        }
        catch (const boost::system::system_error&)
        {
        }
        catch (...)
        {
            swarm_.fail_(std::current_exception());
        }
        stop();
        if (reader)
            co_await *reader;
        co_await watchdog;
    }
} // namespace aria2_next::bt::native
