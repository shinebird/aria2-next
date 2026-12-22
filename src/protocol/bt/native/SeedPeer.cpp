#include "protocol/bt/native/SeedPeer.hpp"

#include <memory>
#include <span>
#include <utility>

#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::bt::native
{
    namespace co = boost::cobalt;

    SeedPeer::SeedPeer(SeedSwarm& swarm, net::CobaltTcpSocket socket)
        : swarm_(swarm), wire_(net::wrapTcpSocket(std::move(socket))),
          wake_(co::this_thread::get_executor()), timeout_(co::this_thread::get_executor()),
          deadline_(Clock::now() + swarm.options_.peer_timeout_)
    {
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
            wire_.cancel();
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
                receive(co_await wire_.readMessage());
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
        // A single FIFO for all peers. Only the head has a timed wait. Cancelling
        // a request before transmission neither spends tokens nor leaves a debt.
        auto& rate = swarm_.rate_;
        auto& waiters = swarm_.waiters_;
        waiters.push_back(&wake_);
        pacing_ = true;
        while (current_)
        {
            if (waiters.front() == &wake_)
            {
                const auto delay = rate.availableIn(current_->length_);
                if (delay.count() <= 0)
                {
                    (void)rate.reserve(current_->length_);
                    break;
                }
                wake_.expires_after(delay);
            }
            else
                wake_.expires_at(Clock::time_point::max());
            co_await co::as_tuple(wake_.async_wait(co::use_op));
        }
        const bool head = waiters.front() == &wake_;
        std::erase(waiters, &wake_);
        if (head && !waiters.empty())
            waiters.front()->cancel();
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
                co_await wire_.writeControl(unchoked_ ? MessageId::unchoke : MessageId::choke);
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
            if (current_ && !swarm_.rate_.unlimited())
                co_await pace();
            if (!current_)
                continue;
            // A started frame must finish or the connection must close. The buffer
            // belongs to this writer and cannot be recycled by the reader.
            co_await wire_.writePiece(r, {bytes.get() + r.offset_, r.length_});
            swarm_.uploaded_ += r.length_;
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
            validateHandshake(co_await wire_.readHandshake(), hash, id);
            co_await wire_.writeHandshake({{}, hash, id});
            co_await wire_.writeBitfield(swarm_.bits_);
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
