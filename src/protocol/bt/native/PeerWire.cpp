#include "protocol/bt/native/PeerWire.hpp"

#include <cstring>
#include <stdexcept>
#include <utility>

#include <boost/asio/error.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        struct Operation
        {
                explicit Operation(bool& busy, bool closed) : busy_(busy)
                {
                    if (closed)
                        throw boost::system::system_error(boost::asio::error::operation_aborted);
                    if (std::exchange(busy_, true))
                        throw std::logic_error("Overlapping peer operations in the same direction");
                }

                ~Operation() { busy_ = false; }
                bool& busy_;
        };
    } // namespace

    PeerWire::PeerWire(net::AnyStream stream) : stream_(std::move(stream)), input_(64 * 1024) {}

    auto PeerWire::fillInput(std::size_t required) -> boost::cobalt::promise<void>
    {
        // Only compact when the complete frame cannot fit after the consumed prefix.
        if (begin_ == end_)
            begin_ = end_ = 0;
        else if (input_.size() - begin_ < required)
        {
            end_ -= begin_;
            std::memmove(input_.data(), input_.data() + begin_, end_);
            begin_ = 0;
        }
        if (input_.size() < required)
        {
            // Only a validated bitfield can grow the buffer past its initial capacity.
            std::vector<std::byte> larger(required);
            std::memcpy(larger.data(), input_.data(), end_);
            input_.swap(larger);
        }
        while (end_ - begin_ < required)
        {
            const auto n = co_await stream_.readSome(std::span(input_).subspan(end_));
            if (closed_)
                throw boost::system::system_error(boost::asio::error::operation_aborted);
            if (!n)
                throw boost::system::system_error(boost::asio::error::eof);
            end_ += n;
        }
    }

    auto PeerWire::readHandshake() -> boost::cobalt::promise<Handshake>
    {
        Operation read(reading_, closed_);
        try
        {
            constexpr auto size = HandshakeBytes{}.size();
            co_await fillInput(size);
            const auto hello = decodeHandshake(std::span(input_).subspan(begin_).first<size>());
            begin_ += size;
            co_return hello;
        }
        catch (...)
        {
            close();
            throw;
        }
    }

    auto PeerWire::readMessage() -> boost::cobalt::promise<MessageView>
    {
        Operation read(reading_, closed_);
        try
        {
            for (;;)
            {
                const auto input = std::span(input_).subspan(begin_, end_ - begin_);
                const auto parsed = decodeMessage(input);
                if (auto* msg = std::get_if<MessageView>(&parsed))
                {
                    begin_ += msg->keepAlive() ? 4 : 5 + msg->payload_.size();
                    co_return *msg;
                }
                co_await fillInput(std::get<std::size_t>(parsed));
            }
        }
        catch (...)
        {
            close();
            throw;
        }
    }

    auto PeerWire::writeFrame(std::span<const std::byte> header, std::span<const std::byte> body)
        -> boost::cobalt::promise<void>
    {
        Operation write(writing_, closed_);
        try
        {
            co_await stream_.writeAll(header);
            if (!body.empty())
                co_await stream_.writeAll(body);
        }
        catch (...)
        {
            close();
            throw;
        }
    }

    auto PeerWire::writeHandshake(Handshake hello) -> boost::cobalt::promise<void>
    {
        const auto bytes = encodeHandshake(hello);
        co_await writeFrame(bytes);
    }

    auto PeerWire::writeKeepAlive() -> boost::cobalt::promise<void>
    {
        static constexpr std::array<std::byte, 4> ping{};
        return writeFrame(ping);
    }

    auto PeerWire::writeControl(MessageId id) -> boost::cobalt::promise<void>
    {
        const auto header = encodeControl(id);
        co_await writeFrame(header);
    }

    auto PeerWire::writeHave(std::uint32_t piece) -> boost::cobalt::promise<void>
    {
        const auto header = encodeHave(piece);
        co_await writeFrame(header);
    }

    auto PeerWire::writeBitfield(std::span<const std::byte> bits) -> boost::cobalt::promise<void>
    {
        const auto header = encodeBitfieldHeader(bits.size());
        co_await writeFrame(header, bits);
    }

    auto PeerWire::writeRequest(BlockRequest request) -> boost::cobalt::promise<void>
    {
        const auto header = encodeRequest(MessageId::request, request);
        co_await writeFrame(header);
    }

    auto PeerWire::writeCancel(BlockRequest request) -> boost::cobalt::promise<void>
    {
        const auto header = encodeRequest(MessageId::cancel, request);
        co_await writeFrame(header);
    }

    auto PeerWire::writePiece(BlockRequest request, std::span<const std::byte> data)
        -> boost::cobalt::promise<void>
    {
        const auto header = encodePieceHeader(request, data.size());
        co_await writeFrame(header, data);
    }

    void PeerWire::cancel() noexcept
    {
        if (!closed_)
        {
            stream_.cancel();
            close();
        }
    }

    void PeerWire::close() noexcept
    {
        if (!std::exchange(closed_, true))
            stream_.close();
    }
} // namespace aria2_next::bt::native
