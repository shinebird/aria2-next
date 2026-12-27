#include "protocol/bt/native/PeerWire.hpp"
#include "core/BlockingPool.hpp"

#include <array>
#include <cstring>
#include <stdexcept>
#include <string>
#include <utility>

#include <boost/asio/error.hpp>
#include <boost/endian/conversion.hpp>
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

    PeerWire::PeerWire(net::AnyStream stream) : stream_(std::move(stream)), input_(256 * 1024) {}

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
            if (remote_extensions_)
                throw ProtocolError("Duplicate incoming handshake");
            constexpr auto size = HandshakeBytes{}.size();
            co_await fillInput(size);
            const auto hello = decodeHandshake(std::span(input_).subspan(begin_).first<size>());
            remote_extensions_ = hello.supportsExtensions();
            remote_fast_ = hello.supportsFast();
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
                const auto parsed = decodeMessage(input, isV2(), fastNegotiated());
                if (auto* msg = std::get_if<MessageView>(&parsed))
                {
                    begin_ += msg->keepAlive() ? 4 : 5 + msg->payload_.size();
                    if (msg->id_ == MessageId::extended)
                    {
                        if (!extensionsNegotiated())
                            throw ProtocolError("Unnegotiated extension message");
                        if (!extensions_.receive(msg->extension()))
                            continue;
                    }
                    else if (msg->id_ == MessageId::hashes || msg->id_ == MessageId::hash_reject)
                        co_await checkResponse(*msg);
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

    auto PeerWire::readMessageDirect(const DirectPieceResolver& resolve)
        -> boost::cobalt::promise<DirectPieceResult>
    {
        Operation read(reading_, closed_);
        try
        {
            for (;;)
            {
                const auto input = std::span(input_).subspan(begin_, end_ - begin_);
                if (resolve && input.size() >= 13U)
                {
                    const auto len = boost::endian::load_big_u32(
                        reinterpret_cast<const unsigned char*>(input.data()));
                    if (len > 9U && len <= 9U + block_size &&
                        input[4] == static_cast<std::byte>(MessageId::piece))
                    {
                        const std::size_t frame_size = 4U + len;
                        const auto block_len = static_cast<std::uint32_t>(len - 9U);
                        // Only take the direct-read path when the frame payload is not already
                        // fully buffered inside input_.
                        if (input.size() < frame_size)
                        {
                            const auto piece_idx = boost::endian::load_big_u32(
                                reinterpret_cast<const unsigned char*>(input.data() + 5));
                            const auto offset = boost::endian::load_big_u32(
                                reinterpret_cast<const unsigned char*>(input.data() + 9));
                            const auto dst = resolve(piece_idx, offset, block_len);
                            if (dst.size() == block_len)
                            {
                                // Save the 13-byte header + copy any payload bytes already in
                                // input_, then stream the remaining payload straight into dst.
                                std::memcpy(direct_hdr_.data(), input.data(), 13U);
                                const std::size_t already = input.size() - 13U;
                                if (already > 0U)
                                    std::memcpy(dst.data(), input.data() + 13U, already);
                                begin_ += input.size();
                                if (begin_ == end_)
                                    begin_ = end_ = 0U;
                                std::size_t done = already;
                                while (done < block_len)
                                {
                                    const auto n = co_await stream_.readSome(dst.subspan(done));
                                    if (closed_)
                                        throw boost::system::system_error(
                                            boost::asio::error::operation_aborted);
                                    if (!n)
                                        throw boost::system::system_error(boost::asio::error::eof);
                                    done += n;
                                }
                                MessageView msg;
                                msg.id_ = MessageId::piece;
                                msg.payload_ =
                                    std::span<const std::byte>(direct_hdr_).subspan(5, 8);
                                co_return DirectPieceResult{msg, block_len, true};
                            }
                        }
                    }
                }
                const auto parsed = decodeMessage(input, isV2(), fastNegotiated());
                if (auto* msg = std::get_if<MessageView>(&parsed))
                {
                    begin_ += msg->keepAlive() ? 4 : 5 + msg->payload_.size();
                    if (msg->id_ == MessageId::extended)
                    {
                        if (!extensionsNegotiated())
                            throw ProtocolError("Unnegotiated extension message");
                        if (!extensions_.receive(msg->extension()))
                            continue;
                    }
                    else if (msg->id_ == MessageId::hashes || msg->id_ == MessageId::hash_reject)
                        co_await checkResponse(*msg);
                    co_return DirectPieceResult{*msg, 0U, false};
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
            co_await stream_.writeAll(header, body);
        }
        catch (...)
        {
            close();
            throw;
        }
    }

    auto PeerWire::writeRaw(std::span<const std::byte> frames) -> boost::cobalt::promise<void>
    {
        if (frames.empty())
            co_return;
        co_await writeFrame(frames);
    }

    auto PeerWire::writeVec(std::span<const std::span<const std::byte>> buffers)
        -> boost::cobalt::promise<void>
    {
        if (buffers.empty())
            co_return;
        Operation write(writing_, closed_);
        try
        {
            co_await stream_.writeAllVec(buffers);
        }
        catch (...)
        {
            close();
            throw;
        }
    }

    auto PeerWire::writeHandshake(Handshake hello) -> boost::cobalt::promise<void>
    {
        if (local_extensions_)
            throw ProtocolError("Duplicate outgoing handshake");
        const auto bytes = encodeHandshake(hello);
        co_await writeFrame(bytes);
        local_extensions_ = hello.supportsExtensions();
        local_fast_ = hello.supportsFast();
    }

    auto PeerWire::writeHandshake(const InfoHash& hash, const PeerId& id)
        -> boost::cobalt::promise<void>
    {
        Handshake hello{{}, hash, id};
        if (remote_extensions_.value_or(true))
            hello.enableExtensions();
        if (offer_fast_ && remote_fast_.value_or(true))
            hello.enableFast();
        return writeHandshake(hello);
    }

    auto PeerWire::initiateV2(V2Identity torrent, PeerId local, V2Mode mode)
        -> boost::cobalt::promise<Handshake>
    {
        try
        {
            if (remote_extensions_ || v2_)
                throw ProtocolError("Duplicate peer negotiation");
            co_await writeHandshake(torrent.initiate(local, mode));
            const auto remote = co_await readHandshake();
            if (torrent.confirm(local, mode, remote))
                v2_ = std::make_unique<V2State>();
            co_return remote;
        }
        catch (...)
        {
            close();
            throw;
        }
    }

    auto PeerWire::acceptV2(V2Identity torrent, PeerId local, Handshake remote, bool allowUpgrade)
        -> boost::cobalt::promise<void>
    {
        try
        {
            if (!remote_extensions_ || v2_)
                throw ProtocolError("Missing or duplicate peer handshake");
            const auto reply = torrent.accept(local, remote, allowUpgrade);
            co_await writeHandshake(reply);
            if (reply.info_hash_ == torrent.prefix())
                v2_ = std::make_unique<V2State>();
        }
        catch (...)
        {
            close();
            throw;
        }
    }

    auto PeerWire::v2() -> V2State&
    {
        if (!v2_)
            throw ProtocolError("V2 handshake required");
        return *v2_;
    }

    auto PeerWire::writeHashRequest(HashRequest request, HashAnchor anchor,
                                    core::BlockingPool& pool) -> boost::cobalt::promise<void>
    {
        auto& pending = v2().pending_;
        if (pending || writing_ || !request.targets(anchor))
            throw ProtocolError("Unexpected hash request or proof target");
        const auto header = encodeHashHeader(MessageId::hash_request, request);
        // A reader may receive the reply before the send completion is dispatched.
        pending.emplace(PendingHashes{request, anchor, &pool});
        co_await writeFrame(header);
    }

    auto PeerWire::checkResponse(MessageView response) -> boost::cobalt::promise<void>
    {
        auto& pending = v2().pending_;
        if (!pending || decodeHashRequest(response) != pending->request_)
            throw ProtocolError("Unmatched hash response");
        if (response.id_ == MessageId::hashes)
        {
            // The read guard keeps the borrowed buffer stable until the worker returns.
            const auto hashes = response.payload_.subspan(hash_fields_size);
            bool valid = false;
            co_await pending->pool_->asyncRun(
                [&] { valid = verifyHashProof(pending->request_, pending->anchor_, hashes); });
            if (closed_)
                throw boost::system::system_error(boost::asio::error::operation_aborted);
            if (!valid)
                throw ProtocolError("Invalid v2 hash proof");
        }
        pending.reset();
    }

    auto PeerWire::writeHashes(HashRequest request, std::span<const std::byte> hashes)
        -> boost::cobalt::promise<void>
    {
        v2();
        if (hashes.size() != request.responseCount() * sizeof(V2Hash))
            throw ProtocolError("Incorrect hash reply size");
        const auto header = encodeHashHeader(MessageId::hashes, request);
        co_await writeFrame(header, hashes);
    }

    auto PeerWire::writeHashReject(HashRequest request) -> boost::cobalt::promise<void>
    {
        v2();
        const auto header = encodeHashHeader(MessageId::hash_reject, request);
        co_await writeFrame(header);
    }

    auto PeerWire::writeReject(BlockRequest request) -> boost::cobalt::promise<void>
    {
        v2();
        const auto header = encodeRequest(MessageId::reject, request);
        co_await writeFrame(header);
    }

    auto PeerWire::startExtensions(std::uint8_t metadata_id, std::uint32_t metadata_size,
                                   std::uint8_t pex_id, std::uint16_t listen_port,
                                   std::string_view peer_agent, std::uint8_t holepunch_id,
                                   const boost::asio::ip::address* your_ip,
                                   std::uint8_t donthave_id, std::uint16_t reqq)
        -> boost::cobalt::promise<void>
    {
        if (!extensionsNegotiated())
            throw ProtocolError("Extensions not negotiated");

        if ((pex_id && pex_id == metadata_id) || (holepunch_id && holepunch_id == metadata_id) ||
            (holepunch_id && holepunch_id == pex_id) ||
            (donthave_id && donthave_id == metadata_id) || (donthave_id && donthave_id == pex_id) ||
            (donthave_id && donthave_id == holepunch_id))
            throw ProtocolError("Conflicting local extension IDs");
        if (metadata_size && !metadata_id)
            throw ProtocolError("Metadata size without extension ID");
        // Size belongs to the handshake dictionary, outside the extension map.
        std::string packet(6, '\0');
        packet += "d1:md";
        // An omitted mapping preserves the previous ID. Withdraw it explicitly.
        if (donthave_id || extensions_.local_donthave_)
        {
            packet += "11:lt_donthavei";
            packet += std::to_string(donthave_id);
            packet += 'e';
        }
        if (holepunch_id || extensions_.local_holepunch_)
        {
            packet += "12:ut_holepunchi";
            packet += std::to_string(holepunch_id);
            packet += 'e';
        }
        if (metadata_id || extensions_.local_metadata_)
        {
            packet += "11:ut_metadatai";
            packet += std::to_string(metadata_id);
            packet += 'e';
        }
        if (pex_id || extensions_.local_pex_)
        {
            packet += "6:ut_pexi";
            packet += std::to_string(pex_id);
            packet += 'e';
        }
        packet += 'e';
        if (metadata_size)
        {
            packet += "13:metadata_sizei";
            packet += std::to_string(metadata_size);
            packet += 'e';
        }
        if (pex_id && listen_port)
        {
            packet += "1:pi";
            packet += std::to_string(listen_port);
            packet += 'e';
        }
        if (reqq)
        {
            packet += "4:reqqi";
            packet += std::to_string(reqq);
            packet += 'e';
        }
        if (!peer_agent.empty())
        {
            const auto v = peer_agent.substr(0, 256);
            packet += "1:v";
            packet += std::to_string(v.size());
            packet += ':';
            packet += v;
        }
        if (your_ip && !your_ip->is_unspecified())
        {
            if (your_ip->is_v4())
            {
                const auto octets = your_ip->to_v4().to_bytes();
                packet += "6:yourip4:";
                packet.append(reinterpret_cast<const char*>(octets.data()), octets.size());
            }
            else if (your_ip->is_v6() && your_ip->to_v6().is_v4_mapped())
            {
                const auto v4 =
                    boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, your_ip->to_v6());
                const auto octets = v4.to_bytes();
                packet += "6:yourip4:";
                packet.append(reinterpret_cast<const char*>(octets.data()), octets.size());
            }
            else
            {
                const auto octets = your_ip->to_v6().to_bytes();
                packet += "6:yourip16:";
                packet.append(reinterpret_cast<const char*>(octets.data()), octets.size());
            }
        }
        packet += 'e';
        const auto header = encodeExtensionHeader(0, packet.size() - 6);
        std::memcpy(packet.data(), header.data(), header.size());
        co_await writeFrame(std::as_bytes(std::span(packet)));
        extensions_.local_metadata_ = metadata_id;
        extensions_.local_pex_ = pex_id;
        extensions_.local_holepunch_ = holepunch_id;
        extensions_.local_donthave_ = donthave_id;
        if (!pex_id)
        {
            extensions_.remote_pex_ = 0;
            extensions_.listen_port_ = 0;
        }
        if (!holepunch_id)
        {
            extensions_.remote_holepunch_ = 0;
        }
        if (!donthave_id)
        {
            extensions_.remote_donthave_ = 0;
        }
    }

    auto PeerWire::writeDontHave(std::uint32_t piece) -> boost::cobalt::promise<void>
    {
        if (!extensionsNegotiated() || !extensions_.local_donthave_ ||
            !extensions_.remote_donthave_)
            throw ProtocolError("lt_donthave extension not enabled");
        std::array<std::byte, 4> payload{};
        boost::endian::store_big_u32(reinterpret_cast<unsigned char*>(payload.data()), piece);
        const auto header = encodeExtensionHeader(extensions_.remote_donthave_, payload.size());
        co_await writeFrame(header, payload);
    }

    auto PeerWire::writePex(std::string_view body) -> boost::cobalt::promise<void>
    {
        if (!extensionsNegotiated() || !extensions_.local_pex_ || !extensions_.remote_pex_)
            throw ProtocolError("Peer exchange not enabled");
        const auto header = encodeExtensionHeader(extensions_.remote_pex_, body.size());
        co_await writeFrame(header, std::as_bytes(std::span(body)));
    }

    auto PeerWire::writeHolePunch(std::string_view body) -> boost::cobalt::promise<void>
    {
        if (!extensionsNegotiated() || !extensions_.local_holepunch_ ||
            !extensions_.remote_holepunch_)
            throw ProtocolError("Holepunch extension not enabled");
        const auto header = encodeExtensionHeader(extensions_.remote_holepunch_, body.size());
        co_await writeFrame(header, std::as_bytes(std::span(body)));
    }

    auto PeerWire::writeMetadataMessage(std::span<const std::byte> body,
                                        std::span<const std::byte> block)
        -> boost::cobalt::promise<void>
    {
        if (!extensionsNegotiated() || !extensions_.local_metadata_ ||
            !extensions_.remote_metadata_)
            throw ProtocolError("Metadata exchange not enabled");
        if (block.empty())
        {
            const auto header = encodeExtensionHeader(extensions_.remote_metadata_, body.size());
            co_await writeFrame(header, body);
            co_return;
        }
        // Combine the two small headers. The payload stays in the shared info section.
        if (body.size() > 64 || block.size() > block_size)
            throw ProtocolError("Invalid metadata frame size");
        const auto header =
            encodeExtensionHeader(extensions_.remote_metadata_, body.size() + block.size());
        std::array<std::byte, 6 + 64> prefix;
        std::memcpy(prefix.data(), header.data(), header.size());
        std::memcpy(prefix.data() + header.size(), body.data(), body.size());
        co_await writeFrame(std::span(prefix).first(header.size() + body.size()), block);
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

    auto PeerWire::writePieceIndex(MessageId id, std::uint32_t piece)
        -> boost::cobalt::promise<void>
    {
        const auto header = encodePieceIndex(id, piece);
        co_await writeFrame(header);
    }

    auto PeerWire::writeFastReject(BlockRequest request) -> boost::cobalt::promise<void>
    {
        if (!isV2() && !fastNegotiated())
            throw ProtocolError("Fast extension not negotiated");
        const auto header = encodeRequest(MessageId::reject, request);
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
