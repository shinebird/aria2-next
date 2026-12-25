#include "protocol/bt/native/PeerProtocol.hpp"
#include "protocol/bt/native/V2PeerProtocol.hpp"

#include <algorithm>
#include <limits>
#include <string_view>

namespace aria2_next::bt::native
{
    namespace
    {
        constexpr std::string_view protocol = "BitTorrent protocol";

        auto readWord(const std::byte* p) noexcept -> std::uint32_t
        {
            return (std::to_integer<std::uint32_t>(p[0]) << 24) |
                   (std::to_integer<std::uint32_t>(p[1]) << 16) |
                   (std::to_integer<std::uint32_t>(p[2]) << 8) |
                   std::to_integer<std::uint32_t>(p[3]);
        }

        void writeWord(std::byte* p, std::uint32_t n) noexcept
        {
            p[0] = static_cast<std::byte>(n >> 24);
            p[1] = static_cast<std::byte>(n >> 16);
            p[2] = static_cast<std::byte>(n >> 8);
            p[3] = static_cast<std::byte>(n);
        }

        auto validSize(MessageId id, std::size_t payload) noexcept -> bool
        {
            switch (id)
            {
            case MessageId::choke:
            case MessageId::unchoke:
            case MessageId::interested:
            case MessageId::not_interested:
            case MessageId::have_all:
            case MessageId::have_none:
                return payload == 0;
            case MessageId::extended:
                return payload >= 1 && payload <= 1 + max_extension_bytes;
            case MessageId::have:
            case MessageId::suggest_piece:
            case MessageId::allowed_fast:
                return payload == 4;
            case MessageId::bitfield:
                return payload > 0 && payload <= max_bitfield_bytes;
            case MessageId::request:
            case MessageId::cancel:
            case MessageId::reject:
                return payload == 12;
            case MessageId::hash_request:
            case MessageId::hash_reject:
                return payload == hash_fields_size;
            case MessageId::hashes:
                return payload >= hash_fields_size + 2 * sizeof(V2Hash) &&
                       payload <=
                           hash_fields_size + (max_hash_reply + max_tree_layers) * sizeof(V2Hash) &&
                       (payload - hash_fields_size) % sizeof(V2Hash) == 0;
            case MessageId::piece:
                return payload > 8 && payload <= 8 + block_size;
            }
            return false;
        }

        void checkBlock(BlockRequest request)
        {
            if (!validRequest(request, std::numeric_limits<std::uint32_t>::max()))
                throw ProtocolError("Invalid peer block range");
        }
    } // namespace

    auto validRequest(BlockRequest request, std::uint32_t piece_size) noexcept -> bool
    {
        return request.length_ != 0 && request.length_ <= block_size &&
               request.offset_ <= piece_size && request.length_ <= piece_size - request.offset_;
    }

    void validateHandshake(const Handshake& remote, const InfoHash& expected, const PeerId& local)
    {
        if (remote.info_hash_ != expected)
            throw ProtocolError("Unexpected torrent info hash");
        if (remote.peer_id_ == local)
            throw ProtocolError("Self connection");
    }

    auto encodeHandshake(const Handshake& hello) -> HandshakeBytes
    {
        HandshakeBytes bytes{};
        bytes[0] = static_cast<std::byte>(protocol.size());
        const auto name = std::as_bytes(std::span(protocol));
        std::ranges::copy(name, bytes.begin() + 1);
        std::ranges::copy(hello.reserved_, bytes.begin() + 20);
        std::ranges::copy(hello.info_hash_, bytes.begin() + 28);
        std::ranges::copy(hello.peer_id_, bytes.begin() + 48);
        return bytes;
    }

    auto decodeHandshake(std::span<const std::byte, 68> bytes) -> Handshake
    {
        if (bytes[0] != static_cast<std::byte>(protocol.size()) ||
            !std::ranges::equal(bytes.subspan<1, 19>(), std::as_bytes(std::span(protocol))))
            throw ProtocolError("Invalid BitTorrent handshake");

        Handshake hello;
        std::ranges::copy(bytes.subspan<20, 8>(), hello.reserved_.begin());
        std::ranges::copy(bytes.subspan<28, 20>(), hello.info_hash_.begin());
        std::ranges::copy(bytes.subspan<48, 20>(), hello.peer_id_.begin());
        return hello;
    }

    auto MessageView::extension() const -> ExtensionView
    {
        if (id_ != MessageId::extended || payload_.empty())
            throw ProtocolError("Expected extended message");
        return {std::to_integer<std::uint8_t>(payload_.front()), payload_.subspan(1)};
    }

    auto MessageView::haveIndex() const -> std::uint32_t
    {
        if (id_ != MessageId::have && id_ != MessageId::suggest_piece &&
            id_ != MessageId::allowed_fast)
            throw ProtocolError("Expected piece index message");
        if (payload_.size() != 4)
            throw ProtocolError("Expected 4-byte piece index payload");
        return readWord(payload_.data());
    }

    auto MessageView::request() const -> BlockRequest
    {
        if ((id_ != MessageId::request && id_ != MessageId::cancel && id_ != MessageId::reject) ||
            payload_.size() != 12)
            throw ProtocolError("Expected block request, cancellation or rejection");
        const auto* p = payload_.data();
        const BlockRequest block{readWord(p), readWord(p + 4), readWord(p + 8)};
        checkBlock(block);
        return block;
    }

    auto MessageView::pieceData(BlockRequest expected) const -> std::span<const std::byte>
    {
        checkBlock(expected);
        if (id_ != MessageId::piece || payload_.size() != 8 + expected.length_ ||
            readWord(payload_.data()) != expected.piece_ ||
            readWord(payload_.data() + 4) != expected.offset_)
            throw ProtocolError("Piece does not match request");
        return payload_.subspan(8);
    }

    auto decodeMessage(std::span<const std::byte> input, bool v2, bool fast)
        -> std::variant<std::size_t, MessageView>
    {
        if (input.size() < 4)
            return std::size_t{4};
        const auto length = readWord(input.data());
        if (length == 0)
            return MessageView{};
        if (length > 1 + max_bitfield_bytes)
            throw ProtocolError("Peer frame too large");
        if (input.size() < 5)
            return std::size_t{5};

        // Check the message type before growing a receive buffer for its payload.
        const auto id = static_cast<MessageId>(input[4]);
        if (!v2 && (id == MessageId::hash_request || id == MessageId::hashes ||
                    id == MessageId::hash_reject))
            throw ProtocolError("Unexpected v2 message");
        if (!v2 && !fast &&
            (id == MessageId::reject || id == MessageId::suggest_piece ||
             id == MessageId::have_all || id == MessageId::have_none ||
             id == MessageId::allowed_fast))
            throw ProtocolError("Unexpected fast extension message");
        if (!validSize(id, length - 1))
            throw ProtocolError("Invalid peer message type or length");
        if (input.size() < 4 + length)
            return std::size_t{4} + length;
        const MessageView message{id, input.subspan(5, length - 1)};
        if (id == MessageId::request || id == MessageId::cancel || id == MessageId::reject)
            (void)message.request();
        return message;
    }

    auto encodeControl(MessageId id) -> std::array<std::byte, 5>
    {
        if (!validSize(id, 0))
            throw ProtocolError("Invalid control message");
        return {std::byte{}, std::byte{}, std::byte{}, std::byte{1}, static_cast<std::byte>(id)};
    }

    auto encodeHave(std::uint32_t piece) -> std::array<std::byte, 9>
    {
        return encodePieceIndex(MessageId::have, piece);
    }

    auto encodePieceIndex(MessageId id, std::uint32_t piece) -> std::array<std::byte, 9>
    {
        if (id != MessageId::have && id != MessageId::suggest_piece &&
            id != MessageId::allowed_fast)
            throw ProtocolError("Invalid piece index message");
        std::array<std::byte, 9> bytes{};
        writeWord(bytes.data(), 5);
        bytes[4] = static_cast<std::byte>(id);
        writeWord(bytes.data() + 5, piece);
        return bytes;
    }

    auto encodeBitfieldHeader(std::size_t size) -> std::array<std::byte, 5>
    {
        if (!validSize(MessageId::bitfield, size))
            throw ProtocolError("Invalid bitfield size");
        std::array<std::byte, 5> bytes{};
        writeWord(bytes.data(), 1 + static_cast<std::uint32_t>(size));
        bytes[4] = static_cast<std::byte>(MessageId::bitfield);
        return bytes;
    }

    auto encodeExtensionHeader(std::uint8_t id, std::size_t size) -> std::array<std::byte, 6>
    {
        if (size > max_extension_bytes)
            throw ProtocolError("Extension message too large");
        std::array<std::byte, 6> bytes{};
        writeWord(bytes.data(), 2 + static_cast<std::uint32_t>(size));
        bytes[4] = static_cast<std::byte>(MessageId::extended);
        bytes[5] = static_cast<std::byte>(id);
        return bytes;
    }

    auto encodeRequest(MessageId id, BlockRequest request) -> std::array<std::byte, 17>
    {
        if (id != MessageId::request && id != MessageId::cancel && id != MessageId::reject)
            throw ProtocolError("Invalid block operation");
        checkBlock(request);
        std::array<std::byte, 17> bytes{};
        writeWord(bytes.data(), 13);
        bytes[4] = static_cast<std::byte>(id);
        writeWord(bytes.data() + 5, request.piece_);
        writeWord(bytes.data() + 9, request.offset_);
        writeWord(bytes.data() + 13, request.length_);
        return bytes;
    }

    auto encodePieceHeader(BlockRequest request, std::size_t size) -> std::array<std::byte, 13>
    {
        checkBlock(request);
        if (request.length_ != size)
            throw ProtocolError("Incorrect block size");
        std::array<std::byte, 13> bytes{};
        writeWord(bytes.data(), 9 + request.length_);
        bytes[4] = static_cast<std::byte>(MessageId::piece);
        writeWord(bytes.data() + 5, request.piece_);
        writeWord(bytes.data() + 9, request.offset_);
        return bytes;
    }
} // namespace aria2_next::bt::native
