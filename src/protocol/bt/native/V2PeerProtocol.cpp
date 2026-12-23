#include "protocol/bt/native/V2PeerProtocol.hpp"

#include <algorithm>
#include <cstring>

#include <boost/endian/conversion.hpp>

namespace aria2_next::bt::native
{
    auto V2Identity::prefix() const -> InfoHash
    {
        InfoHash result;
        std::copy_n(hash_.begin(), result.size(), result.begin());
        if (v1_ == result)
            throw ProtocolError("Ambiguous hybrid handshake");
        return result;
    }

    auto V2Identity::initiate(const PeerId& local, V2Mode mode) const -> Handshake
    {
        Handshake hello{{}, prefix(), local};
        if (mode == V2Mode::offer_upgrade)
        {
            if (!v1_)
                throw ProtocolError("Missing hybrid v1 identity");
            hello.info_hash_ = *v1_;
            hello.offerV2();
        }
        hello.enableExtensions();
        return hello;
    }

    auto V2Identity::accept(const PeerId& local, const Handshake& remote, bool allowUpgrade) const
        -> Handshake
    {
        Handshake reply{{}, prefix(), local};
        if (remote.info_hash_ == v1_)
        {
            validateHandshake(remote, *v1_, local);
            if (!allowUpgrade || !remote.offersV2())
                reply.info_hash_ = *v1_;
        }
        else
            validateHandshake(remote, reply.info_hash_, local);
        if (remote.supportsExtensions())
            reply.enableExtensions();
        return reply;
    }

    auto V2Identity::confirm(const PeerId& local, V2Mode mode, const Handshake& reply) const -> bool
    {
        const auto v2 = prefix();
        if (mode == V2Mode::offer_upgrade)
        {
            if (!v1_)
                throw ProtocolError("Missing hybrid v1 identity");
            // A v1 reply may also have the capability bit. Only the hash selects the protocol.
            if (reply.info_hash_ == *v1_)
            {
                validateHandshake(reply, *v1_, local);
                return false;
            }
        }
        validateHandshake(reply, v2, local);
        return true;
    }

    auto decodeHashRequest(const MessageView& message) -> HashRequest
    {
        const bool response = message.id_ == MessageId::hashes;
        if ((!response && message.id_ != MessageId::hash_request &&
             message.id_ != MessageId::hash_reject) ||
            message.payload_.size() < hash_fields_size)
            throw ProtocolError("Expected hash message");
        HashRequest request;
        const auto* p = reinterpret_cast<const unsigned char*>(message.payload_.data());
        std::memcpy(request.root_.data(), p, request.root_.size());
        request.base_ = boost::endian::load_big_u32(p + 32);
        request.index_ = boost::endian::load_big_u32(p + 36);
        request.count_ = boost::endian::load_big_u32(p + 40);
        request.proof_layers_ = boost::endian::load_big_u32(p + 44);
        const auto size = response ? request.responseCount() * sizeof(V2Hash) : 0;
        if (message.payload_.size() != hash_fields_size + size)
            throw ProtocolError("Unexpected hash message size");
        return request;
    }

    auto encodeHashHeader(MessageId id, const HashRequest& request) -> HashHeader
    {
        std::uint32_t length = 1 + hash_fields_size;
        if (id == MessageId::hashes)
            length += request.responseCount() * static_cast<std::uint32_t>(sizeof(V2Hash));
        else if (id != MessageId::hash_reject &&
                 (id != MessageId::hash_request || !request.valid() ||
                  request.count_ > max_hash_request))
            throw ProtocolError("Invalid hash operation");
        HashHeader bytes;
        auto* p = reinterpret_cast<unsigned char*>(bytes.data());
        boost::endian::store_big_u32(p, length);
        bytes[4] = static_cast<std::byte>(id);
        std::memcpy(p + 5, request.root_.data(), request.root_.size());
        boost::endian::store_big_u32(p + 37, request.base_);
        boost::endian::store_big_u32(p + 41, request.index_);
        boost::endian::store_big_u32(p + 45, request.count_);
        boost::endian::store_big_u32(p + 49, request.proof_layers_);
        return bytes;
    }
} // namespace aria2_next::bt::native
