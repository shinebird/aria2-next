#pragma once

#include "net/AnyStream.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    struct CryptoPolicy
    {
            bool require_crypto_{};
            bool force_encryption_{};
            bool prefer_rc4_{};

            [[nodiscard]] constexpr auto enabled() const noexcept -> bool
            {
                return require_crypto_ || force_encryption_ || prefer_rc4_;
            }

            [[nodiscard]] constexpr auto requireRc4() const noexcept -> bool
            {
                return force_encryption_ || prefer_rc4_;
            }
    };

    // Match SHA1("req2" || SKEY) against registered torrent identities (including hybrid aliases).
    // Return the matched info_hash (SKEY) and its policy, or nullopt if unrecognized.
    using MseRouteMatcher =
        std::function<std::optional<std::pair<InfoHash, CryptoPolicy>>(const InfoHash& req2_hash)>;

    [[nodiscard]] auto computeMseReq2(const InfoHash& skey) -> InfoHash;

    // Wrap a stream with optional pre-read bytes prepended (used after plain-handshake sniffing).
    [[nodiscard]] auto wrapPrefixedStream(net::AnyStream stream, std::vector<std::byte> prefix)
        -> net::AnyStream;

    // Outbound MSE/PE initiator handshake. Returns a stream carrying the BitTorrent wire protocol
    // (RC4-encrypted if crypto_select == 0x02, or plaintext with any leftover bytes preserved).
    [[nodiscard]] auto initiateMseHandshake(net::AnyStream stream, const InfoHash& skey,
                                            CryptoPolicy policy)
        -> boost::cobalt::promise<net::AnyStream>;

    // Inbound MSE/PE responder handshake given the first 20 bytes already read from stream.
    // Returns the matched SKEY and wrapped AnyStream ready for PeerWire::readHandshake().
    struct MseInboundResult
    {
            InfoHash info_hash_{};
            net::AnyStream stream_;
            bool encrypted_{};
    };

    [[nodiscard]] auto acceptMseHandshake(net::AnyStream stream,
                                          std::span<const std::byte, 20> first_bytes,
                                          const MseRouteMatcher& matcher)
        -> boost::cobalt::promise<MseInboundResult>;
} // namespace aria2_next::bt::native
