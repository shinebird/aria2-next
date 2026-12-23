#pragma once

#include "protocol/bt/native/PeerProtocol.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace aria2_next::bt::native
{
    enum class V2Mode
    {
        direct,
        offer_upgrade
    };

    // A connection may upgrade only when both identities came from the same metainfo.
    struct V2Identity
    {
            V2Hash hash_;
            std::optional<InfoHash> v1_;

            [[nodiscard]] auto prefix() const -> InfoHash;
            [[nodiscard]] auto initiate(const PeerId& local, V2Mode mode) const -> Handshake;
            [[nodiscard]] auto accept(const PeerId& local, const Handshake& remote,
                                      bool allowUpgrade) const -> Handshake;
            [[nodiscard]] auto confirm(const PeerId& local, V2Mode mode,
                                       const Handshake& reply) const -> bool;
    };

    // A trusted file root, or a known piece hash at this position in the file tree.
    struct HashAnchor
    {
            V2Hash hash_;
            std::uint32_t layer_, index_;
    };

    inline constexpr std::uint32_t max_hash_request = 512;
    inline constexpr std::uint32_t max_hash_reply = 1024; // 16 MiB at the leaf layer
    inline constexpr std::uint32_t max_tree_layers = 30;  // 2^20 pieces of 2^10 blocks

    struct HashRequest
    {
            V2Hash root_;
            std::uint32_t base_, index_, count_, proof_layers_;

            bool operator==(const HashRequest&) const = default;
            [[nodiscard]] auto valid() const noexcept -> bool
            {
                if (base_ >= max_tree_layers || proof_layers_ >= max_tree_layers - base_ ||
                    count_ < 2 || count_ > (base_ ? max_hash_request : max_hash_reply) ||
                    !std::has_single_bit(count_))
                    return false;
                const auto width = 1U << (max_tree_layers - base_);
                return count_ <= width && index_ <= width - count_ && index_ % count_ == 0;
            }

            [[nodiscard]] auto targets(const HashAnchor& anchor) const noexcept -> bool
            {
                if (!valid())
                    return false;
                const auto height = std::max(std::bit_width(count_) - 1U, proof_layers_ + 1);
                return anchor.layer_ == base_ + height && anchor.index_ == (index_ >> height);
            }

            // Includes the siblings above the requested subtree.
            [[nodiscard]] auto responseCount() const -> std::uint32_t
            {
                if (!valid())
                    throw ProtocolError("Invalid hash request");
                const auto covered = std::bit_width(count_) - 2U;
                return count_ + (proof_layers_ > covered ? proof_layers_ - covered : 0U);
            }
    };

    inline constexpr std::size_t hash_fields_size = 48;
    using HashHeader = std::array<std::byte, 5 + hash_fields_size>;

    // Requests can be echoed in a reject even if the requested range is unsupported.
    [[nodiscard]] auto decodeHashRequest(const MessageView& message) -> HashRequest;
    [[nodiscard]] auto encodeHashHeader(MessageId id, const HashRequest& request) -> HashHeader;

    // Run on the blocking pool. The input contains exactly the hashes after the 48-byte fields.
    [[nodiscard]] auto verifyHashProof(const HashRequest& request, const HashAnchor& anchor,
                                       std::span<const std::byte> hashes) -> bool;
} // namespace aria2_next::bt::native
