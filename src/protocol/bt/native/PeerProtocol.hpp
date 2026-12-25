#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <variant>

namespace aria2_next::bt::native
{
    using InfoHash = std::array<std::byte, 20>;
    using V2Hash = std::array<std::byte, 32>;
    using PeerId = std::array<std::byte, 20>;
    inline constexpr std::uint32_t block_size = 16 * 1024;
    inline constexpr std::size_t max_extension_bytes = 32 * 1024;
    inline constexpr std::size_t max_bitfield_bytes = 1024 * 1024;

    struct ProtocolError : std::runtime_error
    {
            using std::runtime_error::runtime_error;
    };

    struct Handshake
    {
            std::array<std::byte, 8> reserved_{};
            InfoHash info_hash_{};
            PeerId peer_id_{};

            [[nodiscard]] auto supportsExtensions() const noexcept -> bool
            {
                return (reserved_[5] & std::byte{0x10}) != std::byte{};
            }
            [[nodiscard]] auto offersV2() const noexcept -> bool
            {
                return (reserved_[7] & std::byte{0x10}) != std::byte{};
            }
            [[nodiscard]] auto supportsFast() const noexcept -> bool
            {
                return (reserved_[7] & std::byte{0x04}) != std::byte{};
            }
            void offerV2() noexcept { reserved_[7] |= std::byte{0x10}; }
            void enableFast() noexcept { reserved_[7] |= std::byte{0x04}; }
            void enableExtensions() noexcept { reserved_[5] |= std::byte{0x10}; }
    };

    struct BlockRequest
    {
            std::uint32_t piece_{};
            std::uint32_t offset_{};
            std::uint32_t length_{};

            bool operator==(const BlockRequest&) const = default;
    };

    enum class MessageId : std::uint8_t
    {
        choke = 0,
        unchoke = 1,
        interested = 2,
        not_interested = 3,
        have = 4,
        bitfield = 5,
        request = 6,
        piece = 7,
        cancel = 8,
        suggest_piece = 13,
        have_all = 14,
        have_none = 15,
        reject = 16,
        allowed_fast = 17,
        extended = 20,
        hash_request = 21,
        hashes = 22,
        hash_reject = 23
    };

    struct ExtensionView
    {
            std::uint8_t id_{};
            std::span<const std::byte> body_;
    };

    struct MessageView
    {
            std::optional<MessageId> id_;
            std::span<const std::byte> payload_;

            [[nodiscard]] auto keepAlive() const noexcept -> bool { return !id_; }
            [[nodiscard]] auto extension() const -> ExtensionView;
            [[nodiscard]] auto haveIndex() const -> std::uint32_t;
            [[nodiscard]] auto request() const -> BlockRequest;
            [[nodiscard]] auto pieceData(BlockRequest expected) const -> std::span<const std::byte>;
    };

    [[nodiscard]] auto validRequest(BlockRequest request, std::uint32_t piece_size) noexcept
        -> bool;
    void validateHandshake(const Handshake& remote, const InfoHash& expected, const PeerId& local);

    using HandshakeBytes = std::array<std::byte, 68>;
    auto encodeHandshake(const Handshake& hello) -> HandshakeBytes;
    auto decodeHandshake(std::span<const std::byte, 68> bytes) -> Handshake;

    // Incomplete input returns the minimum total size needed for the next parsing step.
    auto decodeMessage(std::span<const std::byte> input, bool v2 = false, bool fast = false)
        -> std::variant<std::size_t, MessageView>;
    auto encodeControl(MessageId id) -> std::array<std::byte, 5>;
    auto encodeHave(std::uint32_t piece) -> std::array<std::byte, 9>;
    auto encodePieceIndex(MessageId id, std::uint32_t piece) -> std::array<std::byte, 9>;
    auto encodeBitfieldHeader(std::size_t size) -> std::array<std::byte, 5>;
    auto encodeExtensionHeader(std::uint8_t id, std::size_t size) -> std::array<std::byte, 6>;
    auto encodeRequest(MessageId id, BlockRequest request) -> std::array<std::byte, 17>;
    auto encodePieceHeader(BlockRequest request, std::size_t size) -> std::array<std::byte, 13>;
} // namespace aria2_next::bt::native
