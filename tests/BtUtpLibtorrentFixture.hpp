#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace aria2_next::test_utp
{
    struct TorrentFixtureData
    {
            std::array<std::byte, 20> info_hash_{};
            std::uint64_t length_ = 0U;
            std::uint32_t piece_size_ = 0U;
            std::vector<std::array<std::byte, 20>> piece_hashes_;
            std::vector<std::byte> bencoded_torrent_;
            std::vector<std::byte> payload_;
            std::string file_name_ = "payload.bin";
    };

    class LtPeerNode
    {
        public:
            LtPeerNode(bool enable_tcp, bool enable_utp);
            ~LtPeerNode();

            LtPeerNode(const LtPeerNode&) = delete;
            auto operator=(const LtPeerNode&) -> LtPeerNode& = delete;

            [[nodiscard]] auto listenPort() const noexcept -> std::uint16_t;
            auto addSeed(const TorrentFixtureData& fixture, const std::string& save_dir) -> void;
            auto addDownloader(const TorrentFixtureData& fixture, const std::string& save_dir)
                -> void;
            auto connectPeer(std::uint16_t port) -> void;
            [[nodiscard]] auto isSeed() const -> bool;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };

    [[nodiscard]] auto createTorrentFixture(const std::string& seed_dir, std::size_t size,
                                            std::uint32_t seed) -> TorrentFixtureData;
} // namespace aria2_next::test_utp
