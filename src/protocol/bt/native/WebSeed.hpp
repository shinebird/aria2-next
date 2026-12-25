#pragma once

#include "protocol/bt/native/BtHttpConnection.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    // One BEP 19 source. Paths are original UTF-8 torrent paths including
    // the top-level name, never local output names. Offsets are file-relative.
    class WebSeed
    {
        public:
            WebSeed(std::string_view url, bool multi, BtHttpTls tls = {});
            [[nodiscard]] auto target(std::string_view originalPath) const -> std::string;
            // BEP 17 (httpseeds / Hoffman): ?info_hash=<pct>&piece=<idx>[&ranges=<first>-<last>]
            [[nodiscard]] static auto buildBep17Target(
                std::string_view base_url, std::span<const std::byte, 20> info_hash,
                std::uint32_t piece,
                std::optional<std::pair<std::uint64_t, std::uint64_t>> range = std::nullopt)
                -> std::string;

            // Read consecutive blocks in one GET. Keep the destination alive
            // until completion and discard its contents if the request fails.
            auto read(std::string_view originalPath, std::uint64_t fileSize, std::uint64_t first,
                      std::span<std::byte> out, std::chrono::milliseconds timeout)
                -> boost::cobalt::promise<void>;
            auto readBep17(const InfoHash& info_hash, std::uint32_t piece_size,
                           std::uint64_t global_offset, std::span<std::byte> out,
                           std::chrono::milliseconds timeout) -> boost::cobalt::promise<void>;
            void cancel() noexcept;

        private:
            auto fetch(std::string_view path, std::uint64_t size, std::uint64_t first,
                       std::span<std::byte> out) -> boost::cobalt::promise<bool>;
            auto fetchBep17(const InfoHash& info_hash, std::uint32_t piece, std::uint64_t begin,
                            std::span<std::byte> out) -> boost::cobalt::promise<bool>;
            BtHttpConnection connection_;
            bool multi_;
            std::string last_path_, target_;
    };

    // A transfer owns one connection at a time. URLs are immutable task storage.
    class WebSeedMirrors
    {
        public:
            WebSeedMirrors(std::span<const std::string> urls, bool multi, BtHttpTls tls,
                           std::span<const std::string> http_seeds = {}, InfoHash info_hash = {},
                           std::uint32_t piece_size = 0);
            [[nodiscard]] auto available() const noexcept -> bool
            {
                return !urls_.empty() || !http_seeds_.empty();
            }
            [[nodiscard]] auto isBep17() const noexcept -> bool
            {
                return urls_.empty() && !http_seeds_.empty();
            }
            [[nodiscard]] auto infoHash() const noexcept -> const InfoHash& { return info_hash_; }
            [[nodiscard]] auto pieceSize() const noexcept -> std::uint32_t { return piece_size_; }
            auto current() -> WebSeed&;
            auto advance() noexcept -> bool;
            void retryPiece() noexcept;
            void close() noexcept { active_.reset(); }
            void cancel() noexcept;

        private:
            std::span<const std::string> urls_;
            std::span<const std::string> http_seeds_;
            InfoHash info_hash_{};
            std::uint32_t piece_size_{};
            bool multi_;
            BtHttpTls tls_;
            std::unique_ptr<WebSeed> active_;
    };
} // namespace aria2_next::bt::native
