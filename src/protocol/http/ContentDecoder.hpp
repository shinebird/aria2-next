#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>

namespace aria2_next::protocol::http
{
    enum class ContentEncoding : std::uint8_t
    {
        none,
        gzip,
        deflate,
        br,
        zstd,
    };

    [[nodiscard]] auto parseContentEncoding(std::string_view header_value) -> ContentEncoding;
    [[nodiscard]] auto isCompressedEncoding(ContentEncoding encoding) noexcept -> bool;
    [[nodiscard]] auto supportedAcceptEncoding() noexcept -> std::string_view;

    class ContentDecoder
    {
        public:
            struct FeedResult
            {
                    std::size_t consumed_{};
                    std::size_t produced_{};
            };

            explicit ContentDecoder(ContentEncoding encoding);
            ~ContentDecoder();

            ContentDecoder(const ContentDecoder&) = delete;
            auto operator=(const ContentDecoder&) -> ContentDecoder& = delete;

            auto feedTo(std::span<const std::byte> compressed, std::span<std::byte> out)
                -> FeedResult;
            [[nodiscard]] auto hasPendingOutput() const noexcept -> bool;
            [[nodiscard]] auto finished() const noexcept -> bool;
            [[nodiscard]] auto complete() const noexcept -> bool;
            [[nodiscard]] auto preferredInputBufferSize() const noexcept -> std::size_t;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::protocol::http
