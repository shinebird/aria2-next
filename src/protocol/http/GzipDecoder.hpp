#pragma once

#include <cstddef>
#include <memory>
#include <span>
#include <vector>

namespace aria2_next::protocol::http
{
    class GzipDecoder
    {
        public:
            GzipDecoder();
            ~GzipDecoder();

            GzipDecoder(const GzipDecoder&) = delete;
            auto operator=(const GzipDecoder&) -> GzipDecoder& = delete;

            struct FeedResult
            {
                    std::size_t consumed_{};
                    std::size_t produced_{};
            };

            auto feed(std::span<const std::byte> compressed, std::vector<std::byte>& out) -> void;
            auto feedTo(std::span<const std::byte> compressed, std::span<std::byte> out)
                -> FeedResult;
            [[nodiscard]] auto hasPendingOutput() const noexcept -> bool;
            [[nodiscard]] auto finished() const noexcept -> bool;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::protocol::http
