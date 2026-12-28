#pragma once

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <span>
#include <vector>

namespace aria2_next::protocol::http
{
    class ByteRingBuffer
    {
        public:
            static constexpr std::size_t kInitialCapacity = 64U * 1024U;

            [[nodiscard]] auto size() const noexcept -> std::size_t { return size_; }

            auto clear() noexcept -> void
            {
                head_ = 0U;
                size_ = 0U;
            }

            auto append(const std::byte* src, std::size_t len) -> void
            {
                if (len == 0U)
                {
                    return;
                }
                ensureCapacity(size_ + len);
                const std::size_t cap = buf_.size();
                const std::size_t mask = cap - 1U;
                const std::size_t tail = (head_ + size_) & mask;
                const std::size_t first = std::min(len, cap - tail);
                std::memcpy(buf_.data() + tail, src, first);
                if (first < len)
                {
                    std::memcpy(
                        buf_.data(),
                        src + first, // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                        len - first);
                }
                size_ += len;
            }

            auto drain(std::span<std::byte> dst) noexcept -> std::size_t
            {
                if (size_ == 0U || dst.empty())
                {
                    return 0U;
                }
                const std::size_t take = std::min(size_, dst.size());
                const std::size_t cap = buf_.size();
                const std::size_t first = std::min(take, cap - head_);
                std::memcpy(dst.data(), buf_.data() + head_, first);
                if (first < take)
                {
                    std::memcpy(dst.data() + first, buf_.data(), take - first);
                }
                head_ = (head_ + take) & (cap - 1U);
                size_ -= take;
                if (size_ == 0U)
                {
                    head_ = 0U;
                }
                return take;
            }

        private:
            auto ensureCapacity(std::size_t needed) -> void
            {
                if (needed <= buf_.size())
                {
                    return;
                }
                std::size_t new_cap = buf_.empty() ? kInitialCapacity : buf_.size();
                while (new_cap < needed)
                {
                    new_cap *= 2U;
                }
                std::vector<std::byte> next(new_cap);
                if (size_ > 0U)
                {
                    const std::size_t cap = buf_.size();
                    const std::size_t first = std::min(size_, cap - head_);
                    std::memcpy(next.data(), buf_.data() + head_, first);
                    if (first < size_)
                    {
                        std::memcpy(next.data() + first, buf_.data(), size_ - first);
                    }
                }
                buf_.swap(next);
                head_ = 0U;
            }

            std::vector<std::byte> buf_;
            std::size_t head_ = 0U;
            std::size_t size_ = 0U;
    };
} // namespace aria2_next::protocol::http
