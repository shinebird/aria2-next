#pragma once

#include "protocol/bt/native/V1Payload.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace aria2_next::bt::native
{
    // MSB first, as on the wire. A saved map is a progress hint only.
    // Every transfer builds a fresh map from verified reads and completed writes.
    class VerifiedPieces
    {
        public:
            explicit VerifiedPieces(const V1Payload& file);
            auto count() const noexcept -> std::uint32_t { return count_; }
            auto bytes() const noexcept -> std::uint64_t { return bytes_; }
            // Virtual-only pieces count towards availability, but cannot sustain a seed job.
            auto hasUploadableData() const noexcept -> bool { return uploadable_; }
            auto prefixBytes() const noexcept -> std::uint64_t;
            auto bitmap() const noexcept -> std::span<const std::byte> { return bits_; }
            auto has(std::uint32_t index) const -> bool;
            // A cross-file piece may contribute to the selection without being
            // reproducible for another peer. Only bitmap() and has() go on the wire.
            auto completedBytes() const noexcept -> std::uint64_t { return completed_; }
            auto completed(std::uint32_t index) const -> bool;
            auto progressMap() const noexcept -> std::span<const std::byte>
            {
                return selection_ ? std::span<const std::byte>(written_) : bitmap();
            }
            // Minimum selected file size needed to cover committed bytes in [begin,end).
            auto requiredSize(std::uint64_t begin, std::uint64_t end) const -> std::uint64_t;
            // Run before announcing any availability, including on a fresh download.
            void verifyPadding(std::span<const InfoHash> hashes);
            void mark(std::uint32_t index);
            auto restore(std::span<const std::byte> bits) -> bool;

        private:
            std::uint64_t length_, bytes_{}, completed_{};
            std::uint32_t size_, count_, prefix_{};
            std::shared_ptr<const FileSelection> selection_;
            std::vector<std::byte> bits_, written_;
            bool uploadable_{};
    };
} // namespace aria2_next::bt::native
