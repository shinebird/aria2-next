#pragma once

#include "protocol/bt/native/MultiFileDisk.hpp"
#include "protocol/bt/native/V1Payload.hpp"

#include <cstdint>
#include <filesystem>
#include <span>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    // The caller owns the metadata and has reserved the paths for the entire session.
    // Independent readers never share a file position or a writable buffer.
    class SeedSource
    {
        public:
            SeedSource(const std::filesystem::path& root, std::span<const File> files,
                       const V1Payload& payload, core::BlockingPool& pool);
            auto payload() const noexcept -> const V1Payload& { return payload_; }
            auto pieceLength(std::uint32_t index) const -> std::uint32_t;
            auto verify(const bool& stopping) const -> boost::cobalt::promise<void>;
            auto readVerified(std::uint32_t index, std::span<std::byte> buffer) const
                -> boost::cobalt::promise<void>;

        private:
            FileLayout layout_;
            const V1Payload& payload_;
            core::BlockingPool& pool_;
            std::vector<std::filesystem::path> paths_;
    };
} // namespace aria2_next::bt::native
