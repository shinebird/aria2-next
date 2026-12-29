#pragma once

#include "protocol/bt/native/MultiFileDisk.hpp"
#include "protocol/bt/native/V1Payload.hpp"
#include "protocol/bt/native/V2HashResponder.hpp"

#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <list>
#include <memory>
#include <span>
#include <unordered_map>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    class VerifiedPieces;
    // Blocking worker only. Paths have already been selected and reserved by the task.
    auto openSeedRange(const std::filesystem::path& path, std::uint64_t length,
                       std::uint64_t offset, bool strictSize) -> std::ifstream;
    void readSeedRange(std::ifstream& in, std::span<std::byte> buffer);

    // The caller owns the metadata and has reserved the paths for the entire session.
    // Independent readers never share a file position or a writable buffer.
    class SeedSource
    {
        public:
            SeedSource(const std::filesystem::path& root, std::span<const File> files,
                       const V1Payload& payload, core::BlockingPool& pool);
            ~SeedSource();
            SeedSource(const SeedSource&) = delete;
            auto operator=(const SeedSource&) -> SeedSource& = delete;
            // Build once from reserved file names, before exposing a hybrid seed.
            auto prepareHashes(const std::filesystem::path& root, std::span<const File> files)
                -> boost::cobalt::promise<void>;
            auto hashes() const noexcept -> const V2HashSource* { return hashes_.get(); }
            auto pool() const noexcept -> core::BlockingPool& { return pool_; }
            auto payload() const noexcept -> const V1Payload& { return payload_; }
            auto layout() const noexcept -> const FileLayout& { return layout_; }
            auto fileCount() const noexcept -> std::size_t { return paths_.size(); }
            auto pieceLength(std::uint32_t index) const -> std::uint32_t;
            // Read only complete local ranges. Returns true if an empty member needs creating.
            auto scan(VerifiedPieces& verified, const bool& stopping) const
                -> boost::cobalt::promise<bool>;
            // Trust local files at exact expected size without upfront piece hashing.
            auto assumeComplete(VerifiedPieces& verified, const bool& stopping) const
                -> boost::cobalt::promise<bool>;
            auto verify(const bool& stopping) const -> boost::cobalt::promise<void>;
            // A downloading member can still be growing beyond the requested range.
            auto readVerifiedRange(std::uint32_t index, std::span<std::byte> buffer) const
                -> boost::cobalt::promise<void>;
            auto readVerified(std::uint32_t index, std::span<std::byte> buffer) const
                -> boost::cobalt::promise<void>;
            // Immutable piece buffer allocated without zero-initialization.
            struct PieceBytes
            {
                    std::unique_ptr<std::byte[]> data_;
                    std::size_t size_{};

                    explicit PieceBytes(std::size_t n)
                        : data_(std::make_unique_for_overwrite<std::byte[]>(n)), size_(n)
                    {
                    }

                    [[nodiscard]] auto data() const noexcept -> const std::byte*
                    {
                        return data_.get();
                    }

                    [[nodiscard]] auto size() const noexcept -> std::size_t { return size_; }

                    [[nodiscard]] auto span() const noexcept -> std::span<const std::byte>
                    {
                        return {data_.get(), size_};
                    }
            };
            [[nodiscard]] auto readVerifiedRangeShared(std::uint32_t index) const
                -> boost::cobalt::promise<std::shared_ptr<const PieceBytes>>;
            [[nodiscard]] auto readVerifiedShared(std::uint32_t index) const
                -> boost::cobalt::promise<std::shared_ptr<const PieceBytes>>;
            // Configure shared bounded LRU read cache (0 disables caching).
            void setCacheBudget(std::size_t max_bytes) noexcept;
            // Add public accessor for zero-copy shared cache check.
            [[nodiscard]] auto cacheBudget() const noexcept -> std::size_t { return cache_budget_; }
            [[nodiscard]] auto cacheBytes() const noexcept -> std::size_t { return cache_bytes_; }
            [[nodiscard]] auto cacheHits() const noexcept -> std::uint64_t { return cache_hits_; }
            [[nodiscard]] auto cacheMisses() const noexcept -> std::uint64_t
            {
                return cache_misses_;
            }

        private:
            struct CacheEntry
            {
                    std::uint32_t index_{};
                    std::shared_ptr<const PieceBytes> bytes_;
            };
            struct OpenFileCache;
            auto readPieceRaw(std::uint32_t index, std::span<std::byte> buffer,
                              bool strictSize) const -> boost::cobalt::promise<void>;
            auto readPieceShared(std::uint32_t index, bool strictSize) const
                -> boost::cobalt::promise<std::shared_ptr<const PieceBytes>>;
            auto readPiece(std::uint32_t index, std::span<std::byte> buffer, bool strictSize) const
                -> boost::cobalt::promise<bool>;
            FileLayout layout_;
            const V1Payload& payload_;
            core::BlockingPool& pool_;
            std::vector<std::filesystem::path> paths_;
            std::unique_ptr<V2HashSource> hashes_;
            std::size_t cache_budget_{};
            mutable std::size_t cache_bytes_{};
            mutable std::uint64_t cache_hits_{}, cache_misses_{};
            mutable std::list<CacheEntry> cache_lru_;
            mutable std::unordered_map<std::uint32_t, std::list<CacheEntry>::iterator> cache_map_;
            mutable std::unique_ptr<OpenFileCache> open_files_;
    };
} // namespace aria2_next::bt::native
