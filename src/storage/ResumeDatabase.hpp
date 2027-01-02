#pragma once

#include "core/BlockingPool.hpp"
#include "segment/ByteRangeSet.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::storage
{
    enum class PersistedTaskState : std::uint8_t
    {
        active = 0,
        waiting = 1,
        paused = 2,
        seeding = 3,
        error = 4,
    };

    struct ResumeFileEntry
    {
            std::uint32_t file_index_ = 0U;
            std::string rel_path_;
            std::string abs_path_;
            std::uint64_t offset_ = 0ULL;
            std::uint64_t length_ = 0ULL;
            bool selected_ = true;
            bool allocated_ = false;
            std::int64_t mtime_ns_ = 0LL;
            std::string hash_alg_;
            std::vector<std::byte> hash_digest_;
    };

    struct ResumeSourceEntry
    {
            std::string uri_;
            std::string etag_;
            std::string last_modified_;
    };

    struct ProtocolExtensionBlob
    {
            std::string proto_ns_;
            std::uint32_t ext_version_ = 1U;
            std::vector<std::byte> payload_blob_;
            std::string payload_json_;
    };

    struct AltSvcCacheEntry
    {
            std::string origin_key_;
            std::uint16_t h3_port_ = 443U;
            std::int64_t expires_at_unix_ = 0LL;
    };

    struct ResumeRecord
    {
            std::int64_t task_id_ = 0LL;
            std::string gid_;
            std::string protocol_;
            PersistedTaskState state_ = PersistedTaskState::active;
            std::string base_dir_;
            std::string primary_path_;
            std::uint64_t total_length_ = 0ULL;
            std::uint64_t downloaded_bytes_ = 0ULL;
            std::uint64_t uploaded_bytes_ = 0ULL;
            std::int64_t seed_seconds_ = 0LL;
            std::uint32_t piece_length_ = 0U;
            std::string piece_hash_alg_;
            std::vector<std::byte> piece_bitfield_;
            std::string whole_hash_alg_;
            std::vector<std::byte> whole_hash_;
            segment::ByteRangeSet completed_ranges_;
            std::vector<ResumeFileEntry> files_;
            std::vector<ResumeSourceEntry> sources_;
            std::unordered_map<std::string, std::string> options_;
            std::vector<ProtocolExtensionBlob> proto_extensions_;
    };

    class ResumeDatabase
    {
        public:
            explicit ResumeDatabase(core::BlockingPool& pool);
            ~ResumeDatabase();

            ResumeDatabase(const ResumeDatabase&) = delete;
            auto operator=(const ResumeDatabase&) -> ResumeDatabase& = delete;

            auto asyncOpen(std::string db_path) -> boost::cobalt::promise<void>;
            auto asyncClose() -> boost::cobalt::promise<void>;

            [[nodiscard]] auto asyncFindByPrimaryPath(std::string normalized_path)
                -> boost::cobalt::promise<std::optional<ResumeRecord>>;
            [[nodiscard]] auto asyncFindByGid(std::string gid)
                -> boost::cobalt::promise<std::optional<ResumeRecord>>;

            auto asyncUpsertTask(ResumeRecord record) -> boost::cobalt::promise<std::int64_t>;
            auto asyncMarkActive(std::int64_t task_id) -> boost::cobalt::promise<void>;
            auto asyncUpdateProgress(std::int64_t task_id, std::uint64_t downloaded_bytes,
                                     std::uint64_t uploaded_bytes,
                                     segment::ByteRangeSet completed_ranges)
                -> boost::cobalt::promise<void>;
            auto asyncReplaceSources(std::int64_t task_id, std::vector<std::string> uris)
                -> boost::cobalt::promise<void>;
            auto asyncReplaceValidatedSources(const ResumeRecord& expected,
                                              const std::vector<ResumeSourceEntry>& sources,
                                              ProtocolExtensionBlob guard)
                -> boost::cobalt::promise<void>;
            auto asyncRelocateTask(
                std::int64_t task_id, std::string new_base_dir, std::string new_primary_path,
                std::vector<std::pair<std::uint32_t, std::pair<std::string, std::string>>>
                    updated_files) -> boost::cobalt::promise<void>;
            auto asyncDeleteTask(std::int64_t task_id) -> boost::cobalt::promise<void>;

            [[nodiscard]] auto asyncLoadAltSvcCache()
                -> boost::cobalt::promise<std::vector<AltSvcCacheEntry>>;
            auto asyncSaveAltSvcCache(std::vector<AltSvcCacheEntry> upserts,
                                      std::vector<std::string> deletes)
                -> boost::cobalt::promise<void>;

        private:
            struct Impl;
            std::shared_ptr<Impl> impl_;
    };
} // namespace aria2_next::storage
