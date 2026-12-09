#define BOOST_TEST_MODULE Aria2NextStorageAndResumeTests

#include "checksum/DigestEngine.hpp"
#include "core/BlockingPool.hpp"
#include "segment/ByteRangeSet.hpp"
#include "storage/DiskAdaptor.hpp"
#include "storage/LegacyAria2ControlReader.hpp"
#include "storage/ResumeDatabase.hpp"
#include "storage/SingleFileDiskAdaptor.hpp"
#include "storage/WriteDiskCache.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/test/unit_test.hpp>

namespace
{
    auto appendU32Be(std::vector<std::byte>& out, std::uint32_t val) -> void
    {
        out.push_back(static_cast<std::byte>((val >> 24U) & 0xFFU));
        out.push_back(static_cast<std::byte>((val >> 16U) & 0xFFU));
        out.push_back(static_cast<std::byte>((val >> 8U) & 0xFFU));
        out.push_back(static_cast<std::byte>(val & 0xFFU));
    }

    auto appendU64Be(std::vector<std::byte>& out, std::uint64_t val) -> void
    {
        appendU32Be(out, static_cast<std::uint32_t>((val >> 32U) & 0xFFFFFFFFULL));
        appendU32Be(out, static_cast<std::uint32_t>(val & 0xFFFFFFFFULL));
    }
} // namespace

BOOST_AUTO_TEST_CASE(byteRangeSetCoalesceAndSerializeTest)
{
    aria2_next::segment::ByteRangeSet set;
    set.add(0, 100);
    set.add(100, 50);
    set.add(300, 100);
    set.add(120, 200);

    BOOST_REQUIRE_EQUAL(set.intervals().size(), 1U);
    BOOST_CHECK_EQUAL(set.intervals()[0].offset_, 0ULL);
    BOOST_CHECK_EQUAL(set.intervals()[0].length_, 400ULL);
    BOOST_CHECK(set.isComplete(400ULL));

    set.subtract(100, 50);
    BOOST_REQUIRE_EQUAL(set.intervals().size(), 2U);
    BOOST_CHECK_EQUAL(set.completedBytes(), 350ULL);

    const auto missing = set.missingRanges(500ULL);
    BOOST_REQUIRE_EQUAL(missing.size(), 2U);
    BOOST_CHECK_EQUAL(missing[0].offset_, 100ULL);
    BOOST_CHECK_EQUAL(missing[0].length_, 50ULL);
    BOOST_CHECK_EQUAL(missing[1].offset_, 400ULL);
    BOOST_CHECK_EQUAL(missing[1].length_, 100ULL);

    const auto packed = set.serializePackedLe();
    const auto restored = aria2_next::segment::ByteRangeSet::deserializePackedLe(packed);
    BOOST_REQUIRE(restored.has_value());
    BOOST_CHECK_EQUAL(restored->completedBytes(), 350ULL);
    BOOST_CHECK_EQUAL(restored->intervals().size(), 2U);
}

BOOST_AUTO_TEST_CASE(legacyAria2ControlFileImportTest)
{
    // Construct a realistic v1 (.aria2) binary control file:
    // total=262144 (256 KiB), piece_len=65536 (64 KiB) => 4 pieces (1 bitfield byte)
    // piece 0 and piece 2 complete => bitfield = 0b10100000 = 0xA0
    // piece 1 in-flight (64 KiB = 4 x 16 KiB chunks): chunks 0 and 1 complete => 0b11000000 = 0xC0
    std::vector<std::byte> raw;
    raw.push_back(std::byte{0x00});
    raw.push_back(std::byte{0x01}); // version 1
    raw.push_back(std::byte{0x00});
    raw.push_back(std::byte{0x00});
    raw.push_back(std::byte{0x00});
    raw.push_back(std::byte{0x00}); // extension (non-BT)
    appendU32Be(raw, 0U);           // infoHashLength
    appendU32Be(raw, 65536U);       // pieceLength
    appendU64Be(raw, 262144ULL);    // totalLength
    appendU64Be(raw, 0ULL);         // uploadLength
    appendU32Be(raw, 1U);           // bitfieldLength
    raw.push_back(std::byte{0xA0}); // pieces 0 & 2 done
    appendU32Be(raw, 1U);           // numInFlightPiece
    appendU32Be(raw, 1U);           // in-flight piece index 1
    appendU32Be(raw, 65536U);       // piece length
    appendU32Be(raw, 1U);           // sub-bitfield length
    raw.push_back(std::byte{0xC0}); // first 32 KiB of piece 1 done

    const auto parsed = aria2_next::storage::parseLegacyAria2ControlBytes(raw);
    BOOST_REQUIRE(parsed.has_value());
    BOOST_CHECK_EQUAL(parsed->format_version_, 1U);
    BOOST_CHECK(!parsed->is_bittorrent_);
    BOOST_CHECK_EQUAL(parsed->total_length_, 262144ULL);
    // Piece 0 (0..64K) + Piece 1 first 32K (64K..96K) coalesce into [0, 96K), plus Piece 2 [128K,
    // 192K)
    BOOST_CHECK_EQUAL(parsed->completed_ranges_.completedBytes(), 163840ULL);
    BOOST_REQUIRE_EQUAL(parsed->completed_ranges_.intervals().size(), 2U);
    BOOST_CHECK_EQUAL(parsed->completed_ranges_.intervals()[0].offset_, 0ULL);
    BOOST_CHECK_EQUAL(parsed->completed_ranges_.intervals()[0].length_, 98304ULL);
    BOOST_CHECK_EQUAL(parsed->completed_ranges_.intervals()[1].offset_, 131072ULL);
    BOOST_CHECK_EQUAL(parsed->completed_ranges_.intervals()[1].length_, 65536ULL);
}

BOOST_AUTO_TEST_CASE(diskCacheDigestAndSqliteResumeDbTest)
{
    auto run_coro = []() -> boost::cobalt::task<void>
    {
        aria2_next::core::BlockingPool pool(2U);
        const auto temp_dir = std::filesystem::temp_directory_path() / "aria2_next_m1_test";
        std::filesystem::remove_all(temp_dir);
        std::filesystem::create_directories(temp_dir);

        const auto payload_file = temp_dir / "sample.bin";
        const auto db_file = temp_dir / "resume.db";

        // 1. Write through WriteDiskCache + SingleFileDiskAdaptor (Proxy v4)
        auto disk = aria2_next::storage::SingleFileDiskAdaptor::makeProxy(payload_file, pool);
        co_await disk->openOrCreate(1024ULL, /*truncate_existing=*/true);
        co_await disk->allocateSpace(aria2_next::storage::FileAllocMode::trunc, 0ULL);

        aria2_next::storage::WriteDiskCache cache(disk, 512U);
        const std::string part_a(256U, 'A');
        const std::string part_b(256U, 'B');
        const std::string part_c(512U, 'C');
        co_await cache.write(0ULL, std::as_bytes(std::span<const char>(part_a)));
        co_await cache.write(256ULL, std::as_bytes(std::span<const char>(part_b)));
        co_await cache.write(512ULL, std::as_bytes(std::span<const char>(part_c)));
        co_await cache.flush();
        co_await disk->flushAndClose();

        BOOST_CHECK(cache.committedRanges().isComplete(1024ULL));

        // 2. Verify streaming SHA-256 and adler32 digests
        auto expected_sha = aria2_next::checksum::DigestEngine::create("sha-256");
        BOOST_REQUIRE(expected_sha.has_value());
        expected_sha->update(std::as_bytes(std::span<const char>(part_a)));
        expected_sha->update(std::as_bytes(std::span<const char>(part_b)));
        expected_sha->update(std::as_bytes(std::span<const char>(part_c)));
        const auto expected_hex = expected_sha->finalizeHex();

        const auto actual_hex = co_await aria2_next::checksum::DigestEngine::asyncHashFileHex(
            pool, payload_file, "sha-256");
        BOOST_CHECK_EQUAL(actual_hex, expected_hex);
        BOOST_CHECK(co_await aria2_next::checksum::DigestEngine::asyncVerifyFile(
            pool, payload_file, "sha-256=" + expected_hex));

        // 3. Persist & reload multi-protocol ResumeRecord in SQLite3 WAL database
        aria2_next::storage::ResumeDatabase db(pool);
        co_await db.asyncOpen(db_file.string());

        aria2_next::storage::ResumeRecord rec;
        rec.gid_ = "0123456789abcdef";
        rec.protocol_ = "http";
        rec.base_dir_ = temp_dir.string();
        rec.primary_path_ = payload_file.string();
        rec.total_length_ = 1024ULL;
        rec.downloaded_bytes_ = 512ULL;
        rec.completed_ranges_.add(0ULL, 512ULL);
        rec.sources_.push_back({
            .uri_ = "https://example.com/sample.bin",
            .etag_ = "\"abc123\"",
            .last_modified_ = "Wed, 09 Dec 2026 10:00:00 GMT",
        });
        rec.proto_extensions_.push_back({
            .proto_ns_ = "future_proto",
            .ext_version_ = 2U,
            .payload_blob_ = {std::byte{0xDE}, std::byte{0xAD}},
            .payload_json_ = R"({"custom":true})",
        });

        const auto task_id = co_await db.asyncUpsertTask(rec);
        BOOST_CHECK_GT(task_id, 0LL);

        aria2_next::segment::ByteRangeSet updated_ranges;
        updated_ranges.add(0ULL, 1024ULL);
        co_await db.asyncUpdateProgress(task_id, 1024ULL, 0ULL, updated_ranges);

        const auto loaded = co_await db.asyncFindByPrimaryPath(payload_file.string());
        BOOST_REQUIRE(loaded.has_value());
        BOOST_CHECK_EQUAL(loaded->gid_, "0123456789abcdef");
        BOOST_CHECK_EQUAL(loaded->completed_ranges_.completedBytes(), 1024ULL);
        BOOST_REQUIRE_EQUAL(loaded->sources_.size(), 1U);
        BOOST_CHECK_EQUAL(loaded->sources_[0].etag_, "\"abc123\"");
        BOOST_REQUIRE_EQUAL(loaded->proto_extensions_.size(), 1U);
        BOOST_CHECK_EQUAL(loaded->proto_extensions_[0].proto_ns_, "future_proto");
        BOOST_CHECK_EQUAL(loaded->proto_extensions_[0].payload_json_, R"({"custom":true})");

        co_await db.asyncDeleteTask(task_id);
        const auto after_del = co_await db.asyncFindByGid("0123456789abcdef");
        BOOST_CHECK(!after_del.has_value());

        co_await db.asyncClose();
        std::filesystem::remove_all(temp_dir);
    };

    boost::cobalt::run(run_coro());
}
