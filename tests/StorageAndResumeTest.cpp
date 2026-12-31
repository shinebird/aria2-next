#define BOOST_TEST_MODULE Aria2NextStorageAndResumeTests

#include "checksum/DigestEngine.hpp"
#include "core/BlockingPool.hpp"
#include "segment/ByteRangeSet.hpp"
#include "storage/DiskAdaptor.hpp"
#include "storage/LegacyAria2ControlReader.hpp"
#include "storage/ResumeDatabase.hpp"
#include "storage/SingleFileDiskAdaptor.hpp"
#include "storage/WriteDiskCache.hpp"
#include "util/AsyncFile.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/scope/scope_exit.hpp>
#include <boost/system/system_error.hpp>
#include <boost/test/unit_test.hpp>
#include <boost/uuid/random_generator.hpp>
#include <boost/uuid/uuid_io.hpp>

#include <proxy/proxy.h>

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

    class FailOnceDisk final : public aria2_next::storage::SingleFileDiskAdaptor
    {
        public:
            using SingleFileDiskAdaptor::SingleFileDiskAdaptor;

            // Proxy dispatch intentionally intercepts the first write on the concrete test type.
            // NOLINTNEXTLINE(bugprone-derived-method-shadowing-base-method)
            auto writeAt(std::uint64_t offset, std::span<const std::byte> data)
                -> boost::cobalt::promise<void>
            {
                if (++attempts_ == 1U)
                {
                    throw std::runtime_error("Simulated disk write failure");
                }
                co_await SingleFileDiskAdaptor::writeAt(offset, data);
            }

            [[nodiscard]] auto attempts() const noexcept -> std::size_t { return attempts_; }

        private:
            std::size_t attempts_ = 0U;
    };

    class YieldingDisk final : public aria2_next::storage::SingleFileDiskAdaptor
    {
        public:
            using SingleFileDiskAdaptor::SingleFileDiskAdaptor;

            // Proxy dispatch uses this test double to keep a write in flight for one turn.
            // NOLINTNEXTLINE(bugprone-derived-method-shadowing-base-method)
            auto writeAt(std::uint64_t /*offset*/, std::span<const std::byte> /*data*/)
                -> boost::cobalt::promise<void>
            {
                ++started_;
                co_await boost::asio::post(boost::cobalt::this_thread::get_executor(),
                                           boost::cobalt::use_op);
                if (fail_next_)
                {
                    fail_next_ = false;
                    throw std::runtime_error("Simulated high-offset write failure");
                }
            }

            [[nodiscard]] auto writes() const noexcept -> std::size_t { return started_; }
            void failNext() noexcept { fail_next_ = true; }

        private:
            std::size_t started_ = 0;
            bool fail_next_ = false;
    };

    auto exerciseCoordinatedWrites(std::filesystem::path path) -> boost::cobalt::task<void>
    {
        using namespace aria2_next;
        constexpr std::size_t block = 1024UZ * 1024UZ;
        constexpr std::size_t cache_size = 16U * block;
        constexpr std::uint64_t high = 64U * block;
        constexpr std::uint64_t next = 128U * block;
        constexpr std::uint64_t last = 192U * block;
        core::BlockingPool pool(1U);
        YieldingDisk file(path, pool);
        pro::proxy<storage::DiskAdaptorFacade> disk = &file;
        storage::WriteDiskCache cache(disk, cache_size);
        cache.enableCoordination(last + block);
        const std::vector<std::byte> bytes(block);
        auto first = cache.write(high, bytes);
        auto cancelled = cache.write(next, bytes);
        auto waiting = cache.write(last, bytes);
        auto low = cache.write(0U, bytes);
        BOOST_CHECK_EQUAL(file.writes(), 2U);
        cancelled.cancel();
        co_await first;
        co_await low;
        bool aborted = false;
        try
        {
            co_await cancelled;
        }
        catch (const boost::system::system_error& error)
        {
            aborted = error.code() == boost::asio::error::operation_aborted;
        }
        BOOST_CHECK(aborted);
        co_await waiting;
        BOOST_CHECK_EQUAL(file.writes(), 3U);
        BOOST_CHECK(!cache.committedRanges().contains(next, block));
        BOOST_CHECK_EQUAL(cache.committedRanges().completedBytes(), 3U * block);
        BOOST_CHECK_EQUAL(cache.flushedVersion(), 3U);

        storage::WriteDiskCache retry(disk, cache_size);
        retry.enableCoordination(last + block);
        file.failNext();
        auto failing = retry.write(high, bytes);
        auto trailing = retry.write(next, bytes);
        bool failed = false;
        try
        {
            co_await failing;
        }
        catch (const std::runtime_error&)
        {
            failed = true;
        }
        BOOST_CHECK(failed);
        co_await trailing;
        BOOST_CHECK(!retry.committedRanges().contains(high, block));
        BOOST_CHECK(retry.committedRanges().contains(next, block));
        co_await retry.write(high, bytes);
        BOOST_CHECK_EQUAL(retry.committedRanges().completedBytes(), 2U * block);
    }

    auto exerciseCache(std::filesystem::path path) -> boost::cobalt::task<void>
    {
        using namespace aria2_next;
        constexpr std::size_t block = 1024UZ * 1024UZ;
        constexpr std::size_t cache_size = 16U * block;
        constexpr std::size_t tail = 13U;
        constexpr std::size_t first_gap = 17U;
        constexpr std::size_t second_gap = 31U;
        constexpr std::size_t pattern_length = 251U;
        core::BlockingPool pool(2U);
        auto disk = storage::SingleFileDiskAdaptor::makeProxy(path, pool);
        storage::WriteDiskCache cache(disk, cache_size);

        std::vector<std::byte> expected((2U * block) + tail);
        std::size_t index = 0U;
        for (auto& value : expected)
        {
            value = static_cast<std::byte>(index++ % pattern_length);
        }
        const auto input = std::span<const std::byte>(expected);
        co_await disk->openOrCreate(input.size(), true);
        // The last segment must remain dirty while the first two blocks are written.
        co_await cache.write(2U * block, input.last(tail));
        co_await cache.write(0U, input.first(block - first_gap));
        auto first = cache.write(block - first_gap, input.subspan(block - first_gap, first_gap));
        co_await cache.write(block, input.subspan(block, block - second_gap));
        co_await first;
        BOOST_CHECK_EQUAL(cache.committedRanges().completedBytes(), block);
        BOOST_CHECK_EQUAL(cache.cachedBytes(), block - second_gap + tail);
        co_await cache.write((2U * block) - second_gap, input.last(second_gap + tail));
        BOOST_CHECK_EQUAL(cache.committedRanges().completedBytes(), 2U * block);
        BOOST_CHECK_EQUAL(cache.cachedBytes(), tail);
        co_await cache.flush();
        BOOST_CHECK(cache.committedRanges().isComplete(input.size()));
        BOOST_CHECK_EQUAL(cache.cachedBytes(), 0U);
        co_await disk->flushAndClose();
        const auto result = co_await util::asyncReadFile(pool, path);
        BOOST_REQUIRE(result.has_value());
        BOOST_CHECK(*result == expected);
    }

    auto exerciseBorrowedBlock(std::filesystem::path path) -> boost::cobalt::task<void>
    {
        using namespace aria2_next;
        constexpr std::size_t block = 8U;
        constexpr std::size_t prefix = 5U;
        core::BlockingPool pool(2U);
        FailOnceDisk file(path, pool);
        pro::proxy<storage::DiskAdaptorFacade> disk = &file;
        storage::WriteDiskCache cache(disk, block);
        std::vector<std::byte> expected(2 * block + 3U);
        for (std::size_t i = 0; i < expected.size(); ++i)
            expected[i] = static_cast<std::byte>(i);
        const auto input = std::span<const std::byte>(expected);
        co_await disk->openOrCreate(input.size(), true);
        storage::WriteDiskCache::Lane lane;
        storage::WriteDiskCache::Lane other;
        BOOST_REQUIRE(lane.borrow(cache, 0U));
        BOOST_CHECK(!other.borrow(cache, block));
        std::ranges::copy(input.first(prefix), lane.writable(prefix).begin());
        co_await lane.commit(0U, prefix);
        auto rest = lane.writable(block);
        BOOST_REQUIRE_EQUAL(rest.size(), block - prefix);
        std::ranges::fill(rest, std::byte{0xff});
        bool failed = false;
        try
        {
            co_await lane.commit(prefix, rest.size());
        }
        catch (const std::runtime_error&)
        {
            failed = true;
        }
        BOOST_REQUIRE(failed);
        lane.release();
        BOOST_CHECK_EQUAL(cache.cachedBytes(), prefix);
        BOOST_CHECK(cache.committedRanges().empty());
        // Only bytes before the failed write's cursor may survive the retry.
        co_await cache.write(prefix, input.subspan(prefix, block - prefix));
        BOOST_CHECK(cache.committedRanges().isComplete(block));
        {
            storage::WriteDiskCache::Lane retry;
            BOOST_REQUIRE(retry.borrow(cache, block));
            std::ranges::copy(input.subspan(block, block), retry.writable(block).begin());
            co_await retry.commit(block, block);
            BOOST_CHECK(cache.committedRanges().isComplete(2 * block));
            std::ranges::copy(input.last(3U), retry.writable(3U).begin());
            co_await retry.commit(2 * block, 3U);
        }
        BOOST_CHECK_EQUAL(cache.cachedBytes(), 3U);
        co_await cache.flush();
        BOOST_CHECK(cache.committedRanges().isComplete(input.size()));
        BOOST_REQUIRE(other.borrow(cache, input.size()));
        other.release();

        // Returning a prefix must preserve any longer dirty extent at the same offset.
        constexpr std::size_t two_slots = 2UZ * 1024UZ * 1024UZ;
        storage::WriteDiskCache overlapping(disk, two_slots);
        BOOST_CHECK_EQUAL(overlapping.flushedVersion(), 0U);
        storage::WriteDiskCache::Lane overwrite;
        BOOST_REQUIRE(overwrite.borrow(overlapping, 0U));
        std::ranges::copy(input.first(prefix), overwrite.writable(prefix).begin());
        co_await overwrite.commit(0U, prefix);
        BOOST_CHECK_EQUAL(overlapping.flushedVersion(), 0U);
        auto dirty = expected;
        std::ranges::fill(std::span(dirty).first(prefix), std::byte{0xff});
        co_await overlapping.write(0U, std::span(dirty).first(block));
        BOOST_CHECK_EQUAL(overlapping.flushedVersion(), 0U);
        BOOST_CHECK_EQUAL(overlapping.cachedBytes(), block + prefix);
        overwrite.release();
        BOOST_CHECK_EQUAL(overlapping.cachedBytes(), block);
        co_await overlapping.flush();
        BOOST_CHECK_EQUAL(overlapping.flushedVersion(), 1U);
        BOOST_CHECK(overlapping.committedRanges().isComplete(block));
        // Re-borrowing two concurrent lanes must reuse pooled buffers without reallocation.
        {
            storage::WriteDiskCache::Lane a;
            storage::WriteDiskCache::Lane b;
            BOOST_REQUIRE(a.borrow(overlapping, 0U));
            BOOST_REQUIRE(b.borrow(overlapping, two_slots));
            auto* ptr_a = a.writable(block).data();
            auto* ptr_b = b.writable(block).data();
            BOOST_REQUIRE(ptr_a != nullptr);
            BOOST_REQUIRE(ptr_b != nullptr);
            BOOST_CHECK(ptr_a != ptr_b);
            a.release();
            b.release();
            BOOST_REQUIRE(a.borrow(overlapping, 0U));
            BOOST_REQUIRE(b.borrow(overlapping, two_slots));
            auto* ptr_a2 = a.writable(block).data();
            auto* ptr_b2 = b.writable(block).data();
            BOOST_CHECK((ptr_a2 == ptr_a && ptr_b2 == ptr_b) ||
                        (ptr_a2 == ptr_b && ptr_b2 == ptr_a));
            a.release();
            b.release();
        }
        co_await disk->flushAndClose();
        const auto result = co_await util::asyncReadFile(pool, path);
        BOOST_REQUIRE(result.has_value());
        BOOST_CHECK(*result == expected);
    }

    auto exerciseRetry(std::filesystem::path path) -> boost::cobalt::task<void>
    {
        using namespace aria2_next;
        core::BlockingPool pool(2U);
        FailOnceDisk file(path, pool);
        pro::proxy<storage::DiskAdaptorFacade> disk = &file;
        constexpr std::size_t block = 16U;
        constexpr std::size_t retry_at = block - 4U;
        constexpr std::size_t tail = 2U * block;
        constexpr std::size_t direct_at = tail + 3U;
        constexpr auto payload = std::byte{0x21};
        constexpr auto retry_value = std::byte{0x44};
        constexpr auto overwrite_value = std::byte{0x55};
        storage::WriteDiskCache cache(disk, block);
        std::vector<std::byte> expected(direct_at + 2U, payload);
        const auto input = std::span<const std::byte>(expected);
        co_await disk->openOrCreate(input.size(), true);
        co_await cache.write(0U, input.first(retry_at));
        bool failed = false;
        try
        {
            co_await cache.write(retry_at, input.subspan(retry_at, block - retry_at));
        }
        catch (const std::runtime_error&)
        {
            failed = true;
        }
        BOOST_REQUIRE(failed);
        BOOST_CHECK(cache.committedRanges().empty());
        BOOST_CHECK_EQUAL(cache.cachedBytes(), block);

        // Retry only the read that failed. Earlier buffered bytes must survive.
        expected.at(retry_at) = retry_value;
        co_await cache.write(retry_at, input.subspan(retry_at, block - retry_at));
        BOOST_CHECK(cache.committedRanges().isComplete(block));
        co_await cache.write(block, input.subspan(block, block));
        // A single-slot cache must evict a disjoint extent without dropping it.
        co_await cache.write(tail + 2U, input.subspan(tail + 2U, 1U));
        co_await cache.write(tail, input.subspan(tail, 2U));
        BOOST_CHECK(cache.committedRanges().contains(tail + 2U, 1U));
        expected.at(tail + 1U) = overwrite_value;
        co_await cache.write(tail + 1U, input.subspan(tail + 1U, 1U));
        BOOST_CHECK_EQUAL(cache.cachedBytes(), 2U);
        co_await cache.flush();

        storage::WriteDiskCache direct(disk, 0U);
        direct.seedCommittedRanges(cache.committedRanges());
        co_await direct.write(direct_at, {});
        co_await direct.write(direct_at, input.last(2U));
        BOOST_CHECK_EQUAL(direct.cachedBytes(), 0U);
        BOOST_CHECK(direct.committedRanges().isComplete(input.size()));
        BOOST_CHECK_EQUAL(file.attempts(), 6U);
        co_await disk->flushAndClose();
        const auto result = co_await util::asyncReadFile(pool, path);
        BOOST_REQUIRE(result.has_value());
        BOOST_CHECK(*result == expected);
    }

    auto exercisePreallocation(std::filesystem::path path) -> boost::cobalt::task<void>
    {
        using namespace aria2_next;
        constexpr std::size_t target = (5UZ * 1024UZ * 1024UZ) + 73UZ;
        constexpr std::size_t prefix = 4097U;
        constexpr auto payload = std::byte{0x57};
        core::BlockingPool pool(2U);
        std::vector<std::byte> expected(prefix, payload);
        auto disk = storage::SingleFileDiskAdaptor::makeProxy(path, pool);
        co_await disk->openOrCreate(target, true);
        co_await disk->allocateSpace(storage::FileAllocMode::prealloc, target + 1U);
        BOOST_CHECK_EQUAL(std::filesystem::file_size(path), 0U);
        co_await disk->writeAt(0U, expected);
        co_await disk->flushAndClose();

        co_await disk->openOrCreate(target, false);
        co_await disk->allocateSpace(storage::FileAllocMode::prealloc, target);
        co_await disk->flushAndClose();
        BOOST_CHECK_EQUAL(std::filesystem::file_size(path), target);
        co_await disk->openOrCreate(target - 1U, false);
        co_await disk->allocateSpace(storage::FileAllocMode::prealloc, 0U);
        co_await disk->flushAndClose();

        expected.resize(target);
        const auto result = co_await util::asyncReadFile(pool, path);
        BOOST_REQUIRE(result.has_value());
        BOOST_CHECK(*result == expected);
    }

    auto runWithTempOutput(boost::cobalt::task<void> (*exercise)(std::filesystem::path)) -> void
    {
        const auto path = std::filesystem::temp_directory_path() /
                          boost::uuids::to_string(boost::uuids::random_generator()());
        const boost::scope::scope_exit cleanup(
            [&]() noexcept -> void
            {
                std::error_code error;
                std::filesystem::remove(path, error);
            });
        boost::cobalt::run(exercise(path));
    }

    BOOST_AUTO_TEST_CASE(BorrowedBlockFailureAndTailTest)
    {
        runWithTempOutput(exerciseBorrowedBlock);
    }

    BOOST_AUTO_TEST_CASE(CoordinatedWriteCancellationAndFailureTest)
    {
        runWithTempOutput(exerciseCoordinatedWrites);
    }

    BOOST_AUTO_TEST_CASE(IndependentWriteBackBlocksTest) { runWithTempOutput(exerciseCache); }

    BOOST_AUTO_TEST_CASE(RetryFailedWriteBackAndBypassCacheTest)
    {
        runWithTempOutput(exerciseRetry);
    }

    BOOST_AUTO_TEST_CASE(PreallocatePreservesPrefixAndZeroExtendsTest)
    {
        runWithTempOutput(exercisePreallocation);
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

    // Verify in-place insert, adjacency bridge, multi-interval collapse, subtract, and clear.
    aria2_next::segment::ByteRangeSet multi;
    multi.add(100, 20);
    multi.add(0, 10);
    multi.add(50, 10);
    multi.add(20, 10);
    BOOST_REQUIRE_EQUAL(multi.intervals().size(), 4U);
    BOOST_CHECK_EQUAL(multi.completedBytes(), 50ULL);
    // Bridge [0,10) + [20,30) + [50,60) into [0,60) while keeping [100,120).
    multi.add(10, 40);
    BOOST_REQUIRE_EQUAL(multi.intervals().size(), 2U);
    BOOST_CHECK_EQUAL(multi.intervals()[0].offset_, 0ULL);
    BOOST_CHECK_EQUAL(multi.intervals()[0].length_, 60ULL);
    BOOST_CHECK_EQUAL(multi.completedBytes(), 80ULL);
    // Duplicate interior add must not double-count completedBytes().
    multi.add(15, 20);
    BOOST_CHECK_EQUAL(multi.completedBytes(), 80ULL);
    // Tail extend and collapse with [100,120).
    multi.add(60, 50);
    BOOST_REQUIRE_EQUAL(multi.intervals().size(), 1U);
    BOOST_CHECK_EQUAL(multi.intervals()[0].offset_, 0ULL);
    BOOST_CHECK_EQUAL(multi.intervals()[0].length_, 120ULL);
    BOOST_CHECK_EQUAL(multi.completedBytes(), 120ULL);
    multi.subtract(40, 20);
    BOOST_REQUIRE_EQUAL(multi.intervals().size(), 2U);
    BOOST_CHECK_EQUAL(multi.completedBytes(), 100ULL);
    multi.clear();
    BOOST_CHECK(multi.empty());
    BOOST_CHECK_EQUAL(multi.completedBytes(), 0ULL);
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

BOOST_AUTO_TEST_CASE(resumeDatabaseReplaceSourcesAndRelocateTest)
{
    auto run_coro = []() -> boost::cobalt::task<void>
    {
        aria2_next::core::BlockingPool pool(2U);
        const auto temp_dir = std::filesystem::temp_directory_path() / "aria2_next_relocate_test";
        std::filesystem::remove_all(temp_dir);
        std::filesystem::create_directories(temp_dir);

        const auto db_file = temp_dir / "resume.db";
        const auto old_file = temp_dir / "old" / "file.bin";
        const auto new_dir = temp_dir / "new";
        const auto new_file = new_dir / "renamed.bin";

        aria2_next::storage::ResumeDatabase db(pool);
        co_await db.asyncOpen(db_file.string());

        aria2_next::storage::ResumeRecord rec;
        rec.gid_ = "fedcba9876543210";
        rec.protocol_ = "http";
        rec.base_dir_ = (temp_dir / "old").string();
        rec.primary_path_ = old_file.string();
        rec.total_length_ = 4096ULL;
        rec.downloaded_bytes_ = 2048ULL;
        rec.completed_ranges_.add(0ULL, 2048ULL);
        rec.files_.push_back({
            .file_index_ = 0U,
            .rel_path_ = "file.bin",
            .abs_path_ = old_file.string(),
            .offset_ = 0ULL,
            .length_ = 4096ULL,
        });
        rec.sources_.push_back({
            .uri_ = "https://a.example/file.bin",
            .etag_ = "\"etag-a\"",
            .last_modified_ = "Mon, 01 Jan 2026 00:00:00 GMT",
        });
        rec.sources_.push_back({
            .uri_ = "https://b.example/file.bin",
            .etag_ = "\"etag-b\"",
            .last_modified_ = "",
        });

        const auto task_id = co_await db.asyncUpsertTask(rec);
        BOOST_REQUIRE_GT(task_id, 0LL);

        // Replace sources: new primary URI has empty ETag, retained URI keeps its ETag.
        co_await db.asyncReplaceSources(
            task_id, {"https://new.example/file.bin", "https://b.example/file.bin"});
        const auto after_sources = co_await db.asyncFindByGid(rec.gid_);
        BOOST_REQUIRE(after_sources.has_value());
        BOOST_REQUIRE_EQUAL(after_sources->sources_.size(), 2U);
        BOOST_CHECK_EQUAL(after_sources->sources_[0].uri_, "https://new.example/file.bin");
        BOOST_CHECK(after_sources->sources_[0].etag_.empty());
        BOOST_CHECK_EQUAL(after_sources->sources_[1].uri_, "https://b.example/file.bin");
        BOOST_CHECK_EQUAL(after_sources->sources_[1].etag_, "\"etag-b\"");

        // Relocate task atomically updates base_dir, primary_path, and task_files.
        co_await db.asyncRelocateTask(task_id, new_dir.string(), new_file.string(),
                                      {
                                          {0U, {"renamed.bin", new_file.string()}}
        });
        const auto after_reloc = co_await db.asyncFindByPrimaryPath(new_file.string());
        BOOST_REQUIRE(after_reloc.has_value());
        BOOST_CHECK_EQUAL(after_reloc->gid_, rec.gid_);
        BOOST_CHECK_EQUAL(after_reloc->base_dir_, new_dir.string());
        BOOST_CHECK_EQUAL(after_reloc->primary_path_, new_file.string());
        BOOST_REQUIRE_EQUAL(after_reloc->files_.size(), 1U);
        BOOST_CHECK_EQUAL(after_reloc->files_[0].rel_path_, "renamed.bin");
        BOOST_CHECK_EQUAL(after_reloc->files_[0].abs_path_, new_file.string());
        BOOST_CHECK_EQUAL(after_reloc->completed_ranges_.completedBytes(), 2048ULL);
        BOOST_CHECK(!(co_await db.asyncFindByPrimaryPath(old_file.string())).has_value());

        co_await db.asyncClose();
        std::filesystem::remove_all(temp_dir);
    };

    boost::cobalt::run(run_coro());
}

BOOST_AUTO_TEST_CASE(expiredReplacementRemovesPreviousAltSvc)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        aria2_next::core::BlockingPool pool(2);
        aria2_next::storage::ResumeDatabase db(pool);
        co_await db.asyncOpen(":memory:");
        co_await db.asyncSaveAltSvcCache(
            {
                {"localhost:443", 55443, 4102444800LL}
        },
            {});
        BOOST_REQUIRE_EQUAL((co_await db.asyncLoadAltSvcCache()).size(), 1U);
        co_await db.asyncSaveAltSvcCache(
            {
                {"localhost:443", 55442, 1}
        },
            {});
        BOOST_CHECK((co_await db.asyncLoadAltSvcCache()).empty());
        co_await db.asyncClose();
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(resumeDatabaseEmptyFastPathTransitionsOnUpsert)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        aria2_next::core::BlockingPool pool(2);
        aria2_next::storage::ResumeDatabase db(pool);
        co_await db.asyncOpen(":memory:");
        BOOST_CHECK(!(co_await db.asyncFindByGid("0000000000000001")).has_value());
        BOOST_CHECK(!(co_await db.asyncFindByPrimaryPath("/tmp/none.bin")).has_value());

        aria2_next::storage::ResumeRecord rec;
        rec.gid_ = "0000000000000001";
        rec.protocol_ = "http";
        rec.base_dir_ = "/tmp";
        rec.primary_path_ = "/tmp/none.bin";
        rec.total_length_ = 128ULL;
        const auto id = co_await db.asyncUpsertTask(rec);
        BOOST_REQUIRE_GT(id, 0LL);

        const auto by_gid = co_await db.asyncFindByGid("0000000000000001");
        BOOST_REQUIRE(by_gid.has_value());
        BOOST_CHECK_EQUAL(by_gid->task_id_, id);
        const auto by_path = co_await db.asyncFindByPrimaryPath("/tmp/none.bin");
        BOOST_REQUIRE(by_path.has_value());
        BOOST_CHECK_EQUAL(by_path->gid_, rec.gid_);

        co_await db.asyncClose();
    };
    boost::cobalt::run(run());
}
