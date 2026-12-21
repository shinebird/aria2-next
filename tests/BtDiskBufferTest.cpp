#define BOOST_TEST_MODULE BtDiskBufferTests

#include <array>
#include <utility>

#include <boost/test/unit_test.hpp>

#include <libtorrent/disk_buffer_holder.hpp>
#include <libtorrent/session.hpp>

namespace
{
    namespace lt = libtorrent;

    // Keep the storage alive so that a duplicate return is reported as a test failure.
    struct TestPool final : lt::buffer_allocator_interface
    {
            std::array<char, 16 * 1024> block{};
            unsigned releases{};
            char* last{};

            void free_disk_buffer(char* ptr) override
            {
                ++releases;
                last = ptr;
            }
            void free_multiple_buffers(lt::span<char*> blocks) override
            {
                for (auto* ptr : blocks)
                    free_disk_buffer(ptr);
            }
#if TORRENT_DEBUG_BUFFER_POOL
            void rename_buffer(char*, char const*) override {}
#endif
    };
} // namespace

BOOST_AUTO_TEST_CASE(move_and_reset_return_an_exclusive_block_once)
{
    // Keep the built-in allocator in the same link as TestPool. Referencing only
    // disk_buffer_holder can leave it out of a static archive's LTO input.
    auto* volatile backend = &lt::default_disk_io_constructor;
    BOOST_REQUIRE(backend != nullptr);

    TestPool pool;
    {
        lt::disk_buffer_holder first(pool, pool.block.data(), true);
        auto second = std::move(first);
        BOOST_CHECK(first.data() == nullptr);
        BOOST_CHECK(second.data() == pool.block.data());
        BOOST_CHECK(second.is_exclusive());
        BOOST_TEST(pool.releases == 0u);
        second.reset();
        BOOST_TEST(pool.releases == 1u);
        BOOST_CHECK(pool.last == pool.block.data());
        second.reset();
    }
    BOOST_TEST(pool.releases == 1u);
}

BOOST_AUTO_TEST_CASE(move_assignment_and_destruction_return_blocks_to_their_own_pools)
{
    TestPool source;
    TestPool destination;
    {
        lt::disk_buffer_holder first(source, source.block.data());
        lt::disk_buffer_holder second(destination, destination.block.data(), true);
        second = std::move(first);
        BOOST_CHECK(first.data() == nullptr);
        BOOST_CHECK(second.data() == source.block.data());
        BOOST_CHECK(!second.is_exclusive());
        BOOST_TEST(destination.releases == 1u);
        BOOST_CHECK(destination.last == destination.block.data());
        BOOST_TEST(source.releases == 0u);
    }
    BOOST_TEST(destination.releases == 1u);
    BOOST_TEST(source.releases == 1u);
    BOOST_CHECK(source.last == source.block.data());
}
