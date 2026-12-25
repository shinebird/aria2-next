#define BOOST_TEST_MODULE Aria2NextSeedPressureTests

#include "pal/Platform.hpp"
#include "protocol/bt/native/SeedListener.hpp"

#include <chrono>
#include <cstdint>
#include <ostream>

#include <boost/test/unit_test.hpp>

namespace aria2_next::bt::native
{
    inline auto operator<<(std::ostream& os, SeedPressure level) -> std::ostream&
    {
        switch (level)
        {
        case SeedPressure::normal:
            return os << "normal";
        case SeedPressure::soft:
            return os << "soft";
        case SeedPressure::critical:
            return os << "critical";
        }
        return os << static_cast<int>(level);
    }
} // namespace aria2_next::bt::native

namespace
{
    using namespace aria2_next;
    using namespace bt::native;
    using Clock = std::chrono::steady_clock;
    constexpr std::uint64_t kMiB = 1024U * 1024U;
} // namespace

BOOST_AUTO_TEST_CASE(time_wait_hysteresis)
{
    SeedPressureMonitor monitor;
    const SeedPressureThresholds thresholds{
        .max_time_wait_ = 12000,
        .max_nonpaged_mib_ = 0,
        .max_tcp_fail_rate_ = 0,
        .min_avail_mem_mib_ = 0,
    };
    const auto t0 = Clock::now();
    pal::SocketPressureSnapshot snap{.supported_ = true};

    snap.time_wait_count_ = 9599;
    BOOST_TEST(!monitor.update(snap, thresholds, t0));
    BOOST_TEST(monitor.state(t0) == SeedPressure::normal);

    snap.time_wait_count_ = 9600;
    BOOST_TEST(monitor.update(snap, thresholds, t0 + std::chrono::seconds(1)));
    BOOST_TEST(monitor.state(t0 + std::chrono::seconds(1)) == SeedPressure::soft);
    BOOST_TEST(monitor.reason(t0 + std::chrono::seconds(1)) == "TIME_WAIT");

    snap.time_wait_count_ = 12000;
    BOOST_TEST(monitor.update(snap, thresholds, t0 + std::chrono::seconds(2)));
    BOOST_TEST(monitor.state(t0 + std::chrono::seconds(2)) == SeedPressure::critical);

    // Stay critical above 80% (9600).
    snap.time_wait_count_ = 10000;
    BOOST_TEST(!monitor.update(snap, thresholds, t0 + std::chrono::seconds(3)));
    BOOST_TEST(monitor.state(t0 + std::chrono::seconds(3)) == SeedPressure::critical);

    // Drop to soft at <= 9600.
    snap.time_wait_count_ = 9600;
    BOOST_TEST(monitor.update(snap, thresholds, t0 + std::chrono::seconds(4)));
    BOOST_TEST(monitor.state(t0 + std::chrono::seconds(4)) == SeedPressure::soft);

    // Stay soft above 60% (7200).
    snap.time_wait_count_ = 8000;
    BOOST_TEST(!monitor.update(snap, thresholds, t0 + std::chrono::seconds(5)));
    BOOST_TEST(monitor.state(t0 + std::chrono::seconds(5)) == SeedPressure::soft);

    // Recover to normal at <= 7200.
    snap.time_wait_count_ = 7200;
    BOOST_TEST(monitor.update(snap, thresholds, t0 + std::chrono::seconds(6)));
    BOOST_TEST(monitor.state(t0 + std::chrono::seconds(6)) == SeedPressure::normal);
    BOOST_TEST(monitor.reason(t0 + std::chrono::seconds(6)) == "none");
}

BOOST_AUTO_TEST_CASE(nonpaged_pool_auto_and_override)
{
    SeedPressureMonitor monitor;
    const auto t0 = Clock::now();

    SeedPressureThresholds auto_thr{
        .max_time_wait_ = 0,
        .max_nonpaged_mib_ = 0,
        .max_tcp_fail_rate_ = 0,
        .min_avail_mem_mib_ = 0,
    };
    pal::SocketPressureSnapshot snap{
        .nonpaged_used_bytes_ = 920U * kMiB,
        .nonpaged_limit_bytes_ = 1024U * kMiB,
        .supported_ = true,
    };
    BOOST_TEST(monitor.update(snap, auto_thr, t0));
    BOOST_TEST(monitor.state(t0) == SeedPressure::soft);
    BOOST_TEST(monitor.reason(t0) == "NonPagedPool");

    // Explicit override of 2048 MiB raises the ceiling.
    SeedPressureThresholds override_thr = auto_thr;
    override_thr.max_nonpaged_mib_ = 2048;
    BOOST_TEST(monitor.update(snap, override_thr, t0 + std::chrono::seconds(1)));
    BOOST_TEST(monitor.state(t0 + std::chrono::seconds(1)) == SeedPressure::normal);
}

BOOST_AUTO_TEST_CASE(tcp_fail_delta_ignores_boot_total_and_resets)
{
    SeedPressureMonitor monitor;
    const SeedPressureThresholds thresholds{
        .max_time_wait_ = 0,
        .max_nonpaged_mib_ = 0,
        .max_tcp_fail_rate_ = 64,
        .min_avail_mem_mib_ = 0,
    };
    const auto t0 = Clock::now();

    // Large monotonic boot-time total on first sample must not trigger.
    pal::SocketPressureSnapshot snap{.tcp_attempt_fails_ = 5000, .supported_ = true};
    BOOST_TEST(!monitor.update(snap, thresholds, t0));
    BOOST_TEST(monitor.state(t0) == SeedPressure::normal);

    // +32 within window => soft.
    snap.tcp_attempt_fails_ = 5032;
    BOOST_TEST(monitor.update(snap, thresholds, t0 + std::chrono::seconds(1)));
    BOOST_TEST(monitor.state(t0 + std::chrono::seconds(1)) == SeedPressure::soft);
    BOOST_TEST(monitor.reason(t0 + std::chrono::seconds(1)) == "TcpFailDelta");

    // +32 more (64 total in window) => critical.
    snap.tcp_attempt_fails_ = 5064;
    BOOST_TEST(monitor.update(snap, thresholds, t0 + std::chrono::seconds(2)));
    BOOST_TEST(monitor.state(t0 + std::chrono::seconds(2)) == SeedPressure::critical);

    // Counter wrap/reset must not underflow into huge delta.
    snap.tcp_attempt_fails_ = 10;
    BOOST_TEST(!monitor.update(snap, thresholds, t0 + std::chrono::seconds(3)));
    BOOST_TEST(monitor.state(t0 + std::chrono::seconds(3)) == SeedPressure::critical);

    // After 10s window expires, recover to normal.
    BOOST_TEST(monitor.update(snap, thresholds, t0 + std::chrono::seconds(13)));
    BOOST_TEST(monitor.state(t0 + std::chrono::seconds(13)) == SeedPressure::normal);
}

BOOST_AUTO_TEST_CASE(avail_mem_and_nobufs_cooldown)
{
    UploadBudget budget;
    const SeedPressureThresholds thresholds{
        .max_time_wait_ = 0,
        .max_nonpaged_mib_ = 0,
        .max_tcp_fail_rate_ = 0,
        .min_avail_mem_mib_ = 1000,
    };
    const auto t0 = Clock::now();
    pal::SocketPressureSnapshot snap{
        .avail_phys_bytes_ = 900U * kMiB,
        .total_phys_bytes_ = 16384U * kMiB,
        .supported_ = true,
    };
    BOOST_TEST(budget.pressure_.update(snap, thresholds, t0));
    BOOST_TEST(budget.seedPressure(t0) == SeedPressure::critical);
    BOOST_TEST(budget.pressure_.reason(t0) == "AvailMem");

    // Recover once above 150% of floor (1500 MiB).
    snap.avail_phys_bytes_ = 1600U * kMiB;
    BOOST_TEST(budget.pressure_.update(snap, thresholds, t0 + std::chrono::seconds(1)));
    BOOST_TEST(budget.seedPressure(t0 + std::chrono::seconds(1)) == SeedPressure::normal);

    // ENOBUFS forces critical for cooldown duration.
    budget.notifyNoBufs(t0 + std::chrono::seconds(2), std::chrono::seconds{15});
    BOOST_TEST(budget.seedPressure(t0 + std::chrono::seconds(5)) == SeedPressure::critical);
    BOOST_TEST(budget.pressure_.reason(t0 + std::chrono::seconds(5)) == "ENOBUFS");
    BOOST_TEST(budget.seedPressure(t0 + std::chrono::seconds(17)) == SeedPressure::normal);
}

BOOST_AUTO_TEST_CASE(platform_snapshot_smoke)
{
    const auto snap = pal::querySocketPressureSnapshot();
#if defined(_WIN32) || defined(__linux__)
    BOOST_TEST(snap.supported_);
    BOOST_TEST(snap.total_phys_bytes_ > 0U);
#endif
#if defined(_WIN32)
    BOOST_TEST(snap.nonpaged_used_bytes_ > 0U);
#endif
}
