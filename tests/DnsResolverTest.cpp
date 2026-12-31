#define BOOST_TEST_MODULE Aria2NextDnsTests
#include "net/DnsResolver.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/test/unit_test.hpp>

namespace
{
    using namespace std::chrono_literals;
    using aria2_next::net::DnsConfig;
    using aria2_next::net::DnsResolver;
    using boost::asio::ip::udp;
    using Packet = std::vector<unsigned char>;

    // A separate event loop keeps a delayed answer from holding up other requests.
    class LocalDns
    {
            boost::asio::io_context context_;
            udp::socket socket_{
                context_, {boost::asio::ip::address_v4::loopback(), 0}
            };
            udp::endpoint client_;
            std::array<unsigned char, 2048> data_{};
            std::atomic<unsigned char> last_;
            std::jthread worker_;
            void receive()
            {
                socket_.async_receive_from(boost::asio::buffer(data_), client_,
                                           [this](auto error, std::size_t length)
                                           {
                                               if (error)
                                               {
                                                   return;
                                               }
                                               if (length > 17 && data_[12] != 0 &&
                                                   13U + data_[12] < length)
                                               {
                                                   reply(length);
                                               }
                                               receive();
                                           });
            }
            void reply(std::size_t length)
            {
                std::size_t index = 12;
                while (index < length && data_[index] != 0)
                {
                    index += 1U + data_[index];
                }
                if (index + 5 > length)
                {
                    return;
                }
                std::string name(data_.begin() + 13, data_.begin() + 13 + data_[12]);
                for (auto& letter : name)
                {
                    if (letter >= 'A' && letter <= 'Z')
                    {
                        letter = static_cast<char>(letter - 'A' + 'a');
                    }
                }
                const bool ipv6 = data_[index + 2] == 28;
                ++requests_;
                if (ipv6)
                {
                    ++aaaa_;
                }
                if (name == "lost")
                {
                    return;
                }
                Packet packet{data_[0], data_[1], 0x81, 0x80,
                              0,        1,        0,    static_cast<unsigned char>(ipv6 ? 0 : 1),
                              0,        0,        0,    0};
                packet.insert(packet.end(), data_.begin() + 12,
                              data_.begin() + static_cast<std::ptrdiff_t>(index + 5));
                if (!ipv6)
                {
                    if (name == "alias")
                    {
                        packet[7] = 2;
                        // CNAME real.test (1 second) followed by a 60-second A record.
                        // Point the A record's name at the CNAME target.
                        const auto target = static_cast<unsigned char>(packet.size() + 12);
                        packet.insert(packet.end(), {0xc0, 0x0c, 0,   5,   0,   1,    0,     0,   0,
                                                     1,    0,    11,  4,   'r', 'e',  'a',   'l', 4,
                                                     't',  'e',  's', 't', 0,   0xc0, target});
                    }
                    else
                    {
                        packet.insert(packet.end(), {0xc0, 0x0c});
                    }
                    unsigned char ttl = 60;
                    if (name == "zero")
                    {
                        ttl = 0;
                    }
                    else if (name == "short")
                    {
                        ttl = 1;
                    }
                    packet.insert(packet.end(),
                                  {0, 1, 0, 1, 0, 0, 0, ttl, 0, 4, 127, 0, 0, last_.load()});
                }
                auto delay = 12ms;
                if (name == "near")
                {
                    constexpr auto near_deadline = 900ms;
                    delay = near_deadline;
                }
                else if (name == "slow")
                {
                    delay = 450ms;
                }
                else if (name == "long")
                {
                    delay = 1300ms;
                }
                auto timer = std::make_shared<boost::asio::steady_timer>(context_, delay);
                timer->async_wait(
                    [this, timer, dest = client_, packet = std::move(packet)](auto error)
                    {
                        if (!error)
                        {
                            boost::system::error_code ignored;
                            socket_.send_to(boost::asio::buffer(packet), dest, 0, ignored);
                        }
                    });
            }

        public:
            std::atomic_uint requests_{0}, aaaa_{0};
            std::string address_;
            explicit LocalDns(unsigned char last = 1)
                : last_(last),
                  address_("127.0.0.1:" + std::to_string(socket_.local_endpoint().port()))
            {
                receive();
                worker_ = std::jthread([this] { context_.run(); });
            }
            ~LocalDns()
            {
                context_.stop();
                worker_.join();
            }
            LocalDns(const LocalDns&) = delete;
            LocalDns(LocalDns&&) = delete;
            auto operator=(LocalDns&&) -> LocalDns& = delete;
            auto operator=(const LocalDns&) -> LocalDns& = delete;
            void changeAddress(unsigned char last) { last_ = last; }
            [[nodiscard]] auto config() const -> DnsConfig { return {true, true, address_, 2}; }
    };

    auto poolForTest()
    {
        return aria2_next::net::makeDnsChannelPool(boost::cobalt::this_thread::get_executor());
    }

    BOOST_AUTO_TEST_CASE(IsolateConfigAndKeepLeaseAlive)
    {
        auto run = []() -> boost::cobalt::task<void>
        {
            LocalDns primary;
            LocalDns alternate(2);
            auto pool = poolForTest();
            auto resolver = std::make_unique<DnsResolver>(primary.config(), pool);
            auto pending = resolver->asyncResolve("slow.test", 81);
            resolver.reset();
            DnsResolver second(alternate.config(), pool);
            auto second_result = co_await second.asyncResolve("slow.test", 82);
            BOOST_REQUIRE_EQUAL(second_result.size(), 1U);
            BOOST_CHECK_EQUAL(second_result.front().address().to_string(), "127.0.0.2");
            BOOST_CHECK_EQUAL(second_result.front().port(), 82);
            auto first = co_await std::move(pending);
            BOOST_REQUIRE_EQUAL(first.size(), 1U);
            BOOST_CHECK_EQUAL(first.front().address().to_string(), "127.0.0.1");
            BOOST_CHECK_EQUAL(first.front().port(), 81);
            BOOST_CHECK_EQUAL(primary.requests_.load(), 1U);
            BOOST_CHECK_EQUAL(alternate.requests_.load(), 1U);
            auto dual = primary.config();
            dual.disable_ipv6_ = false;
            DnsResolver both(dual, pool);
            static_cast<void>(co_await both.asyncResolve("both.test", 83));
            BOOST_CHECK_GE(primary.aaaa_.load(), 1U);
            auto invalid = primary.config();
            invalid.async_dns_servers_ = "invalid-server";
            DnsResolver broken(invalid, pool);
            auto literal = co_await broken.asyncResolve("127.0.0.1", 80);
            BOOST_REQUIRE_EQUAL(literal.size(), 1U);
            bool failed = false;
            try
            {
                static_cast<void>(co_await broken.asyncResolve("localhost", 80));
            }
            catch (const std::runtime_error&)
            {
                failed = true;
            }
            BOOST_CHECK(failed);
            invalid.async_dns_ = false;
            DnsResolver system(invalid, pool);
            auto local = co_await system.asyncResolve("localhost", 80);
            BOOST_CHECK(!local.empty());
            if (pool)
            {
                closeDnsChannelPool(*pool);
            }
        };
        boost::cobalt::run(run());
    }

    BOOST_AUTO_TEST_CASE(WarmQueriesDoNotShortenSlowLookup)
    {
        auto run = []() -> boost::cobalt::task<void>
        {
            LocalDns service;
            auto pool = poolForTest();
            for (int i = 0; i < 5; ++i)
            {
                DnsResolver next(service.config(), pool);
                auto endpoints = co_await next.asyncResolve("fast.test", 80);
                BOOST_CHECK(!endpoints.empty());
            }
            BOOST_CHECK_EQUAL(service.requests_.load(), 5U);
            DnsResolver last(service.config(), pool);
            auto endpoints = co_await last.asyncResolve("slow.test", 80);
            BOOST_CHECK(!endpoints.empty());
            BOOST_CHECK_EQUAL(service.requests_.load(), 6U);
            if (pool)
            {
                closeDnsChannelPool(*pool);
            }
        };
        boost::cobalt::run(run());
    }

    constexpr std::uint16_t first_port = 80, second_port = 81, recovery_port = 82;
    BOOST_AUTO_TEST_CASE(RepeatedBurstsKeepTheInitialTimeoutAndExactQueryCount)
    {
        auto run = []() -> boost::cobalt::task<void>
        {
            LocalDns service;
            auto pool = poolForTest();
            constexpr unsigned int warmups = 8;
            for (const bool ipv4 : {true, false})
            {
                auto config = service.config();
                config.disable_ipv6_ = ipv4;
                const auto before = service.requests_.load();
                for (unsigned int i = 0; i < warmups; ++i)
                {
                    DnsResolver resolver(config, pool);
                    auto answer = co_await resolver.asyncResolve("fast.test", first_port);
                    BOOST_REQUIRE_EQUAL(answer.size(), 1U);
                }
                DnsResolver last(config, pool);
                auto answer = co_await last.asyncResolve("near.test", second_port);
                BOOST_REQUIRE_EQUAL(answer.size(), 1U);
                BOOST_CHECK_EQUAL(answer.front().port(), second_port);
                BOOST_CHECK_EQUAL(service.requests_.load() - before,
                                  (warmups + 1) * (ipv4 ? 1U : 2U));
            }
            if (pool)
            {
                closeDnsChannelPool(*pool);
            }
        };
        boost::cobalt::run(run());
    }

    BOOST_AUTO_TEST_CASE(ReuseDoesNotCrossPortsOrPoisonLaterQueries)
    {
        auto run = []() -> boost::cobalt::task<void>
        {
            LocalDns first;
            LocalDns second(2);
            auto pool = poolForTest();
            constexpr int pairs = 6;
            for (int i = 0; i < pairs * 2; ++i)
            {
                const bool even = i % 2 == 0;
                DnsResolver resolver(even ? first.config() : second.config(), pool);
                auto endpoints = co_await resolver.asyncResolve("same.test", first_port);
                BOOST_REQUIRE_EQUAL(endpoints.size(), 1U);
                BOOST_CHECK_EQUAL(endpoints.front().address().to_string(),
                                  even ? "127.0.0.1" : "127.0.0.2");
            }
            BOOST_CHECK_EQUAL(first.requests_.load(), pairs);
            BOOST_CHECK_EQUAL(second.requests_.load(), pairs);
            DnsResolver resolver(first.config(), pool);
            auto delayed = resolver.asyncResolve("slow.test", first_port);
            auto quick = resolver.asyncResolve("fast.test", first_port);
            auto fast_result = co_await std::move(quick);
            BOOST_CHECK(!fast_result.empty());
            auto another = co_await resolver.asyncResolve("next.test", second_port);
            BOOST_CHECK(!another.empty());
            auto slow_result = co_await std::move(delayed);
            BOOST_CHECK(!slow_result.empty());
            BOOST_CHECK_EQUAL(first.requests_.load(), pairs + 3);
            if (pool)
            {
                closeDnsChannelPool(*pool);
            }
        };
        boost::cobalt::run(run());
    }

    BOOST_AUTO_TEST_CASE(DoNotShareTimeoutOrCancelOtherQueries)
    {
        auto run = []() -> boost::cobalt::task<void>
        {
            LocalDns service;
            auto pool = poolForTest();
            auto config = service.config();
            config.dns_timeout_sec_ = 1;
            DnsResolver quick(config, pool);
            DnsResolver slow(service.config(), pool);
            auto lost = quick.asyncResolve("lost.test", 80);
            auto delayed = slow.asyncResolve("long.test", 80);
            auto peer = quick.asyncResolve("fast.test", 80);
            auto endpoints = co_await std::move(peer);
            BOOST_CHECK(!endpoints.empty());
            bool timed_out = false;
            try
            {
                static_cast<void>(co_await std::move(lost));
            }
            catch (const std::runtime_error& e)
            {
                timed_out = std::string_view(e.what()).contains("timed out");
            }
            BOOST_CHECK(timed_out);
            auto result = co_await std::move(delayed);
            BOOST_CHECK(!result.empty());
            auto recovered = co_await quick.asyncResolve("slow.test", recovery_port);
            BOOST_REQUIRE_EQUAL(recovered.size(), 1U);
            BOOST_CHECK_EQUAL(recovered.front().port(), recovery_port);
            BOOST_CHECK_EQUAL(service.requests_.load(), 4U);
            if (pool)
            {
                closeDnsChannelPool(*pool);
            }
        };
        boost::cobalt::run(run());
    }

    BOOST_AUTO_TEST_CASE(ClosePoolWithOutstandingQueries)
    {
        auto run = []() -> boost::cobalt::task<void>
        {
            LocalDns service;
            auto pool = poolForTest();
            using Result = decltype(std::declval<DnsResolver&>().asyncResolve("slow.test", 80));
            std::vector<Result> active;
            // Exceed both limited entries on one executor. No resolver
            // survives the submission loop and the pool closes before replies.
            constexpr std::uint16_t count = 36;
            active.reserve(count);
            for (std::uint16_t i = 0; i < count; ++i)
            {
                DnsResolver resolver(service.config(), pool);
                active.push_back(resolver.asyncResolve("slow.test", i + 1));
            }
            if (pool)
            {
                closeDnsChannelPool(*pool);
            }
            for (std::uint16_t i = 0; i < count; ++i)
            {
                auto endpoints = co_await std::move(active[i]);
                BOOST_REQUIRE_EQUAL(endpoints.size(), 1U);
                BOOST_CHECK_EQUAL(endpoints.front().port(), i + 1);
            }
            BOOST_CHECK_EQUAL(service.requests_.load(), count);
        };
        boost::cobalt::run(run());
    }

    BOOST_AUTO_TEST_CASE(CacheRespectsZeroShortAndCnameTtl)
    {
        auto run = []() -> boost::cobalt::task<void>
        {
            LocalDns service;
            auto pool = poolForTest();
            DnsResolver resolver(service.config(), pool);
            for (int i = 0; i < 2; ++i)
            {
                for (const auto* host : {"zero.test", "short.test", "alias.test", "positive.test"})
                {
                    auto endpoints = co_await resolver.asyncResolve(host, 80);
                    BOOST_REQUIRE_EQUAL(endpoints.size(), 1U);
                    const bool changed = i == 1 && std::string_view(host) == "zero.test";
                    BOOST_CHECK_EQUAL(endpoints.front().address().to_string(),
                                      changed ? "127.0.0.2" : "127.0.0.1");
                }
                service.changeAddress(2);
            }
            BOOST_CHECK_EQUAL(service.requests_.load(), 5U);
            boost::asio::steady_timer timer(boost::cobalt::this_thread::get_executor(), 1100ms);
            co_await timer.async_wait(boost::cobalt::use_op);
            for (const auto* host : {"SHORT.test", "alias.test", "positive.test"})
            {
                auto endpoints = co_await resolver.asyncResolve(host, 80);
                BOOST_REQUIRE_EQUAL(endpoints.size(), 1U);
                const bool cached = std::string_view(host) == "positive.test";
                BOOST_CHECK_EQUAL(endpoints.front().address().to_string(),
                                  cached ? "127.0.0.1" : "127.0.0.2");
            }
            BOOST_CHECK_EQUAL(service.requests_.load(), 7U);
            if (pool)
            {
                closeDnsChannelPool(*pool);
            }
        };
        boost::cobalt::run(run());
    }
} // namespace
