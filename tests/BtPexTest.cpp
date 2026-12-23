#define BOOST_TEST_MODULE Aria2NextBtPexTests
#include "protocol/bt/native/PeerExchange.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/test/unit_test.hpp>

namespace
{
    using namespace aria2_next::bt::native;
    using namespace std::chrono_literals;
    using Endpoint = PeerExchange::Endpoint;
    constexpr auto start = PeerExchange::Clock::time_point{} + 1s;

    auto local(std::uint16_t port, const char* host = "127.0.0.1") -> Endpoint
    {
        return {boost::asio::ip::make_address(host), port};
    }
    void attach(PeerExchange& p, std::size_t slot, Endpoint ep, bool incoming = false)
    {
        PeerId id{};
        id[0] = static_cast<std::byte>(slot);
        p.connected(slot, ep, id, incoming);
    }
    auto update(PeerExchange& p, std::string_view msg, std::chrono::seconds elapsed = 0s)
    {
        return p.receive(0, std::as_bytes(std::span(msg)), start + elapsed);
    }
} // namespace

BOOST_AUTO_TEST_CASE(onlyLivePeersAndMinuteDeltas)
{
    PeerExchange p(7000), remote(8000);
    attach(p, 0, local(8000));
    attach(remote, 0, local(7000));
    p.negotiate(0, 15, 0);
    remote.negotiate(0, 2, 0);
    attach(p, 1, local(51000, "::1"), true);
    BOOST_CHECK(p.take(0, start).empty());
    attach(p, 2, local(9000));
    p.negotiate(1, 0, 9001);
    auto msg = p.take(0, start);
    const auto first = update(remote, msg);
    BOOST_REQUIRE_EQUAL(first.added_.size(), 2U);
    BOOST_CHECK(first.added_[0] == local(9000));
    BOOST_CHECK(first.added_[1] == local(9001, "::1"));
    BOOST_CHECK(msg.contains("7:added.f1:\x10"));
    BOOST_CHECK(first.dropped_.empty());
    BOOST_CHECK(update(remote, "invalid", 59s).added_.empty());
    p.disconnected(2);
    p.negotiate(1, 3, 9002);
    BOOST_CHECK(p.next(0) == start + 60s);
    BOOST_CHECK(p.take(0, start + 59s).empty());
    const auto diff = update(remote, p.take(0, start + 60s), 60s);
    BOOST_REQUIRE_EQUAL(diff.added_.size(), 1U);
    BOOST_CHECK(diff.added_[0] == local(9002, "::1"));
    BOOST_CHECK(diff.dropped_ == first.added_);
    p.negotiate(0, 0, 0);
    BOOST_CHECK(p.take(0, start + 120s).empty());
    p.negotiate(0, 4, 0);
    BOOST_CHECK(p.take(0, start + 119s).empty());
    BOOST_CHECK(!p.take(0, start + 120s).empty());
    p.disconnected(1);
    attach(p, 1, local(9002, "::1"));
    BOOST_CHECK(p.take(0, start + 180s).empty());
    BOOST_CHECK(p.next(0) == PeerExchange::Clock::time_point::max());
}

BOOST_AUTO_TEST_CASE(compactValidationAndLimits)
{
    PeerExchange p(7000);
    attach(p, 0, local(8000));
    BOOST_CHECK(update(p, "invalid").added_.empty());
    p.negotiate(0, 1, 0);
    BOOST_CHECK(update(p, "de").added_.empty());
    for (const auto* bad :
         {"", "le", "d1:xi1ee", "d5:added0:eX", "d5:addedi1ee", "d5:added0:5:added0:e",
          "d5:added5:abcdee", "d6:added61:ae", "d7:dropped1:ae", "d8:dropped61:ae",
          "d5:added6:abcdef7:added.f0:e", "d8:added6.f1:ae"})
        BOOST_CHECK_THROW(update(p, bad), ProtocolError);
    BOOST_CHECK_THROW(update(p, std::string(max_extension_bytes + 1, 'x')), ProtocolError);

    std::string packed;
    for (int i = 0; i < 65; ++i)
    {
        packed.append("\x7f\0\0\1\x20", 5);
        packed += static_cast<char>(i);
    }
    const auto many = "d5:added390:" + packed + "e";
    BOOST_CHECK_EQUAL(update(p, many).added_.size(), PeerExchange::capacity);
    BOOST_CHECK_THROW(update(p, many, 60s), ProtocolError);
    BOOST_CHECK_THROW(
        update(p, "d5:added6:" + packed.substr(0, 6) + "7:dropped6:" + packed.substr(0, 6) + "e",
               60s),
        ProtocolError);
}

BOOST_AUTO_TEST_CASE(rejectSelfOtherScopesAndDuplicates)
{
    PeerExchange p(7000);
    attach(p, 0, local(8000));
    p.negotiate(0, 1, 0);
    const std::string v4("\x7f\0\0\1\x23\x28", 6);
    const std::string list =
        v4 + v4 +
        std::string("\x7f\0\0\1\x1b\x58\x7f\0\0\1\x1f\x40"
                    "\x7f\0\0\1\0\0\0\0\0\0\x23\x28\x0a\0\0\1\x23\x28\xe0\0\0\1\x23\x28",
                    36);
    const auto data =
        "d5:added48:" + list + "6:added618:" + std::string(10, '\0') + "\xff\xff" + v4 + "e";
    auto rec = update(p, data);
    BOOST_REQUIRE_EQUAL(rec.added_.size(), 1U);
    BOOST_CHECK(rec.added_[0] == local(9000));
    attach(p, 1, local(1234, "192.168.1.1"));
    attach(p, 2, local(7000));
    BOOST_CHECK(p.take(0, start).empty());
}

BOOST_AUTO_TEST_CASE(ownInterfaceAtListeningPortIsNotAContact)
{
    PeerExchange p(7000);
    p.connected(0, local(9000, "10.0.0.1"), {}, false, local(50000, "10.0.0.2"));
    p.negotiate(0, 1, 0);
    attach(p, 1, local(7000, "10.0.0.2"));
    BOOST_CHECK(p.take(0, start).empty());
    attach(p, 2, local(7000, "10.0.0.3"));
    BOOST_CHECK(!p.take(0, start).empty());
}

BOOST_AUTO_TEST_CASE(onlyWithdrawUntriedSoleRecommendations)
{
    PeerExchange p(7000);
    std::vector<Endpoint> queue{local(1), local(2), local(3), local(4), local(5)};
    const auto all = queue;
    p.remember(queue, 0);
    p.endorse(local(1), std::nullopt); // dialled
    p.endorse(local(2), 1);            // second source
    p.endorse(local(3), std::nullopt); // confirmed by a tracker
    p.endorse(local(4), 2);
    p.disconnected(2);
    p.withdraw(0, all, queue, 1);
    BOOST_REQUIRE_EQUAL(queue.size(), 4U);
    BOOST_CHECK(queue.back() == local(4));
    p.withdraw(1, all, queue, 1);
    p.withdraw(2, all, queue, 1); // slot reused
    BOOST_CHECK((queue == std::vector<Endpoint>{local(1), local(3), local(4)}));
    p.resetBatch();
    p.remember(queue, 0);
    p.withdraw(0, all, queue, 1);
    BOOST_CHECK((queue == std::vector<Endpoint>{local(1)}));
}
