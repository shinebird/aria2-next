#include "protocol/bt/native/HttpTracker.hpp"

#include "protocol/http/HttpClient.hpp"

#include <exception>
#include <string>
#include <vector>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace co = boost::cobalt;

        auto escape(const InfoHash& bytes) -> std::string
        {
            constexpr char digits[] = "0123456789ABCDEF";
            std::string text;
            text.reserve(bytes.size() * 3);
            for (auto b : bytes)
            {
                const auto n = std::to_integer<unsigned>(b);
                text.push_back('%');
                text.push_back(digits[n >> 4]);
                text.push_back(digits[n & 15]);
            }
            return text;
        }
    } // namespace

    auto HttpTracker::request(std::string_view target, bool discover) -> co::promise<TrackerReply>
    {
        auto* stream = co_await connection_.connect();
        const auto request_target = connection_.requestTarget(target);
        auto body = co_await protocol::http::getSmallBody(*stream, connection_.authority(),
                                                          request_target, connection_.proxyAuth());
        if (!body)
            throw ProtocolError("Tracker HTTP error");
        std::vector<TrackerHost> hosts;
        auto reply = decodeTrackerReply(*body, discover ? &hosts : nullptr);
        if (hosts.empty())
            co_return reply;

        // Peer names share the deadline and cancellation with the announce.
        TrackerPeers peers;
        const bool skip_v6 = tls_disable_ipv6_;
        for (const auto& host : hosts)
        {
            const auto [error, results] =
                co_await co::as_tuple(connection_.resolve(host.name_, "0"));
            if (!error)
                for (const auto& endpoint : results)
                {
                    if (skip_v6 && endpoint.endpoint().address().is_v6())
                        continue;
                    for (const auto port : host.ports_)
                        peers.add(endpoint.endpoint().address(), port);
                }
        }
        reply = peers.finish(reply.interval_.count());
        if (reply.peers_.empty())
            throw ProtocolError("No resolved tracker addresses");
        co_return reply;
    }

    HttpTracker::HttpTracker(std::string_view url, const InfoHash& hash, const PeerId& id,
                             std::uint16_t port, TrackerTls tls)
        : connection_(url, BtHttpConnection::Role::tracker, tls), target_(connection_.path()),
          info_hash_(hash), tls_(std::move(tls))
    {
        if (!port)
            throw ProtocolError("Missing tracker announce port");
        if (auto derived = deriveScrapeUrl(url))
            scrape_url_ = std::move(*derived);
        if (connection_.query().size() > 1)
        {
            target_ += connection_.query();
            target_ += '&';
        }
        else
            target_ += '?';
        target_ += "info_hash=" + escape(hash) + "&peer_id=" + escape(id) +
                   "&port=" + std::to_string(port) + "&compact=1&numwant=64";
        if (tls_.network_ && !tls_.network_->external_ip_.empty())
            target_ += "&ip=" + tls_.network_->external_ip_;
        tls_disable_ipv6_ = tls_.network_ && tls_.network_->disable_ipv6_;
    }
    void HttpTracker::cancel() noexcept { connection_.cancel(); }

    auto HttpTracker::scrape(std::chrono::milliseconds timeout) -> co::promise<ScrapeResult>
    {
        if (scrape_url_.empty())
            co_return ScrapeResult{};
        BtHttpConnection conn(scrape_url_, BtHttpConnection::Role::tracker, tls_);
        std::string target(conn.path());
        if (conn.query().size() > 1)
        {
            target += conn.query();
            target += '&';
        }
        else
            target += '?';
        target += "info_hash=" + escape(info_hash_);
        conn.begin(timeout);
        ScrapeResult result;
        std::exception_ptr failure;
        try
        {
            auto* stream = co_await conn.connect();
            const auto req_target = conn.requestTarget(target);
            auto body = co_await protocol::http::getSmallBody(*stream, conn.authority(), req_target,
                                                              conn.proxyAuth());
            if (!body)
                throw ProtocolError("Tracker scrape HTTP error");
            result = decodeScrapeReply(*body, info_hash_);
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        co_await conn.finish(false);
        if (failure)
            std::rethrow_exception(failure);
        co_return result;
    }

    auto HttpTracker::announce(std::string_view event, std::uint64_t downloaded, std::uint64_t left,
                               std::chrono::milliseconds timeout, std::uint64_t uploaded)
        -> co::promise<TrackerReply>
    {
        auto target = target_ + "&uploaded=" + std::to_string(uploaded) +
                      "&downloaded=" + std::to_string(downloaded) + "&left=" + std::to_string(left);
        if (!event.empty())
            target += "&event=" + std::string(event);
        connection_.begin(timeout);
        auto [error, reply] =
            co_await co::as_tuple(request(target, event.empty() || event == "started"));
        co_await connection_.finish(false);
        if (error)
            std::rethrow_exception(error);
        co_return reply;
    }
} // namespace aria2_next::bt::native
