#include "protocol/bt/native/DhtResponder.hpp"

#include "protocol/bt/native/DhtLookup.hpp"

#include <algorithm>
#include <cstring>
#include <utility>

#include <boost/endian/conversion.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

namespace aria2_next::bt::native
{
    namespace
    {
        using namespace std::chrono_literals;
        using Udp = boost::asio::ip::udp;
        using Tcp = boost::asio::ip::tcp;
        constexpr auto period = 10min, lifetime = 30min;
        constexpr std::size_t tokenSize = 16;
    } // namespace

    DhtResponder::DhtResponder(DhtLookup& lookup, boost::asio::steady_timer* wake)
        : lookup_(lookup), wake_(wake)
    {
    }

    auto DhtResponder::allowed(const boost::asio::ip::address& source, Clock::time_point now)
        -> bool
    {
        if (now - window_ >= 1s)
        {
            window_ = now;
            sources_.clear();
            replies_ = 0;
        }
        if (replies_ >= 128)
            return false;
        auto& sent = sources_[source];
        if (sent >= 16)
            return false;
        ++sent;
        ++replies_;
        return true;
    }

    void DhtResponder::rotate(Clock::time_point now)
    {
        if (key_ && now - rotated_ < period)
            return;
        Key next;
        if (RAND_bytes(next.data(), static_cast<int>(next.size())) != 1)
            throw ProtocolError("DHT token key unavailable");
        previous_ = key_ && now - rotated_ < 2 * period ? key_ : std::nullopt;
        // Delayed wakeups cannot extend a key past its second interval.
        rotated_ = key_ ? rotated_ + period * ((now - rotated_) / period) : now;
        key_ = next;
    }

    auto DhtResponder::token(const Key& key, const Udp::endpoint& from, const InfoHash& hash)
        -> std::string
    {
        std::array<unsigned char, 38> message{};
        const auto addr = from.address();
        const auto len = addr.is_v4() ? 4U : 16U;
        if (addr.is_v4())
            std::memcpy(message.data(), addr.to_v4().to_bytes().data(), len);
        else
            std::memcpy(message.data(), addr.to_v6().to_bytes().data(), len);
        boost::endian::store_big_u16(message.data() + len, from.port());
        std::memcpy(message.data() + len + 2, hash.data(), hash.size());
        std::array<unsigned char, 32> output;
        std::size_t size{};
        if (!EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, key.data(), key.size(),
                       message.data(), len + 2 + hash.size(), output.data(), output.size(),
                       &size) ||
            size != output.size())
            throw ProtocolError("DHT token unavailable");
        return {reinterpret_cast<const char*>(output.data()), tokenSize};
    }

    void DhtResponder::expire(Clock::time_point now)
    {
        swept_ = now;
        std::erase_if(peers_,
                      [&](auto& item)
                      {
                          count_ -= std::erase_if(item.second, [&](const Peer& peer)
                                                  { return now - peer.seen_ >= lifetime; });
                          return item.second.empty();
                      });
    }

    void DhtResponder::remember(const InfoHash& hash, const Tcp::endpoint& peer,
                                Clock::time_point now)
    {
        if (now - swept_ >= 1min)
            expire(now);
        if (auto it = peers_.find(hash); it != peers_.end())
        {
            auto& list = it->second;
            auto match = std::ranges::find(list, peer, &Peer::endpoint_);
            if (match != list.end())
            {
                match->seen_ = now;
                return;
            }
            if (list.size() >= 64)
                return;
        }
        if (count_ >= 1024)
            return;
        peers_[hash].push_back({peer, now});
        ++count_;
    }

    auto DhtResponder::pending() const -> std::optional<DhtNode>
    {
        if (pending_.empty())
            return std::nullopt;
        return pending_.front();
    }
    void DhtResponder::completed() { pending_.pop_front(); }

    auto DhtResponder::answer(const Udp::endpoint& from, const DhtRequest& request,
                              Clock::time_point now) -> std::string
    {
        auto* routes = lookup_.routes(from.protocol());
        const DhtNode sender{request.id_, from};
        if (!routes || !from.port() || !validDhtAddress(from.address()) ||
            from == routes->local().endpoint_ || request.id_ == routes->local().id_ ||
            !allowed(from.address(), now))
            return {};
        DhtReply reply;
        reply.transaction_ = request.transaction_;
        reply.id_ = routes->local().id_;
        if (request.unknown_)
        {
            reply.error_ = DhtError{204, "Method Unknown"};
            return encodeDhtReply(reply);
        }
        const auto& q = request.query_;
        const auto& hash = q.target_;
        bool v4 = false, v6 = false;
        if (q.method_ == DhtMethod::get_peers || q.method_ == DhtMethod::announce_peer)
        {
            rotate(now);
            if (q.method_ == DhtMethod::announce_peer)
            {
                const auto matches = [&](const Key& key)
                {
                    return q.token_.size() == tokenSize &&
                           CRYPTO_memcmp(q.token_.data(), token(key, from, hash).data(),
                                         tokenSize) == 0;
                };
                if (!matches(*key_) && (!previous_ || !matches(*previous_)))
                {
                    reply.error_ = DhtError{203, "Invalid token"};
                    return encodeDhtReply(reply);
                }
                remember(hash, {from.address(), request.implied_port_ ? from.port() : q.port_},
                         now);
            }
            else
            {
                reply.token_ = token(*key_, from, hash);
                if (auto it = peers_.find(hash); it != peers_.end())
                {
                    for (const auto& peer : it->second)
                    {
                        const auto addr = peer.endpoint_.address();
                        if (now - peer.seen_ < lifetime && addr.is_v4() == from.address().is_v4() &&
                            dhtReferralAllowed(from.address(), addr))
                            reply.peers_.push_back(peer.endpoint_);
                    }
                }
            }
        }
        if (q.method_ == DhtMethod::find_node || q.method_ == DhtMethod::get_peers)
        {
            v4 = request.want4_;
            v6 = request.want6_;
            if (!v4 && !v6)
            {
                v4 = from.address().is_v4();
                v6 = !v4;
            }
            for (auto family : {Udp::v4(), Udp::v6()})
            {
                if (!(family == Udp::v4() ? v4 : v6))
                    continue;
                if (auto* table = lookup_.routes(family))
                {
                    auto list = table->closest(hash, DhtRoutingTable::k, &sender, now);
                    reply.nodes_.insert(reply.nodes_.end(), list.begin(), list.end());
                }
            }
        }
        if (!request.read_only_ && pending_.size() < 32 && !routes->fresh(sender, now) &&
            routes->accepts(sender) &&
            std::ranges::none_of(pending_,
                                 [&](const DhtNode& node)
                                 {
                                     return node.endpoint_ == from ||
                                            (node.endpoint_.protocol() == from.protocol() &&
                                             node.id_ == request.id_);
                                 }))
        {
            pending_.push_back(sender);
            if (wake_)
                wake_->cancel();
        }
        return encodeDhtReply(reply, v4, v6);
    }
} // namespace aria2_next::bt::native
