#include "net/UtpContext.hpp"
#include "net/UtpPacket.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <utility>
#include <vector>

#include <boost/asio/any_completion_handler.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/ip/v6_only.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/result.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <proxy/proxy.h>

namespace aria2_next::net
{
    namespace
    {
        namespace asio = boost::asio;
        namespace co = boost::cobalt;
        using udp = asio::ip::udp;
        using Clock = std::chrono::steady_clock;

        constexpr std::size_t max_udp_datagram = 2048U;
        constexpr std::size_t max_reorder_packets = 1024U;
        constexpr std::size_t max_outgoing_packets = 1024U;
        constexpr std::size_t cur_delay_size = 3U;
        constexpr std::size_t delay_base_history_len = 13U;
        constexpr std::uint64_t delay_base_step_us = 60ULL * 1000000ULL; // 1 minute
        constexpr std::uint64_t keepalive_interval_us = 29ULL * 1000000ULL;
        constexpr std::uint64_t delayed_ack_us = 20000ULL; // 20 ms
        constexpr std::uint64_t max_tick_sleep_ms = 50U;
        constexpr std::uint32_t duplicate_acks_before_resend = 3U;
        constexpr double max_cwnd_increase_bytes_per_rtt = 3000.0;
        constexpr std::uint32_t min_window_bytes = 2U * 1200U;
        constexpr std::size_t max_reset_rate_per_window = 1000U;
        constexpr std::uint64_t reset_window_us = 10ULL * 1000000ULL;
        constexpr std::size_t max_recycled_buffers = 512U;

        struct ByteRing
        {
                std::vector<std::byte> storage_;
                std::size_t head_ = 0U;
                std::size_t size_ = 0U;

                [[nodiscard]] auto empty() const noexcept -> bool { return size_ == 0U; }
                [[nodiscard]] auto size() const noexcept -> std::size_t { return size_; }

                auto clear() noexcept -> void
                {
                    head_ = 0U;
                    size_ = 0U;
                }

                auto reserveCapacity(std::size_t cap) -> void
                {
                    if (cap <= storage_.size())
                    {
                        return;
                    }
                    std::vector<std::byte> next(cap);
                    if (size_ > 0U)
                    {
                        const std::size_t first = std::min(size_, storage_.size() - head_);
                        std::memcpy(next.data(), storage_.data() + head_, first);
                        if (first < size_)
                        {
                            std::memcpy(next.data() + first, storage_.data(), size_ - first);
                        }
                    }
                    storage_ = std::move(next);
                    head_ = 0U;
                }

                auto push(std::span<const std::byte> data) -> void
                {
                    if (data.empty())
                    {
                        return;
                    }
                    const std::size_t needed = size_ + data.size();
                    if (needed > storage_.size())
                    {
                        const std::size_t grown =
                            std::max(needed, std::max<std::size_t>(65536U, storage_.size() * 2U));
                        reserveCapacity(grown);
                    }
                    const std::size_t cap = storage_.size();
                    std::size_t tail = head_ + size_;
                    if (tail >= cap)
                    {
                        tail -= cap;
                    }
                    const std::size_t first = std::min(data.size(), cap - tail);
                    std::memcpy(storage_.data() + tail, data.data(), first);
                    if (first < data.size())
                    {
                        std::memcpy(storage_.data(), data.data() + first, data.size() - first);
                    }
                    size_ += data.size();
                }

                auto pop(std::span<std::byte> dst) noexcept -> std::size_t
                {
                    const std::size_t n = std::min(dst.size(), size_);
                    if (n == 0U)
                    {
                        return 0U;
                    }
                    const std::size_t cap = storage_.size();
                    const std::size_t first = std::min(n, cap - head_);
                    std::memcpy(dst.data(), storage_.data() + head_, first);
                    if (first < n)
                    {
                        std::memcpy(dst.data() + first, storage_.data(), n - first);
                    }
                    head_ += n;
                    if (head_ >= cap)
                    {
                        head_ -= cap;
                    }
                    size_ -= n;
                    if (size_ == 0U)
                    {
                        head_ = 0U;
                    }
                    return n;
                }
        };

        auto nowMicros() noexcept -> std::uint64_t
        {
            return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                                                  Clock::now().time_since_epoch())
                                                  .count());
        }

        auto nowMicros32() noexcept -> std::uint32_t
        {
            return static_cast<std::uint32_t>(nowMicros());
        }

        struct DelayHistory
        {
                std::uint32_t delay_base_ = 0U;
                std::array<std::uint32_t, cur_delay_size> cur_hist_{};
                std::size_t cur_idx_ = 0U;
                std::array<std::uint32_t, delay_base_history_len> base_hist_{};
                std::size_t base_idx_ = 0U;
                std::uint64_t base_time_us_ = 0U;
                bool initialized_ = false;

                auto clear() noexcept -> void
                {
                    delay_base_ = 0U;
                    cur_hist_.fill(0U);
                    cur_idx_ = 0U;
                    base_hist_.fill(0U);
                    base_idx_ = 0U;
                    base_time_us_ = 0U;
                    initialized_ = false;
                }

                auto addSample(std::uint32_t sample_us, std::uint64_t now_us) noexcept
                    -> std::uint32_t
                {
                    if (!initialized_)
                    {
                        initialized_ = true;
                        delay_base_ = sample_us;
                        base_hist_.fill(sample_us);
                        cur_hist_.fill(0U);
                        base_time_us_ = now_us;
                        return 0U;
                    }

                    if (now_us >= base_time_us_ + delay_base_step_us)
                    {
                        base_time_us_ = now_us;
                        base_idx_ = (base_idx_ + 1U) % delay_base_history_len;
                        base_hist_[base_idx_] = sample_us;
                        delay_base_ = base_hist_[0];
                        for (std::size_t i = 1U; i < delay_base_history_len; ++i)
                        {
                            if (utpTimeDiff(base_hist_[i], delay_base_) < 0)
                            {
                                delay_base_ = base_hist_[i];
                            }
                        }
                    }
                    else if (utpTimeDiff(sample_us, delay_base_) < 0)
                    {
                        delay_base_ = sample_us;
                        base_hist_[base_idx_] = sample_us;
                    }

                    const std::int32_t diff = utpTimeDiff(sample_us, delay_base_);
                    const std::uint32_t norm = diff > 0 ? static_cast<std::uint32_t>(diff) : 0U;
                    cur_hist_[cur_idx_] = norm;
                    cur_idx_ = (cur_idx_ + 1U) % cur_delay_size;
                    return *std::min_element(cur_hist_.begin(), cur_hist_.end());
                }
        };

        struct ConnKey
        {
                udp::endpoint remote_;
                std::uint16_t recv_id_ = 0U;

                auto operator<(const ConnKey& other) const noexcept -> bool
                {
                    if (recv_id_ != other.recv_id_)
                    {
                        return recv_id_ < other.recv_id_;
                    }
                    if (remote_.port() != other.remote_.port())
                    {
                        return remote_.port() < other.remote_.port();
                    }
                    return remote_.address() < other.remote_.address();
                }
        };

        enum class ConnState : std::uint8_t
        {
            syn_sent,
            connected,
            fin_sent,
            closed,
            reset,
        };

        struct OutPacket
        {
                std::uint16_t seq_ = 0U;
                bool is_syn_ = false;
                bool is_fin_ = false;
                std::size_t payload_offset_ = 0U;
                std::vector<std::byte> payload_;
                std::uint64_t time_sent_us_ = 0U;
                std::uint32_t transmissions_ = 0U;
                bool need_resend_ = false;
                bool sack_acked_ = false;

                [[nodiscard]] auto payloadLen() const noexcept -> std::size_t
                {
                    return payload_.size() > payload_offset_ ? payload_.size() - payload_offset_
                                                             : 0U;
                }

                [[nodiscard]] auto payloadSpan() const noexcept -> std::span<const std::byte>
                {
                    return payload_.size() > payload_offset_
                               ? std::span<const std::byte>(payload_).subspan(payload_offset_)
                               : std::span<const std::byte>{};
                }
        };

        struct PendingRead
        {
                asio::mutable_buffer buffer_;
                IoCompletionHandler handler_;
        };

        struct PendingWrite
        {
                asio::const_buffer buffer_;
                asio::const_buffer buffer2_;
                std::vector<asio::const_buffer> extra_;
                IoCompletionHandler handler_;
        };

    } // namespace

    struct UtpContext::Impl : std::enable_shared_from_this<UtpContext::Impl>
    {
            struct UtpConnection;
            struct UtpStreamAdapter;

            UtpOptions options_;
            co::executor executor_;
            udp::socket sock_v4_;
            udp::socket sock_v6_;
            asio::steady_timer timer_;
            std::map<ConnKey, std::shared_ptr<UtpConnection>> connections_;
            std::deque<std::shared_ptr<UtpConnection>> accept_queue_;
            std::deque<asio::any_completion_handler<void(boost::system::error_code,
                                                         std::shared_ptr<UtpConnection>)>>
                accept_waiters_;
            struct PendingDatagram
            {
                    udp::endpoint remote_;
                    std::vector<std::byte> bytes_;
            };
            std::deque<PendingDatagram> send_queue_v4_;
            std::deque<PendingDatagram> send_queue_v6_;
            std::vector<std::vector<std::byte>> free_bufs_;
            std::vector<std::shared_ptr<UtpConnection>> timer_snapshot_;
            std::vector<std::shared_ptr<UtpConnection>> pending_ack_conns_;
            std::vector<std::shared_ptr<UtpConnection>> pending_ack_scratch_;
            std::uint64_t timer_due_us_ = 0U;
            bool sending_v4_ = false;
            bool sending_v6_ = false;
            bool open_ = false;
            bool shutting_down_ = false;
            std::optional<co::promise<void>> recv_task_v4_;
            std::optional<co::promise<void>> recv_task_v6_;
            std::optional<co::promise<void>> send_task_v4_;
            std::optional<co::promise<void>> send_task_v6_;
            std::optional<co::promise<void>> timer_task_;
            std::mt19937 rng_{std::random_device{}()};
            std::uint64_t reset_window_start_us_ = 0U;
            std::size_t resets_in_window_ = 0U;
            UtpStats stats_;

            explicit Impl(UtpOptions options)
                : options_(std::move(options)), executor_(co::this_thread::get_executor()),
                  sock_v4_(executor_), sock_v6_(executor_), timer_(executor_)
            {
            }

            auto allocBuf() -> std::vector<std::byte>
            {
                if (!free_bufs_.empty())
                {
                    auto buf = std::move(free_bufs_.back());
                    free_bufs_.pop_back();
                    buf.clear();
                    return buf;
                }
                std::vector<std::byte> buf;
                buf.reserve(options_.max_payload_size_ + 64U);
                return buf;
            }

            auto recycleBuf(std::vector<std::byte> buf) noexcept -> void
            {
                if (free_bufs_.size() < max_recycled_buffers)
                {
                    buf.clear();
                    free_bufs_.push_back(std::move(buf));
                }
            }

            auto enqueueDatagram(const udp::endpoint& remote, std::vector<std::byte> bytes) -> void
            {
                if (!open_ || shutting_down_)
                {
                    recycleBuf(std::move(bytes));
                    return;
                }
                const bool is_v6 = remote.address().is_v6();
                if (is_v6 && !sock_v6_.is_open())
                {
                    recycleBuf(std::move(bytes));
                    return;
                }
                auto& sock = is_v6 ? sock_v6_ : sock_v4_;
                auto& queue = is_v6 ? send_queue_v6_ : send_queue_v4_;
                auto& sending = is_v6 ? sending_v6_ : sending_v4_;
                if (!sending && queue.empty())
                {
                    boost::system::error_code ec;
                    (void)sock.send_to(asio::buffer(bytes), remote, 0, ec);
                    if (ec != asio::error::would_block && ec != asio::error::try_again)
                    {
                        recycleBuf(std::move(bytes));
                        ++stats_.packets_sent_;
                        return;
                    }
                }
                queue.push_back({remote, std::move(bytes)});
                if (!sending)
                {
                    sending = true;
                    if (is_v6)
                    {
                        send_task_v6_.emplace(sendLoop(true));
                    }
                    else
                    {
                        send_task_v4_.emplace(sendLoop(false));
                    }
                }
                ++stats_.packets_sent_;
            }

            auto sendLoop(bool is_v6) -> co::promise<void>
            {
                auto& queue = is_v6 ? send_queue_v6_ : send_queue_v4_;
                auto& sock = is_v6 ? sock_v6_ : sock_v4_;
                auto& sending = is_v6 ? sending_v6_ : sending_v4_;
                while (!queue.empty() && !shutting_down_ && sock.is_open())
                {
                    auto pkt = std::move(queue.front());
                    queue.pop_front();
                    boost::system::error_code ec;
                    (void)sock.send_to(asio::buffer(pkt.bytes_), pkt.remote_, 0, ec);
                    if (ec == asio::error::would_block || ec == asio::error::try_again)
                    {
                        auto [aec, n] = co_await co::as_tuple(
                            sock.async_send_to(asio::buffer(pkt.bytes_), pkt.remote_, co::use_op));
                        (void)aec;
                        (void)n;
                    }
                    recycleBuf(std::move(pkt.bytes_));
                }
                while (!queue.empty())
                {
                    recycleBuf(std::move(queue.front().bytes_));
                    queue.pop_front();
                }
                sending = false;
            }

            auto sendReset(const udp::endpoint& remote, std::uint16_t conn_id, std::uint16_t ack_nr)
                -> void
            {
                const auto now_us = nowMicros();
                if (now_us >= reset_window_start_us_ + reset_window_us)
                {
                    reset_window_start_us_ = now_us;
                    resets_in_window_ = 0U;
                }
                if (resets_in_window_ >= max_reset_rate_per_window)
                {
                    return;
                }
                ++resets_in_window_;
                ++stats_.resets_sent_;

                UtpHeader hdr;
                hdr.type_ = UtpPacketType::reset;
                hdr.conn_id_ = conn_id;
                hdr.timestamp_us_ = static_cast<std::uint32_t>(now_us);
                hdr.ack_nr_ = ack_nr;
                auto buf = allocBuf();
                encodeUtpPacket(hdr, {}, {}, buf);
                enqueueDatagram(remote, std::move(buf));
            }

            auto wakeTimer(std::uint64_t due_us = 0U) noexcept -> void
            {
                if (shutting_down_)
                {
                    return;
                }
                if (due_us != 0U && timer_due_us_ != 0U && due_us >= timer_due_us_)
                {
                    return;
                }
                timer_due_us_ = due_us;
                timer_.cancel();
            }

            auto flushPendingAcks() -> void;

            auto pickRecvId(const udp::endpoint& remote) -> std::uint16_t
            {
                std::uniform_int_distribution<std::uint16_t> dist(1U, 65534U);
                for (int i = 0; i < 64; ++i)
                {
                    const auto candidate = dist(rng_);
                    if (!connections_.contains({remote, candidate}))
                    {
                        return candidate;
                    }
                }
                return dist(rng_);
            }

            auto initialSeq() -> std::uint16_t
            {
                std::uniform_int_distribution<std::uint16_t> dist(1U, 65534U);
                return dist(rng_);
            }

            auto recvLoop(bool is_v6) -> co::promise<void>;
            auto timerLoop() -> co::promise<void>;
            auto handleDatagram(const udp::endpoint& remote, std::span<const std::byte> data)
                -> void;
            auto deliverAccepted(std::shared_ptr<UtpConnection> conn) -> void;
            auto removeConnection(const ConnKey& key) noexcept -> void;
    };

    struct UtpContext::Impl::UtpConnection : std::enable_shared_from_this<UtpConnection>
    {
            std::weak_ptr<UtpContext::Impl> ctx_;
            ConnKey key_;
            std::uint16_t send_id_ = 0U;
            ConnState state_ = ConnState::syn_sent;
            std::uint16_t seq_nr_ = 1U;
            std::uint16_t ack_nr_ = 0U;
            std::uint16_t syn_seq_nr_ = 0U;
            std::uint16_t eof_seq_nr_ = 0U;
            bool got_fin_ = false;
            bool remote_eof_ = false;
            bool local_closed_ = false;
            bool fin_queued_ = false;
            bool is_accepted_ = false;
            boost::system::error_code fatal_ec_;

            std::size_t max_payload_ = 1200U;
            bool pmtud_enabled_ = false;
            std::size_t mtu_floor_ = 1200U;
            std::size_t mtu_ceiling_ = 1200U;
            bool mtu_probe_in_flight_ = false;
            std::uint16_t mtu_probe_seq_ = 0U;
            std::size_t mtu_probe_size_ = 0U;
            unsigned mtu_probe_losses_ = 0U;
            std::size_t recv_window_max_ = 1024U * 1024U;
            std::size_t max_send_buf_ = 1024U * 1024U;
            std::uint32_t target_delay_us_ = 100000U;
            std::uint32_t max_retransmissions_ = 8U;
            std::uint32_t min_rto_ms_ = 100U;
            std::uint32_t max_rto_ms_ = 60000U;

            std::uint32_t peer_wnd_ = 65536U;
            double cwnd_ = 3.0 * 1200.0;
            std::uint32_t reply_micro_ = 0U;
            DelayHistory our_hist_;

            // RFC 6298 RTT estimation (microseconds).
            bool rtt_initialized_ = false;
            double srtt_us_ = 0.0;
            double rttvar_us_ = 0.0;
            std::uint32_t rto_ms_ = 500U;

            std::uint64_t last_sent_us_ = 0U;
            std::uint64_t last_recv_us_ = 0U;
            bool delayed_ack_pending_ = false;
            bool ack_queued_ = false;
            std::uint64_t delayed_ack_due_us_ = 0U;
            std::uint32_t unacked_recv_packets_ = 0U;
            std::uint32_t duplicate_acks_ = 0U;
            std::vector<std::byte> sack_scratch_;

            std::deque<OutPacket> outgoing_;
            std::size_t bytes_in_flight_ = 0U;
            ByteRing send_buf_;
            ByteRing recv_buf_;
            std::deque<std::optional<std::vector<std::byte>>> reorder_buf_;

            std::optional<asio::any_completion_handler<void(boost::system::error_code)>>
                connect_waiter_;
            std::optional<PendingRead> pending_read_;
            std::optional<PendingWrite> pending_write_;

            UtpConnection(std::shared_ptr<UtpContext::Impl> ctx, ConnKey key, std::uint16_t send_id)
                : ctx_(ctx), key_(key), send_id_(send_id),
                  max_payload_(std::max<std::size_t>(64U, ctx->options_.max_payload_size_)),
                  recv_window_max_(std::max<std::size_t>(4096U, ctx->options_.recv_window_bytes_)),
                  max_send_buf_(std::max<std::size_t>(4096U, ctx->options_.max_send_buffer_bytes_)),
                  target_delay_us_(ctx->options_.target_delay_us_),
                  max_retransmissions_(ctx->options_.max_retransmissions_),
                  min_rto_ms_(ctx->options_.min_rto_ms_), max_rto_ms_(ctx->options_.max_rto_ms_),
                  cwnd_(std::max<double>(static_cast<double>(min_window_bytes),
                                         3.0 * static_cast<double>(max_payload_))),
                  rto_ms_(std::clamp(ctx->options_.initial_rto_ms_, min_rto_ms_, max_rto_ms_))
            {
                const auto now = nowMicros();
                last_sent_us_ = now;
                last_recv_us_ = now;
                mtu_floor_ = max_payload_;
                if (ctx->options_.enable_pmtud_ && (ctx->options_.max_payload_size_ >= 1200U ||
                                                    ctx->options_.pmtud_max_payload_ > 0U))
                {
                    const std::size_t default_cap = key_.remote_.address().is_v6() ? 1432U : 1452U;
                    const std::size_t cap = ctx->options_.pmtud_max_payload_ > 0U
                                                ? ctx->options_.pmtud_max_payload_
                                                : default_cap;
                    mtu_ceiling_ = std::max(mtu_floor_, std::min<std::size_t>(cap, 1900U));
                    pmtud_enabled_ = (mtu_ceiling_ > mtu_floor_ + 16U);
                }
                else
                {
                    mtu_ceiling_ = mtu_floor_;
                }
            }

            [[nodiscard]] auto advertisedWindow() const noexcept -> std::uint32_t
            {
                if (recv_buf_.size() >= recv_window_max_)
                {
                    return 0U;
                }
                const std::size_t avail = recv_window_max_ - recv_buf_.size();
                return static_cast<std::uint32_t>(
                    std::min<std::size_t>(avail, std::numeric_limits<std::uint32_t>::max()));
            }

            [[nodiscard]] auto effectiveWindow() const noexcept -> std::size_t
            {
                const auto cwnd_bytes = static_cast<std::size_t>(std::max<double>(0.0, cwnd_));
                return std::min<std::size_t>(cwnd_bytes, static_cast<std::size_t>(peer_wnd_));
            }

            auto buildSackBits(std::vector<std::byte>& sack) const -> void
            {
                sack.clear();
                std::size_t highest = 0U;
                bool any = false;
                for (std::size_t i = 1U; i < reorder_buf_.size() && i <= 256U; ++i)
                {
                    if (reorder_buf_[i].has_value())
                    {
                        highest = i;
                        any = true;
                    }
                }
                if (!any)
                {
                    return;
                }
                // Bit k corresponds to ack_nr + 2 + k (reorder_buf_[1 + k]).
                const std::size_t bit_count = highest;
                const std::size_t byte_count = ((bit_count + 31U) / 32U) * 4U;
                sack.assign(byte_count, std::byte{0});
                for (std::size_t i = 1U; i <= highest; ++i)
                {
                    if (reorder_buf_[i].has_value())
                    {
                        const std::size_t k = i - 1U;
                        const std::size_t b_idx = k / 8U;
                        const std::uint8_t mask = static_cast<std::uint8_t>(1U << (k % 8U));
                        sack[b_idx] = static_cast<std::byte>(
                            std::to_integer<std::uint8_t>(sack[b_idx]) | mask);
                    }
                }
            }

            auto sendRaw(UtpPacketType type, std::uint16_t seq, std::span<const std::byte> payload,
                         bool include_sack) -> void
            {
                auto ctx = ctx_.lock();
                if (!ctx)
                {
                    return;
                }
                const auto now = nowMicros();
                UtpHeader hdr;
                hdr.type_ = type;
                hdr.conn_id_ = (type == UtpPacketType::syn) ? key_.recv_id_ : send_id_;
                hdr.timestamp_us_ = static_cast<std::uint32_t>(now);
                hdr.timestamp_diff_us_ = reply_micro_;
                hdr.wnd_size_ = advertisedWindow();
                hdr.seq_nr_ = seq;
                hdr.ack_nr_ = ack_nr_;

                sack_scratch_.clear();
                if (include_sack && type != UtpPacketType::syn && type != UtpPacketType::reset)
                {
                    buildSackBits(sack_scratch_);
                }
                auto buf = ctx->allocBuf();
                encodeUtpPacket(hdr, sack_scratch_, payload, buf);
                ctx->enqueueDatagram(key_.remote_, std::move(buf));
                last_sent_us_ = now;
            }

            auto sendAck() -> void
            {
                delayed_ack_pending_ = false;
                unacked_recv_packets_ = 0U;
                sendRaw(UtpPacketType::state, seq_nr_, {}, true);
            }

            auto scheduleDelayedAck(std::uint64_t now_us) -> void
            {
                ++unacked_recv_packets_;
                if (unacked_recv_packets_ >= 16U || !reorder_buf_.empty())
                {
                    sendAck();
                    return;
                }
                if (!delayed_ack_pending_)
                {
                    delayed_ack_pending_ = true;
                    delayed_ack_due_us_ = now_us + delayed_ack_us;
                }
                if (unacked_recv_packets_ >= 2U)
                {
                    if (!ack_queued_)
                    {
                        if (auto ctx = ctx_.lock())
                        {
                            ack_queued_ = true;
                            ctx->pending_ack_conns_.push_back(shared_from_this());
                        }
                    }
                }
                else if (auto ctx = ctx_.lock())
                {
                    ctx->wakeTimer(delayed_ack_due_us_);
                }
            }

            auto updateRtt(std::uint64_t rtt_sample_us) noexcept -> void
            {
                const double sample =
                    static_cast<double>(std::max<std::uint64_t>(100U, rtt_sample_us));
                if (!rtt_initialized_)
                {
                    rtt_initialized_ = true;
                    srtt_us_ = sample;
                    rttvar_us_ = sample * 0.5;
                }
                else
                {
                    const double err = std::abs(srtt_us_ - sample);
                    rttvar_us_ = 0.75 * rttvar_us_ + 0.25 * err;
                    srtt_us_ = 0.875 * srtt_us_ + 0.125 * sample;
                }
                const double rto_us = srtt_us_ + std::max(100000.0, 4.0 * rttvar_us_);
                rto_ms_ = std::clamp(static_cast<std::uint32_t>(rto_us / 1000.0), min_rto_ms_,
                                     max_rto_ms_);
            }

            auto applyLedbat(std::size_t bytes_acked, std::uint32_t delay_sample_us,
                             std::uint64_t now_us) noexcept -> void
            {
                if (bytes_acked == 0U || delay_sample_us == 0U)
                {
                    return;
                }
                const std::uint32_t queuing_delay = our_hist_.addSample(delay_sample_us, now_us);
                const double off_target =
                    static_cast<double>(target_delay_us_) - static_cast<double>(queuing_delay);
                const double delay_factor = off_target / static_cast<double>(target_delay_us_);
                const double max_w = std::max<double>(static_cast<double>(min_window_bytes), cwnd_);
                const double window_factor = static_cast<double>(bytes_acked) / max_w;
                double scaled_gain = max_cwnd_increase_bytes_per_rtt * delay_factor * window_factor;
                // Cap growth per ACK to avoid bursts when exiting idle/slow start.
                scaled_gain = std::min(scaled_gain, static_cast<double>(bytes_acked));
                cwnd_ = std::clamp(cwnd_ + scaled_gain, static_cast<double>(min_window_bytes),
                                   static_cast<double>(recv_window_max_));
            }

            auto sendSyn() -> void
            {
                const auto now = nowMicros();
                OutPacket pkt;
                pkt.seq_ = seq_nr_;
                pkt.is_syn_ = true;
                pkt.time_sent_us_ = now;
                pkt.transmissions_ = 1U;
                syn_seq_nr_ = seq_nr_;
                ++seq_nr_;
                outgoing_.push_back(std::move(pkt));
                sendRaw(UtpPacketType::syn, syn_seq_nr_, {}, false);
                if (auto ctx = ctx_.lock())
                {
                    ctx->wakeTimer();
                }
            }

            auto sendDataPacket(OutPacket& pkt, std::uint64_t now_us) -> void
            {
                auto ctx = ctx_.lock();
                if (!ctx || !ctx->open_ || ctx->shutting_down_)
                {
                    return;
                }
                const bool is_v6 = key_.remote_.address().is_v6();
                if (is_v6 && !ctx->sock_v6_.is_open())
                {
                    return;
                }
                UtpHeader hdr;
                hdr.type_ = UtpPacketType::data;
                hdr.conn_id_ = send_id_;
                hdr.timestamp_us_ = static_cast<std::uint32_t>(now_us);
                hdr.timestamp_diff_us_ = reply_micro_;
                hdr.wnd_size_ = advertisedWindow();
                hdr.seq_nr_ = pkt.seq_;
                hdr.ack_nr_ = ack_nr_;

                sack_scratch_.clear();
                buildSackBits(sack_scratch_);
                auto& sock = is_v6 ? ctx->sock_v6_ : ctx->sock_v4_;
                auto& queue = is_v6 ? ctx->send_queue_v6_ : ctx->send_queue_v4_;
                auto& sending = is_v6 ? ctx->sending_v6_ : ctx->sending_v4_;
                if (sack_scratch_.empty() && pkt.payload_offset_ == utp_header_size && !sending &&
                    queue.empty())
                {
                    encodeUtpHeader(hdr, false,
                                    std::span<std::byte, utp_header_size>(pkt.payload_.data(),
                                                                          utp_header_size));
                    boost::system::error_code ec;
                    (void)sock.send_to(asio::buffer(pkt.payload_), key_.remote_, 0, ec);
                    last_sent_us_ = now_us;
                    if (ec != asio::error::would_block && ec != asio::error::try_again)
                    {
                        ++ctx->stats_.packets_sent_;
                        return;
                    }
                    auto copy = ctx->allocBuf();
                    copy.assign(pkt.payload_.begin(), pkt.payload_.end());
                    ctx->enqueueDatagram(key_.remote_, std::move(copy));
                    return;
                }

                auto buf = ctx->allocBuf();
                encodeUtpPacket(hdr, sack_scratch_, pkt.payloadSpan(), buf);
                ctx->enqueueDatagram(key_.remote_, std::move(buf));
                last_sent_us_ = now_us;
            }

            auto flushOutgoing() -> void
            {
                const auto now = nowMicros();
                // 1. Retransmit packets marked for resend (SACK / dup-ack / timeout).
                for (auto& pkt : outgoing_)
                {
                    if (!pkt.need_resend_ || pkt.sack_acked_)
                    {
                        continue;
                    }
                    pkt.need_resend_ = false;
                    pkt.time_sent_us_ = now;
                    ++pkt.transmissions_;
                    if (auto ctx = ctx_.lock())
                    {
                        ++ctx->stats_.retransmissions_;
                    }
                    if (pkt.is_syn_)
                    {
                        sendRaw(UtpPacketType::syn, pkt.seq_, {}, false);
                    }
                    else if (pkt.is_fin_)
                    {
                        sendRaw(UtpPacketType::fin, pkt.seq_, {}, true);
                    }
                    else
                    {
                        sendDataPacket(pkt, now);
                    }
                }

                // 2. Packetize queued application bytes up to the effective window.
                if (state_ == ConnState::connected || state_ == ConnState::fin_sent)
                {
                    const std::size_t eff_wnd = effectiveWindow();
                    while (!send_buf_.empty() && outgoing_.size() < max_outgoing_packets &&
                           bytes_in_flight_ < eff_wnd)
                    {
                        const std::size_t avail = eff_wnd - bytes_in_flight_;
                        std::size_t target_payload = max_payload_;
                        bool is_mtu_probe = false;
                        if (pmtud_enabled_ && !mtu_probe_in_flight_ &&
                            mtu_ceiling_ > mtu_floor_ + 16U)
                        {
                            const std::size_t probe =
                                ((mtu_floor_ + mtu_ceiling_) / 2U) & ~std::size_t{7U};
                            if (probe > mtu_floor_ && send_buf_.size() >= probe && avail >= probe)
                            {
                                target_payload = probe;
                                is_mtu_probe = true;
                            }
                        }
                        const std::size_t chunk =
                            std::min({send_buf_.size(), target_payload, avail});
                        if (chunk == 0U)
                        {
                            break;
                        }
                        OutPacket pkt;
                        pkt.seq_ = seq_nr_++;
                        if (is_mtu_probe && chunk > mtu_floor_)
                        {
                            mtu_probe_in_flight_ = true;
                            mtu_probe_seq_ = pkt.seq_;
                            mtu_probe_size_ = chunk;
                        }
                        if (auto ctx = ctx_.lock())
                        {
                            pkt.payload_ = ctx->allocBuf();
                        }
                        pkt.payload_offset_ = utp_header_size;
                        pkt.payload_.resize(utp_header_size + chunk);
                        static_cast<void>(
                            send_buf_.pop(std::span(pkt.payload_).subspan(utp_header_size, chunk)));
                        pkt.time_sent_us_ = now;
                        pkt.transmissions_ = 1U;
                        bytes_in_flight_ += chunk;
                        sendDataPacket(pkt, now);
                        outgoing_.push_back(std::move(pkt));
                    }

                    // 3. Emit deferred FIN once all queued payload bytes have been sent.
                    if (local_closed_ && !fin_queued_ && send_buf_.empty() &&
                        outgoing_.size() < max_outgoing_packets)
                    {
                        fin_queued_ = true;
                        state_ = ConnState::fin_sent;
                        OutPacket fin_pkt;
                        fin_pkt.seq_ = seq_nr_++;
                        fin_pkt.is_fin_ = true;
                        fin_pkt.time_sent_us_ = now;
                        fin_pkt.transmissions_ = 1U;
                        sendRaw(UtpPacketType::fin, fin_pkt.seq_, {}, true);
                        outgoing_.push_back(std::move(fin_pkt));
                    }
                }
            }

            auto completeConnect(boost::system::error_code ec) -> void
            {
                if (!connect_waiter_)
                {
                    return;
                }
                auto h = std::move(*connect_waiter_);
                connect_waiter_.reset();
                if (auto ctx = ctx_.lock())
                {
                    asio::post(ctx->executor_, [h = std::move(h), ec]() mutable -> void { h(ec); });
                }
            }

            auto tryCompleteRead() -> void
            {
                if (!pending_read_)
                {
                    return;
                }
                auto ctx = ctx_.lock();
                if (!ctx)
                {
                    return;
                }
                if (!recv_buf_.empty())
                {
                    const auto avail_before = advertisedWindow();
                    auto pr = std::move(*pending_read_);
                    pending_read_.reset();
                    const std::size_t n = recv_buf_.pop(std::span<std::byte>(
                        static_cast<std::byte*>(pr.buffer_.data()), pr.buffer_.size()));
                    if (avail_before < max_payload_ && advertisedWindow() >= max_payload_ &&
                        state_ == ConnState::connected)
                    {
                        sendAck();
                    }
                    asio::post(ctx->executor_, [h = std::move(pr.handler_), n]() mutable -> void
                               { h(boost::system::error_code{}, n); });
                    return;
                }
                if (remote_eof_)
                {
                    auto pr = std::move(*pending_read_);
                    pending_read_.reset();
                    asio::post(ctx->executor_, [h = std::move(pr.handler_)]() mutable -> void
                               { h(asio::error::eof, 0U); });
                    return;
                }
                if (fatal_ec_)
                {
                    auto pr = std::move(*pending_read_);
                    pending_read_.reset();
                    const auto ec = fatal_ec_;
                    asio::post(ctx->executor_,
                               [h = std::move(pr.handler_), ec]() mutable -> void { h(ec, 0U); });
                }
            }

            auto tryCompleteWrite() -> void
            {
                if (!pending_write_)
                {
                    return;
                }
                auto ctx = ctx_.lock();
                if (!ctx)
                {
                    return;
                }
                if (fatal_ec_ || local_closed_ || state_ == ConnState::closed ||
                    state_ == ConnState::reset)
                {
                    auto pw = std::move(*pending_write_);
                    pending_write_.reset();
                    const auto ec = fatal_ec_ ? fatal_ec_ : asio::error::broken_pipe;
                    asio::post(ctx->executor_,
                               [h = std::move(pw.handler_), ec]() mutable -> void { h(ec, 0U); });
                    return;
                }
                if (send_buf_.size() < max_send_buf_)
                {
                    auto pw = std::move(*pending_write_);
                    pending_write_.reset();
                    const std::size_t space = max_send_buf_ - send_buf_.size();
                    std::size_t n = 0U;
                    if (!pw.extra_.empty())
                    {
                        for (const auto& b : pw.extra_)
                        {
                            if (n >= space)
                                break;
                            const std::size_t take = std::min(b.size(), space - n);
                            send_buf_.push(std::span<const std::byte>(
                                static_cast<const std::byte*>(b.data()), take));
                            n += take;
                            if (take < b.size())
                                break;
                        }
                    }
                    else
                    {
                        const std::size_t n1 = std::min(pw.buffer_.size(), space);
                        send_buf_.push(std::span<const std::byte>(
                            static_cast<const std::byte*>(pw.buffer_.data()), n1));
                        std::size_t n2 = 0U;
                        if (n1 == pw.buffer_.size() && pw.buffer2_.size() > 0U && n1 < space)
                        {
                            n2 = std::min(pw.buffer2_.size(), space - n1);
                            send_buf_.push(std::span<const std::byte>(
                                static_cast<const std::byte*>(pw.buffer2_.data()), n2));
                        }
                        n = n1 + n2;
                    }
                    flushOutgoing();
                    asio::post(ctx->executor_, [h = std::move(pw.handler_), n]() mutable -> void
                               { h(boost::system::error_code{}, n); });
                }
            }

            auto fail(boost::system::error_code ec) -> void
            {
                if (state_ == ConnState::closed || state_ == ConnState::reset)
                {
                    return;
                }
                fatal_ec_ = ec;
                state_ = ConnState::reset;
                if (auto ctx = ctx_.lock())
                {
                    for (auto& pkt : outgoing_)
                    {
                        if (!pkt.payload_.empty())
                        {
                            ctx->recycleBuf(std::move(pkt.payload_));
                        }
                    }
                }
                outgoing_.clear();
                bytes_in_flight_ = 0U;
                send_buf_.clear();
                completeConnect(ec);
                tryCompleteRead();
                tryCompleteWrite();
                if (auto ctx = ctx_.lock())
                {
                    ctx->removeConnection(key_);
                }
            }

            auto processAcks(std::uint16_t ack_nr, std::span<const std::byte> sack_bits,
                             std::uint32_t delay_sample_us, std::uint64_t now_us) -> bool
            {
                bool acked_any = false;
                std::size_t bytes_acked = 0U;
                while (!outgoing_.empty() && utpSeqLessOrEqual(outgoing_.front().seq_, ack_nr))
                {
                    auto& front = outgoing_.front();
                    if (front.transmissions_ == 1U && now_us >= front.time_sent_us_)
                    {
                        updateRtt(now_us - front.time_sent_us_);
                    }
                    if (mtu_probe_in_flight_ && front.seq_ == mtu_probe_seq_)
                    {
                        if (front.transmissions_ == 1U && mtu_probe_size_ > mtu_floor_)
                        {
                            mtu_floor_ = mtu_probe_size_;
                            max_payload_ = mtu_floor_;
                            mtu_probe_losses_ = 0U;
                        }
                        mtu_probe_in_flight_ = false;
                        if (mtu_ceiling_ <= mtu_floor_ + 16U)
                            pmtud_enabled_ = false;
                    }
                    if (!front.is_syn_ && !front.is_fin_)
                    {
                        const auto plen = front.payloadLen();
                        bytes_acked += plen;
                        bytes_in_flight_ -= std::min(bytes_in_flight_, plen);
                    }
                    const bool was_fin = front.is_fin_;
                    if (!front.payload_.empty())
                    {
                        if (auto ctx = ctx_.lock())
                        {
                            ctx->recycleBuf(std::move(front.payload_));
                        }
                    }
                    outgoing_.pop_front();
                    acked_any = true;
                    if (was_fin && outgoing_.empty() && state_ == ConnState::fin_sent)
                    {
                        state_ = ConnState::closed;
                        if (remote_eof_)
                        {
                            if (auto ctx = ctx_.lock())
                            {
                                ctx->removeConnection(key_);
                            }
                        }
                    }
                }

                if (acked_any)
                {
                    duplicate_acks_ = 0U;
                    applyLedbat(bytes_acked, delay_sample_us, now_us);
                }

                // Process SACK extension bits: bit k marks ack_nr + 2 + k.
                bool new_sack = false;
                if (!sack_bits.empty() && !outgoing_.empty())
                {
                    const auto base_seq = outgoing_.front().seq_;
                    const std::size_t max_bits = sack_bits.size() * 8U;
                    for (std::size_t k = 0U; k < max_bits; ++k)
                    {
                        const auto byte_val = std::to_integer<std::uint8_t>(sack_bits[k / 8U]);
                        if ((byte_val & (1U << (k % 8U))) == 0U)
                        {
                            continue;
                        }
                        const auto sack_seq = static_cast<std::uint16_t>(ack_nr + 2U + k);
                        const auto diff = utpSeqDiff(sack_seq, base_seq);
                        if (diff >= 0 && static_cast<std::size_t>(diff) < outgoing_.size())
                        {
                            auto& pkt = outgoing_[static_cast<std::size_t>(diff)];
                            if (pkt.seq_ == sack_seq && !pkt.sack_acked_)
                            {
                                pkt.sack_acked_ = true;
                                new_sack = true;
                                if (pkt.transmissions_ == 1U && now_us >= pkt.time_sent_us_)
                                {
                                    updateRtt(now_us - pkt.time_sent_us_);
                                }
                            }
                        }
                    }

                    // Mark holes skipped by 3+ SACKed packets for fast resend.
                    std::size_t sacked_after = 0U;
                    for (auto it = outgoing_.rbegin(); it != outgoing_.rend(); ++it)
                    {
                        if (it->sack_acked_)
                        {
                            ++sacked_after;
                        }
                        else if (sacked_after >= duplicate_acks_before_resend && !it->need_resend_)
                        {
                            it->need_resend_ = true;
                            if (auto ctx = ctx_.lock())
                            {
                                ++ctx->stats_.fast_resends_;
                            }
                        }
                    }
                }
                if (new_sack)
                {
                    duplicate_acks_ = 0U;
                }
                return acked_any || new_sack;
            }

            auto deliverContiguous() -> void
            {
                while (!reorder_buf_.empty() && reorder_buf_.front().has_value())
                {
                    auto chunk = std::move(*reorder_buf_.front());
                    reorder_buf_.pop_front();
                    recv_buf_.push(chunk);
                    ack_nr_ = static_cast<std::uint16_t>(ack_nr_ + 1U);
                }
                if (got_fin_ && static_cast<std::uint16_t>(ack_nr_ + 1U) == eof_seq_nr_)
                {
                    ack_nr_ = eof_seq_nr_;
                    remote_eof_ = true;
                    sendAck();
                    if (state_ == ConnState::closed)
                    {
                        if (auto ctx = ctx_.lock())
                        {
                            ctx->removeConnection(key_);
                        }
                    }
                }
                tryCompleteRead();
            }

            auto onPacket(const UtpDecodedPacket& pkt) -> void
            {
                const auto now = nowMicros();
                const auto& hdr = pkt.header_;
                last_recv_us_ = now;
                if (hdr.timestamp_us_ != 0U)
                {
                    reply_micro_ = static_cast<std::uint32_t>(now) - hdr.timestamp_us_;
                }

                if (hdr.type_ == UtpPacketType::reset)
                {
                    fail(asio::error::connection_reset);
                    return;
                }

                if (state_ == ConnState::syn_sent)
                {
                    if ((hdr.type_ == UtpPacketType::state || hdr.type_ == UtpPacketType::data) &&
                        hdr.ack_nr_ == syn_seq_nr_)
                    {
                        peer_wnd_ = hdr.wnd_size_;
                        ack_nr_ = static_cast<std::uint16_t>(hdr.seq_nr_ - 1U);
                        if (!outgoing_.empty() && outgoing_.front().is_syn_)
                        {
                            if (now >= outgoing_.front().time_sent_us_)
                            {
                                updateRtt(now - outgoing_.front().time_sent_us_);
                            }
                            outgoing_.pop_front();
                        }
                        state_ = ConnState::connected;
                        completeConnect({});
                        if (hdr.type_ == UtpPacketType::data)
                        {
                            // Fall through to process piggybacked data.
                        }
                        else
                        {
                            flushOutgoing();
                            tryCompleteWrite();
                            return;
                        }
                    }
                    else
                    {
                        return;
                    }
                }

                peer_wnd_ = hdr.wnd_size_;
                const bool ack_progress =
                    processAcks(hdr.ack_nr_, pkt.sack_bits_, hdr.timestamp_diff_us_, now);

                if (hdr.type_ == UtpPacketType::state && !ack_progress && !outgoing_.empty())
                {
                    ++duplicate_acks_;
                    if (duplicate_acks_ >= duplicate_acks_before_resend)
                    {
                        duplicate_acks_ = 0U;
                        outgoing_.front().need_resend_ = true;
                        cwnd_ =
                            std::max<double>(static_cast<double>(min_window_bytes), cwnd_ * 0.5);
                        if (auto ctx = ctx_.lock())
                        {
                            ++ctx->stats_.fast_resends_;
                        }
                    }
                }

                if (hdr.type_ == UtpPacketType::data && !pkt.payload_.empty())
                {
                    const auto expected = static_cast<std::uint16_t>(ack_nr_ + 1U);
                    const std::int32_t diff = utpSeqDiff(hdr.seq_nr_, expected);
                    if (diff < 0)
                    {
                        // Duplicate already delivered; acknowledge immediately.
                        sendAck();
                    }
                    else if (static_cast<std::size_t>(diff) < max_reorder_packets)
                    {
                        const std::size_t idx = static_cast<std::size_t>(diff);
                        if (recv_buf_.size() + pkt.payload_.size() <= recv_window_max_)
                        {
                            if (diff == 0 && reorder_buf_.empty())
                            {
                                recv_buf_.push(pkt.payload_);
                                ack_nr_ = static_cast<std::uint16_t>(ack_nr_ + 1U);
                                if (got_fin_)
                                {
                                    deliverContiguous();
                                }
                                else
                                {
                                    tryCompleteRead();
                                }
                            }
                            else
                            {
                                if (reorder_buf_.size() <= idx)
                                {
                                    reorder_buf_.resize(idx + 1U);
                                }
                                if (!reorder_buf_[idx].has_value())
                                {
                                    reorder_buf_[idx].emplace(pkt.payload_.begin(),
                                                              pkt.payload_.end());
                                }
                                if (diff == 0)
                                {
                                    deliverContiguous();
                                }
                            }
                        }
                        scheduleDelayedAck(now);
                    }
                }
                else if (hdr.type_ == UtpPacketType::fin)
                {
                    const auto expected = static_cast<std::uint16_t>(ack_nr_ + 1U);
                    const std::int32_t diff = utpSeqDiff(hdr.seq_nr_, expected);
                    if (diff >= 0)
                    {
                        got_fin_ = true;
                        eof_seq_nr_ = hdr.seq_nr_;
                        if (diff == 0)
                        {
                            ack_nr_ = hdr.seq_nr_;
                            remote_eof_ = true;
                            tryCompleteRead();
                        }
                    }
                    sendAck();
                    if (remote_eof_ && state_ == ConnState::closed)
                    {
                        if (auto ctx = ctx_.lock())
                        {
                            ctx->removeConnection(key_);
                        }
                    }
                }

                flushOutgoing();
                tryCompleteWrite();
            }

            auto onTick(std::uint64_t now_us) -> std::uint64_t
            {
                if (state_ == ConnState::closed || state_ == ConnState::reset)
                {
                    return now_us + max_tick_sleep_ms * 1000ULL;
                }

                if (delayed_ack_pending_ && now_us >= delayed_ack_due_us_)
                {
                    sendAck();
                }

                if (!outgoing_.empty())
                {
                    const std::uint64_t rto_us = static_cast<std::uint64_t>(rto_ms_) * 1000ULL;
                    auto& oldest = outgoing_.front();
                    if (now_us >= oldest.time_sent_us_ + rto_us)
                    {
                        if (oldest.transmissions_ >= max_retransmissions_)
                        {
                            fail(asio::error::timed_out);
                            return now_us + max_tick_sleep_ms * 1000ULL;
                        }
                        rto_ms_ = std::min(max_rto_ms_, rto_ms_ * 2U);
                        if (mtu_probe_in_flight_ && oldest.seq_ == mtu_probe_seq_)
                        {
                            if (++mtu_probe_losses_ >= 2U)
                            {
                                mtu_ceiling_ = mtu_probe_size_ > mtu_floor_ + 1U
                                                   ? mtu_probe_size_ - 1U
                                                   : mtu_floor_;
                                mtu_probe_losses_ = 0U;
                                if (mtu_ceiling_ <= mtu_floor_ + 16U)
                                    pmtud_enabled_ = false;
                            }
                            mtu_probe_in_flight_ = false;
                        }
                        cwnd_ = std::max<double>(static_cast<double>(min_window_bytes),
                                                 static_cast<double>(max_payload_));
                        oldest.need_resend_ = true;
                        flushOutgoing();
                    }
                    return oldest.time_sent_us_ + static_cast<std::uint64_t>(rto_ms_) * 1000ULL;
                }

                if (state_ == ConnState::connected)
                {
                    // Zero-window probe if peer advertised 0 and we have pending data.
                    if (!send_buf_.empty() && peer_wnd_ == 0U &&
                        now_us >= last_sent_us_ + static_cast<std::uint64_t>(rto_ms_) * 1000ULL)
                    {
                        sendAck();
                        return now_us + static_cast<std::uint64_t>(rto_ms_) * 1000ULL;
                    }
                    if (now_us >= last_sent_us_ + keepalive_interval_us)
                    {
                        sendAck();
                    }
                }
                std::uint64_t next_due = last_sent_us_ + keepalive_interval_us;
                if (delayed_ack_pending_)
                {
                    next_due = std::min(next_due, delayed_ack_due_us_);
                }
                return next_due;
            }

            auto asyncReadSome(asio::mutable_buffer buffer, IoCompletionHandler handler) -> void
            {
                if (buffer.size() == 0U)
                {
                    if (auto ctx = ctx_.lock())
                    {
                        asio::post(ctx->executor_, [h = std::move(handler)]() mutable -> void
                                   { h(boost::system::error_code{}, 0U); });
                    }
                    return;
                }
                pending_read_.emplace(PendingRead{buffer, std::move(handler)});
                tryCompleteRead();
            }

            auto asyncWriteSome(asio::const_buffer buffer, IoCompletionHandler handler) -> void
            {
                if (buffer.size() == 0U)
                {
                    if (auto ctx = ctx_.lock())
                    {
                        asio::post(ctx->executor_, [h = std::move(handler)]() mutable -> void
                                   { h(boost::system::error_code{}, 0U); });
                    }
                    return;
                }
                pending_write_.emplace(PendingWrite{buffer, {}, {}, std::move(handler)});
                tryCompleteWrite();
            }

            auto asyncWritePair(asio::const_buffer first, asio::const_buffer second,
                                IoCompletionHandler handler) -> void
            {
                if (first.size() == 0U && second.size() == 0U)
                {
                    if (auto ctx = ctx_.lock())
                    {
                        asio::post(ctx->executor_, [h = std::move(handler)]() mutable -> void
                                   { h(boost::system::error_code{}, 0U); });
                    }
                    return;
                }
                pending_write_.emplace(PendingWrite{first, second, {}, std::move(handler)});
                tryCompleteWrite();
            }

            auto asyncWriteVec(std::span<const asio::const_buffer> buffers,
                               IoCompletionHandler handler) -> void
            {
                if (buffers.empty())
                {
                    if (auto ctx = ctx_.lock())
                    {
                        asio::post(ctx->executor_, [h = std::move(handler)]() mutable -> void
                                   { h(boost::system::error_code{}, 0U); });
                    }
                    return;
                }
                PendingWrite pw;
                pw.extra_.assign(buffers.begin(), buffers.end());
                pw.handler_ = std::move(handler);
                pending_write_.emplace(std::move(pw));
                tryCompleteWrite();
            }

            auto getExecutor() const -> asio::any_io_executor
            {
                if (auto ctx = ctx_.lock())
                {
                    return ctx->executor_;
                }
                return asio::any_io_executor{};
            }

            auto cancel() noexcept -> void
            {
                auto ctx = ctx_.lock();
                if (!ctx)
                {
                    return;
                }
                if (pending_read_)
                {
                    auto pr = std::move(*pending_read_);
                    pending_read_.reset();
                    asio::post(ctx->executor_, [h = std::move(pr.handler_)]() mutable -> void
                               { h(asio::error::operation_aborted, 0U); });
                }
                if (pending_write_)
                {
                    auto pw = std::move(*pending_write_);
                    pending_write_.reset();
                    asio::post(ctx->executor_, [h = std::move(pw.handler_)]() mutable -> void
                               { h(asio::error::operation_aborted, 0U); });
                }
            }

            auto close() noexcept -> void
            {
                if (local_closed_ || state_ == ConnState::closed || state_ == ConnState::reset)
                {
                    cancel();
                    return;
                }
                local_closed_ = true;
                flushOutgoing();
                cancel();
                if (auto ctx = ctx_.lock())
                {
                    ctx->wakeTimer();
                }
            }
    };

    struct UtpContext::Impl::UtpStreamAdapter
    {
            std::shared_ptr<UtpConnection> conn_;

            explicit UtpStreamAdapter(std::shared_ptr<UtpConnection> conn) noexcept
                : conn_(std::move(conn))
            {
            }

            auto asyncReadSome(asio::mutable_buffer buffer, IoCompletionHandler handler) -> void
            {
                if (!conn_)
                {
                    handler(asio::error::bad_descriptor, 0U);
                    return;
                }
                conn_->asyncReadSome(buffer, std::move(handler));
            }

            auto asyncWriteSome(asio::const_buffer buffer, IoCompletionHandler handler) -> void
            {
                if (!conn_)
                {
                    handler(asio::error::bad_descriptor, 0U);
                    return;
                }
                conn_->asyncWriteSome(buffer, std::move(handler));
            }

            auto asyncWritePair(asio::const_buffer first, asio::const_buffer second,
                                IoCompletionHandler handler) -> void
            {
                if (!conn_)
                {
                    handler(asio::error::bad_descriptor, 0U);
                    return;
                }
                conn_->asyncWritePair(first, second, std::move(handler));
            }

            auto asyncWriteVec(std::span<const asio::const_buffer> buffers,
                               IoCompletionHandler handler) -> void
            {
                if (!conn_)
                {
                    handler(asio::error::bad_descriptor, 0U);
                    return;
                }
                conn_->asyncWriteVec(buffers, std::move(handler));
            }

            [[nodiscard]] auto getExecutor() const -> asio::any_io_executor
            {
                return conn_ ? conn_->getExecutor() : asio::any_io_executor{};
            }

            auto cancel() noexcept -> void
            {
                if (conn_)
                {
                    conn_->cancel();
                }
            }

            auto close() noexcept -> void
            {
                if (conn_)
                {
                    conn_->close();
                }
            }
    };

    auto UtpContext::Impl::deliverAccepted(std::shared_ptr<UtpConnection> conn) -> void
    {
        if (!accept_waiters_.empty())
        {
            auto h = std::move(accept_waiters_.front());
            accept_waiters_.pop_front();
            asio::post(executor_, [h = std::move(h), conn = std::move(conn)]() mutable -> void
                       { h(boost::system::error_code{}, std::move(conn)); });
            return;
        }
        accept_queue_.push_back(std::move(conn));
    }

    auto UtpContext::Impl::removeConnection(const ConnKey& key) noexcept -> void
    {
        connections_.erase(key);
    }

    auto UtpContext::Impl::handleDatagram(const udp::endpoint& remote,
                                          std::span<const std::byte> data) -> void
    {
        ++stats_.packets_received_;
        const auto decoded = decodeUtpPacket(data);
        if (!decoded)
        {
            ++stats_.dropped_malformed_;
            return;
        }
        const auto& hdr = decoded->header_;

        if (hdr.type_ == UtpPacketType::syn)
        {
            // Per BEP 29: acceptor's send_id = syn.conn_id, recv_id = syn.conn_id + 1.
            const auto recv_id = static_cast<std::uint16_t>(hdr.conn_id_ + 1U);
            const ConnKey key{remote, recv_id};
            if (const auto existing = connections_.find(key); existing != connections_.end())
            {
                existing->second->sendAck();
                return;
            }
            if (connections_.size() >= options_.max_connections_)
            {
                sendReset(remote, hdr.conn_id_, hdr.seq_nr_);
                return;
            }
            auto conn = std::make_shared<UtpConnection>(shared_from_this(), key, hdr.conn_id_);
            conn->state_ = ConnState::connected;
            conn->is_accepted_ = true;
            conn->ack_nr_ = hdr.seq_nr_;
            conn->seq_nr_ = initialSeq();
            conn->peer_wnd_ = hdr.wnd_size_;
            if (hdr.timestamp_us_ != 0U)
            {
                conn->reply_micro_ = nowMicros32() - hdr.timestamp_us_;
            }
            connections_.emplace(key, conn);
            conn->sendAck();
            wakeTimer();
            deliverAccepted(std::move(conn));
            return;
        }

        const ConnKey key{remote, hdr.conn_id_};
        if (const auto it = connections_.find(key); it != connections_.end())
        {
            it->second->onPacket(*decoded);
            return;
        }

        if (hdr.type_ != UtpPacketType::reset)
        {
            sendReset(remote, hdr.conn_id_, hdr.seq_nr_);
        }
    }

    auto UtpContext::Impl::flushPendingAcks() -> void
    {
        if (pending_ack_conns_.empty())
        {
            return;
        }
        pending_ack_scratch_.swap(pending_ack_conns_);
        for (auto& conn : pending_ack_scratch_)
        {
            conn->ack_queued_ = false;
            if (conn->delayed_ack_pending_ && conn->state_ == ConnState::connected)
            {
                conn->sendAck();
            }
        }
        pending_ack_scratch_.clear();
    }

    auto UtpContext::Impl::recvLoop(bool is_v6) -> co::promise<void>
    {
        auto& sock = is_v6 ? sock_v6_ : sock_v4_;
        std::vector<std::byte> buf(max_udp_datagram);
        while (!shutting_down_ && sock.is_open())
        {
            udp::endpoint remote;
            auto [ec, n] = co_await co::as_tuple(
                sock.async_receive_from(asio::buffer(buf), remote, co::use_op));
            if (ec)
            {
                if (shutting_down_ || !sock.is_open())
                {
                    break;
                }
                continue;
            }
            handleDatagram(remote, std::span(buf).first(n));
            for (std::size_t drained = 1U; drained < 128U && !shutting_down_ && sock.is_open();
                 ++drained)
            {
                boost::system::error_code rec;
                const auto rn = sock.receive_from(asio::buffer(buf), remote, 0, rec);
                if (rec)
                {
                    break;
                }
                handleDatagram(remote, std::span(buf).first(rn));
            }
            flushPendingAcks();
        }
    }

    auto UtpContext::Impl::timerLoop() -> co::promise<void>
    {
        while (!shutting_down_)
        {
            if (connections_.empty())
            {
                timer_due_us_ = 0U;
                timer_.expires_at(Clock::time_point::max());
                auto [ec] = co_await co::as_tuple(timer_.async_wait(co::use_op));
                if (shutting_down_)
                {
                    break;
                }
                (void)ec;
                continue;
            }
            const auto now = nowMicros();
            std::uint64_t next_due = now + max_tick_sleep_ms * 1000ULL;
            timer_snapshot_.clear();
            timer_snapshot_.reserve(connections_.size());
            for (const auto& [_, conn] : connections_)
            {
                timer_snapshot_.push_back(conn);
            }
            for (const auto& conn : timer_snapshot_)
            {
                const auto due = conn->onTick(now);
                if (due < next_due)
                {
                    next_due = due;
                }
            }
            timer_snapshot_.clear();
            timer_due_us_ = next_due;
            const std::uint64_t wait_us = next_due > now ? (next_due - now) : 1000ULL;
            timer_.expires_after(std::chrono::microseconds(
                std::clamp<std::uint64_t>(wait_us, 1000ULL, max_tick_sleep_ms * 1000ULL)));
            auto [ec] = co_await co::as_tuple(timer_.async_wait(co::use_op));
            timer_due_us_ = 0U;
            if (shutting_down_)
            {
                break;
            }
            (void)ec;
        }
    }

    UtpContext::UtpContext(UtpOptions options) : impl_(std::make_shared<Impl>(std::move(options)))
    {
    }

    UtpContext::~UtpContext()
    {
        if (impl_ && !impl_->shutting_down_)
        {
            impl_->shutting_down_ = true;
            boost::system::error_code ec;
            impl_->timer_.cancel();
            while (!impl_->accept_waiters_.empty())
            {
                auto h = std::move(impl_->accept_waiters_.front());
                impl_->accept_waiters_.pop_front();
                asio::post(impl_->executor_, [h = std::move(h)]() mutable -> void
                           { h(asio::error::operation_aborted, nullptr); });
            }
            impl_->sock_v4_.close(ec);
            impl_->sock_v6_.close(ec);
        }
    }

    auto UtpContext::open() -> void
    {
        if (impl_->open_)
        {
            return;
        }
        impl_->sock_v4_.open(udp::v4());
        {
            boost::system::error_code ec;
            impl_->sock_v4_.non_blocking(true, ec);
            const std::size_t rcv_bytes = impl_->options_.recv_buffer_size_ > 0U
                                              ? impl_->options_.recv_buffer_size_
                                              : 2U * 1024U * 1024U;
            impl_->sock_v4_.set_option(
                asio::socket_base::receive_buffer_size(static_cast<int>(
                    std::min<std::size_t>(rcv_bytes, std::numeric_limits<int>::max()))),
                ec);
            impl_->sock_v4_.set_option(asio::socket_base::send_buffer_size(2 * 1024 * 1024), ec);
        }
        impl_->sock_v4_.bind({impl_->options_.bind_address_v4_, impl_->options_.listen_port_});
        if (impl_->options_.enable_ipv6_)
        {
            impl_->sock_v6_.open(udp::v6());
            impl_->sock_v6_.set_option(asio::ip::v6_only(true));
            {
                boost::system::error_code ec;
                impl_->sock_v6_.non_blocking(true, ec);
                const std::size_t rcv_bytes = impl_->options_.recv_buffer_size_ > 0U
                                                  ? impl_->options_.recv_buffer_size_
                                                  : 2U * 1024U * 1024U;
                impl_->sock_v6_.set_option(
                    asio::socket_base::receive_buffer_size(static_cast<int>(
                        std::min<std::size_t>(rcv_bytes, std::numeric_limits<int>::max()))),
                    ec);
                impl_->sock_v6_.set_option(asio::socket_base::send_buffer_size(2 * 1024 * 1024),
                                           ec);
            }
            const auto port = impl_->options_.listen_port_
                                  ? impl_->options_.listen_port_
                                  : impl_->sock_v4_.local_endpoint().port();
            impl_->sock_v6_.bind({impl_->options_.bind_address_v6_, port});
        }
        impl_->open_ = true;
        impl_->recv_task_v4_.emplace(impl_->recvLoop(false));
        if (impl_->sock_v6_.is_open())
        {
            impl_->recv_task_v6_.emplace(impl_->recvLoop(true));
        }
        impl_->timer_task_.emplace(impl_->timerLoop());
    }

    auto UtpContext::localPort() const noexcept -> std::uint16_t
    {
        if (!impl_ || !impl_->sock_v4_.is_open())
        {
            return 0U;
        }
        boost::system::error_code ec;
        const auto ep = impl_->sock_v4_.local_endpoint(ec);
        return ec ? 0U : ep.port();
    }

    auto UtpContext::localPortV6() const noexcept -> std::uint16_t
    {
        if (!impl_ || !impl_->sock_v6_.is_open())
        {
            return 0U;
        }
        boost::system::error_code ec;
        const auto ep = impl_->sock_v6_.local_endpoint(ec);
        return ec ? 0U : ep.port();
    }

    auto UtpContext::stats() const noexcept -> UtpStats
    {
        if (!impl_)
        {
            return {};
        }
        auto s = impl_->stats_;
        s.active_connections_ = impl_->connections_.size();
        return s;
    }

    auto UtpContext::asyncConnect(const udp::endpoint& remote, UtpConnectCancel* cancel)
        -> co::promise<AnyStream>
    {
        if (impl_->shutting_down_)
        {
            throw boost::system::system_error(asio::error::operation_aborted);
        }
        if (!impl_->open_)
        {
            open();
        }
        const auto recv_id = impl_->pickRecvId(remote);
        const auto send_id = static_cast<std::uint16_t>(recv_id + 1U);
        const ConnKey key{remote, recv_id};
        auto conn = std::make_shared<Impl::UtpConnection>(impl_, key, send_id);
        conn->state_ = ConnState::syn_sent;
        conn->seq_nr_ = impl_->initialSeq();
        impl_->connections_.emplace(key, conn);

        if (cancel)
        {
            std::weak_ptr<Impl::UtpConnection> weak = conn;
            cancel->cancel_ = [weak]() noexcept -> void
            {
                if (auto c = weak.lock())
                {
                    c->fail(asio::error::operation_aborted);
                }
            };
        }

        struct ConnectOp final : co::op<boost::system::error_code>
        {
                std::shared_ptr<Impl::UtpConnection> conn_;
                explicit ConnectOp(std::shared_ptr<Impl::UtpConnection> conn)
                    : conn_(std::move(conn))
                {
                }
                auto initiate(co::completion_handler<boost::system::error_code> complete)
                    -> void override
                {
                    conn_->connect_waiter_.emplace(std::move(complete));
                    conn_->sendSyn();
                }
        };

        auto [ec] = co_await co::as_tuple(ConnectOp{conn});
        if (cancel)
        {
            cancel->reset();
        }
        if (ec)
        {
            throw boost::system::system_error(ec);
        }
        co_return AnyStream(pro::make_proxy<StreamFacade, Impl::UtpStreamAdapter>(std::move(conn)));
    }

    auto UtpContext::asyncAccept() -> co::promise<AnyStream>
    {
        auto accepted = co_await asyncAcceptWithEndpoint();
        co_return std::move(accepted.stream_);
    }

    auto UtpContext::asyncAcceptWithEndpoint() -> co::promise<UtpAccepted>
    {
        if (!impl_->open_)
        {
            open();
        }
        if (!impl_->accept_queue_.empty())
        {
            auto conn = std::move(impl_->accept_queue_.front());
            impl_->accept_queue_.pop_front();
            const auto remote = conn->key_.remote_;
            co_return UtpAccepted{
                AnyStream(pro::make_proxy<StreamFacade, Impl::UtpStreamAdapter>(std::move(conn))),
                remote};
        }

        struct AcceptOp final
            : co::op<boost::system::error_code, std::shared_ptr<Impl::UtpConnection>>
        {
                std::shared_ptr<UtpContext::Impl> impl_;
                explicit AcceptOp(std::shared_ptr<UtpContext::Impl> impl) : impl_(std::move(impl))
                {
                }
                auto initiate(co::completion_handler<boost::system::error_code,
                                                     std::shared_ptr<Impl::UtpConnection>>
                                  complete) -> void override
                {
                    if (impl_->shutting_down_)
                    {
                        asio::post(impl_->executor_, [c = std::move(complete)]() mutable -> void
                                   { c(asio::error::operation_aborted, nullptr); });
                        return;
                    }
                    impl_->accept_waiters_.push_back(std::move(complete));
                }
        };

        auto [ec, conn] = co_await co::as_tuple(AcceptOp{impl_});
        if (ec)
        {
            throw boost::system::system_error(ec);
        }
        const auto remote = conn->key_.remote_;
        co_return UtpAccepted{
            AnyStream(pro::make_proxy<StreamFacade, Impl::UtpStreamAdapter>(std::move(conn))),
            remote};
    }

    auto UtpContext::shutdown() -> co::promise<void>
    {
        if (!impl_ || impl_->shutting_down_)
        {
            co_return;
        }
        impl_->shutting_down_ = true;
        impl_->timer_.cancel();
        while (!impl_->accept_waiters_.empty())
        {
            auto h = std::move(impl_->accept_waiters_.front());
            impl_->accept_waiters_.pop_front();
            asio::post(impl_->executor_, [h = std::move(h)]() mutable -> void
                       { h(asio::error::operation_aborted, nullptr); });
        }
        std::vector<std::shared_ptr<Impl::UtpConnection>> snapshot;
        for (const auto& [_, conn] : impl_->connections_)
        {
            snapshot.push_back(conn);
        }
        for (const auto& conn : snapshot)
        {
            conn->fail(asio::error::operation_aborted);
        }
        boost::system::error_code ec;
        impl_->sock_v4_.close(ec);
        impl_->sock_v6_.close(ec);

        if (impl_->recv_task_v4_)
        {
            co_await *impl_->recv_task_v4_;
            impl_->recv_task_v4_.reset();
        }
        if (impl_->recv_task_v6_)
        {
            co_await *impl_->recv_task_v6_;
            impl_->recv_task_v6_.reset();
        }
        if (impl_->send_task_v4_)
        {
            co_await *impl_->send_task_v4_;
            impl_->send_task_v4_.reset();
        }
        if (impl_->send_task_v6_)
        {
            co_await *impl_->send_task_v6_;
            impl_->send_task_v6_.reset();
        }
        if (impl_->timer_task_)
        {
            co_await *impl_->timer_task_;
            impl_->timer_task_.reset();
        }
    }
} // namespace aria2_next::net
