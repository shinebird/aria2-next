#include "protocol/http/Http2Session.hpp"
#include "net/AnyStream.hpp"
#include "protocol/http/ByteRingBuffer.hpp"
#include "protocol/http/DataSignal.hpp"
#include "util/Compiler.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <format>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/spawn.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/system/system_error.hpp>

#ifndef NGHTTP2_NO_SSIZE_T
    #define NGHTTP2_NO_SSIZE_T
#endif
#include <nghttp2/nghttp2.h>

namespace aria2_next::protocol::http
{
    namespace
    {
        constexpr std::uint32_t kInitialStreamWindowSize = 16U * 1024U * 1024U;
        constexpr std::int32_t kInitialConnWindowSize = 32 * 1024 * 1024;
        constexpr std::uint32_t kMaxConcurrentStreams = 100U;
        constexpr std::size_t kReadBufferSize = 256U * 1024U;
        constexpr std::size_t kSendCoalesceLimit = 256U * 1024U;

        struct WaitSignal
        {
                boost::asio::steady_timer timer_;
                bool notified_ = false;

                explicit WaitSignal(const boost::asio::any_io_executor& ex) : timer_(ex) {}

                auto notify() noexcept -> void
                {
                    if (!notified_)
                    {
                        notified_ = true;
                        timer_.cancel();
                    }
                }

                auto wait() -> boost::cobalt::promise<void>
                {
                    while (!notified_)
                    {
                        timer_.expires_at(std::chrono::steady_clock::time_point::max());
                        auto [ec] = co_await boost::cobalt::as_tuple(
                            timer_.async_wait(boost::cobalt::use_op));
                        if (ec && !notified_)
                            throw boost::system::system_error(ec);
                    }
                    notified_ = false;
                }
        };

        auto makeNv(std::string_view name, std::string_view value) noexcept -> nghttp2_nv
        {
            return nghttp2_nv{
                const_cast<std::uint8_t*>(reinterpret_cast<const std::uint8_t*>(
                    name.data())), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                const_cast<std::uint8_t*>(reinterpret_cast<const std::uint8_t*>(
                    value.data())), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                name.size(),
                value.size(),
                NGHTTP2_NV_FLAG_NONE,
            };
        }

        auto parseStatus(std::string_view value) noexcept -> std::uint32_t
        {
            std::uint32_t code = 0U;
            for (const char ch : value)
            {
                if (ch < '0' || ch > '9')
                {
                    return 0U;
                }
                code = code * 10U + static_cast<std::uint32_t>(ch - '0');
            }
            return code;
        }
    } // namespace

    struct Http2StreamHandle::State
    {
            std::int32_t stream_id_ = -1;
            Http2ResponseHeaders headers_;
            bool headers_done_ = false;
            bool eof_ = false;
            bool closed_by_caller_ = false;
            std::exception_ptr error_;

            std::span<std::byte> direct_out_;
            std::size_t direct_written_ = 0U;
            ByteRingBuffer pending_;

            WaitSignal headers_signal_;
            DataSignal data_signal_;

            explicit State(const boost::asio::any_io_executor& ex) : headers_signal_(ex) {}

            [[nodiscard]] auto pendingSize() const noexcept -> std::size_t
            {
                return pending_.size();
            }

            auto appendPending(const std::byte* data, std::size_t len) -> void
            {
                pending_.append(data, len);
            }

            auto drainPending(std::span<std::byte> out) noexcept -> std::size_t
            {
                return pending_.drain(out);
            }

            auto clearPending() noexcept -> std::size_t
            {
                const std::size_t n = pending_.size();
                pending_.clear();
                return n;
            }
    };

    struct Http2Session::Impl
    {
            net::AnyStream stream_;
            boost::asio::any_io_executor executor_;
            nghttp2_session* session_ = nullptr;
            std::unordered_map<std::int32_t, std::shared_ptr<Http2StreamHandle::State>> streams_;
            std::int32_t single_sid_ = -1;
            Http2StreamHandle::State* single_stream_ = nullptr;
            std::vector<std::byte> send_buf_;
            std::vector<DataCompletion> pending_data_wakes_;
            std::vector<DataCompletion> flushing_data_wakes_;
            WaitSignal write_signal_;
            bool in_rx_burst_ = false;
            bool closed_ = false;
            bool goaway_received_ = false;
            bool abnormal_ = false;
            bool reader_done_ = false;
            bool loops_started_ = false;
            std::size_t handles_ = 0;
            bool pool_dirty_ = false;
            std::function<void()> changed_;

            [[nodiscard]] bool cleanDrain() const noexcept
            {
                return goaway_received_ && !abnormal_ && streams_.empty() && !closed_;
            }

            // Do not close a session or resume a waiter inside an nghttp2 callback.
            void notifyPool() noexcept
            {
                pool_dirty_ = false;
                if (changed_)
                    changed_();
            }
            std::int32_t last_stream_id_ = 0;
            std::uint32_t peer_max_concurrent_streams_ = kMaxConcurrentStreams;

            explicit Impl(net::AnyStream stream)
                : stream_(std::move(stream)), executor_(stream_.getExecutor()),
                  write_signal_(executor_)
            {
                nghttp2_session_callbacks* cbs = nullptr;
                if (nghttp2_session_callbacks_new(&cbs) != 0)
                {
                    throw std::runtime_error("Failed to allocate nghttp2 callbacks");
                }
                nghttp2_session_callbacks_set_on_begin_headers_callback(cbs, onBeginHeaders);
                nghttp2_session_callbacks_set_on_header_callback(cbs, onHeader);
                nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, onFrameRecv);
                nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, onDataChunkRecv);
                nghttp2_session_callbacks_set_on_stream_close_callback(cbs, onStreamClose);

                nghttp2_option* opt = nullptr;
                if (nghttp2_option_new(&opt) != 0)
                {
                    nghttp2_session_callbacks_del(cbs);
                    throw std::runtime_error("Failed to allocate nghttp2 options");
                }
                // Defer WINDOW_UPDATE until the caller actually reads/consumes bytes.
                nghttp2_option_set_no_auto_window_update(opt, 1);

                const int rc = nghttp2_session_client_new2(&session_, cbs, this, opt);
                nghttp2_option_del(opt);
                nghttp2_session_callbacks_del(cbs);
                if (rc != 0 || session_ == nullptr)
                {
                    throw std::runtime_error("Failed to initialize nghttp2 client session");
                }

                const std::array<nghttp2_settings_entry, 3> settings{
                    {
                     {NGHTTP2_SETTINGS_ENABLE_PUSH, 0U},
                     {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, kMaxConcurrentStreams},
                     {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, kInitialStreamWindowSize},
                     }
                };
                if (nghttp2_submit_settings(session_, NGHTTP2_FLAG_NONE, settings.data(),
                                            settings.size()) != 0)
                {
                    nghttp2_session_del(session_);
                    session_ = nullptr;
                    throw std::runtime_error("Failed to queue HTTP/2 SETTINGS frame");
                }
                constexpr std::int32_t conn_delta = kInitialConnWindowSize - 65535;
                static_cast<void>(
                    nghttp2_submit_window_update(session_, NGHTTP2_FLAG_NONE, 0, conn_delta));
            }

            ~Impl()
            {
                if (session_ != nullptr)
                {
                    nghttp2_session_del(session_);
                    session_ = nullptr;
                }
            }

            auto notifyData(Http2StreamHandle::State& st) noexcept -> void
            {
                if (in_rx_burst_)
                {
                    st.data_signal_.notifyDeferred(pending_data_wakes_);
                }
                else
                {
                    st.data_signal_.notifyNow();
                }
            }

            auto flushDataWakes() noexcept -> void
            {
                if (pending_data_wakes_.empty())
                {
                    return;
                }
                flushing_data_wakes_.swap(pending_data_wakes_);
                for (auto& h : flushing_data_wakes_)
                {
                    h(boost::system::error_code{});
                }
                flushing_data_wakes_.clear();
            }

            auto failAll(std::exception_ptr err) noexcept -> void
            {
                closed_ = true;
                for (auto& [id, st] : streams_)
                {
                    static_cast<void>(id);
                    if (!st->error_ && !st->eof_)
                    {
                        st->error_ = err;
                    }
                    st->eof_ = true;
                    st->headers_signal_.notify();
                    notifyData(*st);
                }
                streams_.clear();
                single_sid_ = -1;
                single_stream_ = nullptr;
                write_signal_.notify();
                notifyPool();
            }

            [[nodiscard]] auto findStream(std::int32_t sid) const noexcept
                -> Http2StreamHandle::State*
            {
                if (single_stream_ != nullptr && sid == single_sid_)
                {
                    return single_stream_;
                }
                if (auto it = streams_.find(sid); it != streams_.end())
                {
                    return it->second.get();
                }
                return nullptr;
            }

            auto trackSingleStream(std::int32_t sid, Http2StreamHandle::State* st) noexcept -> void
            {
                if (streams_.size() == 1U)
                {
                    single_sid_ = sid;
                    single_stream_ = st;
                }
                else
                {
                    single_sid_ = -1;
                    single_stream_ = nullptr;
                }
            }

            auto untrackStream(std::int32_t sid) noexcept -> void
            {
                if (streams_.size() == 1U)
                {
                    const auto it = streams_.begin();
                    single_sid_ = it->first;
                    single_stream_ = it->second.get();
                }
                else if (sid == single_sid_ || streams_.empty())
                {
                    single_sid_ = -1;
                    single_stream_ = nullptr;
                }
            }

            auto wakeWriter() noexcept -> void
            {
                if (!closed_ && session_ != nullptr && nghttp2_session_want_write(session_) != 0)
                {
                    write_signal_.notify();
                }
            }

            static auto onBeginHeaders(nghttp2_session*, const nghttp2_frame* frame,
                                       void* user_data) -> int
            {
                auto* self = static_cast<Impl*>(user_data);
                if (frame->hd.type != NGHTTP2_HEADERS ||
                    frame->headers.cat != NGHTTP2_HCAT_RESPONSE)
                {
                    return 0;
                }
                if (auto* st = self->findStream(frame->hd.stream_id); st != nullptr)
                {
                    st->headers_ = {};
                }
                return 0;
            }

            static auto onHeader(nghttp2_session*, const nghttp2_frame* frame,
                                 const std::uint8_t* name, std::size_t namelen,
                                 const std::uint8_t* value, std::size_t valuelen, std::uint8_t,
                                 void* user_data) -> int
            {
                auto* self = static_cast<Impl*>(user_data);
                if (frame->hd.type != NGHTTP2_HEADERS ||
                    frame->headers.cat != NGHTTP2_HCAT_RESPONSE)
                {
                    return 0;
                }
                auto* st = self->findStream(frame->hd.stream_id);
                if (st == nullptr)
                {
                    return 0;
                }
                const std::string_view k(
                    reinterpret_cast<const char*>(
                        name), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                    namelen);
                const std::string_view v(
                    reinterpret_cast<const char*>(
                        value), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                    valuelen);
                if (k == ":status")
                {
                    st->headers_.status_code_ = parseStatus(v);
                }
                else if (!k.empty() && k[0] != ':')
                {
                    st->headers_.headers_.emplace_back(k, v);
                }
                return 0;
            }

            static auto onFrameRecv(nghttp2_session* session, const nghttp2_frame* frame,
                                    void* user_data) -> int
            {
                auto* self = static_cast<Impl*>(user_data);
                if (frame->hd.type == NGHTTP2_SETTINGS &&
                    (frame->hd.flags & NGHTTP2_FLAG_ACK) == 0U)
                {
                    self->peer_max_concurrent_streams_ = nghttp2_session_get_remote_settings(
                        session, NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS);
                    self->pool_dirty_ = true;
                    return 0;
                }
                if (frame->hd.type == NGHTTP2_GOAWAY)
                {
                    self->goaway_received_ = true;
                    if (frame->goaway.error_code != NGHTTP2_NO_ERROR)
                    {
                        self->abnormal_ = true;
                    }
                    self->pool_dirty_ = true;
                    self->last_stream_id_ = frame->goaway.last_stream_id;
                    for (auto it = self->streams_.begin(); it != self->streams_.end();)
                    {
                        if (it->first > self->last_stream_id_)
                        {
                            self->abnormal_ = true;
                            if (!it->second->error_ && !it->second->eof_)
                            {
                                it->second->error_ = std::make_exception_ptr(
                                    std::runtime_error("HTTP/2 stream rejected by GOAWAY"));
                            }
                            it->second->eof_ = true;
                            it->second->headers_signal_.notify();
                            self->notifyData(*it->second);
                            it = self->streams_.erase(it);
                        }
                        else
                        {
                            ++it;
                        }
                    }
                    self->untrackStream(-1);
                    return 0;
                }
                if (frame->hd.type == NGHTTP2_HEADERS &&
                    frame->headers.cat == NGHTTP2_HCAT_RESPONSE)
                {
                    if (auto* st = self->findStream(frame->hd.stream_id); st != nullptr)
                    {
                        if (st->headers_.status_code_ >= 200U)
                        {
                            st->headers_done_ = true;
                            st->headers_signal_.notify();
                        }
                        if ((frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0U)
                        {
                            st->eof_ = true;
                            self->notifyData(*st);
                        }
                    }
                    return 0;
                }
                if (frame->hd.type == NGHTTP2_DATA &&
                    (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0U)
                {
                    if (auto* st = self->findStream(frame->hd.stream_id); st != nullptr)
                    {
                        st->eof_ = true;
                        self->notifyData(*st);
                    }
                }
                return 0;
            }

            static auto onDataChunkRecv(nghttp2_session* session, std::uint8_t,
                                        std::int32_t stream_id, const std::uint8_t* data,
                                        std::size_t len, void* user_data) -> int
            {
                auto* self = static_cast<Impl*>(user_data);
                auto* st = self->findStream(stream_id);
                if (st == nullptr || st->closed_by_caller_)
                {
                    static_cast<void>(nghttp2_session_consume(session, stream_id, len));
                    return 0;
                }
                const auto* raw = reinterpret_cast<const std::byte*>(
                    data); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                std::size_t consumed_now = 0U;
                if (!st->direct_out_.empty() && st->pendingSize() == 0U &&
                    st->direct_written_ < st->direct_out_.size())
                {
                    const std::size_t take =
                        std::min(len, st->direct_out_.size() - st->direct_written_);
                    std::memcpy(st->direct_out_.data() + st->direct_written_, raw, take);
                    st->direct_written_ += take;
                    consumed_now = take;
                    static_cast<void>(nghttp2_session_consume(session, stream_id, take));
                }
                if (consumed_now < len)
                {
                    st->appendPending(
                        raw +
                            consumed_now, // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                        len - consumed_now);
                }
                self->notifyData(*st);
                return 0;
            }

            static auto onStreamClose(nghttp2_session*, std::int32_t stream_id,
                                      std::uint32_t error_code, void* user_data) -> int
            {
                auto* self = static_cast<Impl*>(user_data);
                auto it = self->streams_.find(stream_id);
                if (it == self->streams_.end())
                {
                    return 0;
                }
                auto st = std::move(it->second);
                self->streams_.erase(it);
                self->untrackStream(stream_id);
                self->pool_dirty_ = true;
                if (error_code != NGHTTP2_NO_ERROR)
                {
                    self->abnormal_ = true;
                }
                if (error_code != NGHTTP2_NO_ERROR && !st->closed_by_caller_ && !st->error_)
                {
                    auto msg = [&]() NO_INLINE
                    {
                        return std::format("HTTP/2 stream reset: {}",
                                           nghttp2_http2_strerror(error_code));
                    }();
                    st->error_ = std::make_exception_ptr(std::runtime_error(msg));
                }
                st->eof_ = true;
                st->headers_signal_.notify();
                self->notifyData(*st);
                return 0;
            }

            static auto runReadLoop(std::shared_ptr<Http2Session> owner)
                -> boost::cobalt::task<void>
            {
                auto* self = owner->impl_.get();
                std::vector<std::byte> buf(kReadBufferSize);
                try
                {
                    while (!self->closed_)
                    {
                        const std::size_t n = co_await self->stream_.readSomeOrEof(buf);
                        if (n == 0U)
                        {
                            self->failAll(std::make_exception_ptr(
                                std::runtime_error("HTTP/2 connection closed by peer")));
                            self->stream_.close();
                            break;
                        }
                        self->in_rx_burst_ = true;
                        const auto rc = nghttp2_session_mem_recv2(
                            self->session_,
                            reinterpret_cast<const std::uint8_t*>(
                                buf.data()), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                            n);
                        self->in_rx_burst_ = false;
                        if (rc < 0)
                        {
                            auto msg = [&]() NO_INLINE
                            {
                                return std::format("HTTP/2 receive error: {}",
                                                   nghttp2_strerror(static_cast<int>(rc)));
                            }();
                            self->failAll(std::make_exception_ptr(std::runtime_error(msg)));
                            self->flushDataWakes();
                            self->stream_.close();
                            break;
                        }
                        self->wakeWriter();
                        if (self->pool_dirty_)
                            self->notifyPool();
                        self->flushDataWakes();
                        if (self->cleanDrain())
                        {
                            self->reader_done_ = true;
                            self->write_signal_.notify();
                            co_return;
                        }
                        if (nghttp2_session_want_read(self->session_) == 0 &&
                            nghttp2_session_want_write(self->session_) == 0)
                        {
                            self->failAll(std::make_exception_ptr(
                                std::runtime_error("HTTP/2 session ended")));
                            self->stream_.close();
                            break;
                        }
                    }
                }
                catch (...)
                {
                    self->in_rx_burst_ = false;
                    self->failAll(std::current_exception());
                    self->flushDataWakes();
                    self->stream_.close();
                }
            }

            static auto runWriteLoop(std::shared_ptr<Http2Session> owner)
                -> boost::cobalt::task<void>
            {
                auto* self = owner->impl_.get();
                try
                {
                    while (!self->closed_)
                    {
                        self->send_buf_.clear();
                        while (self->send_buf_.size() < kSendCoalesceLimit)
                        {
                            const std::uint8_t* ptr = nullptr;
                            const auto n = nghttp2_session_mem_send2(self->session_, &ptr);
                            if (n < 0)
                            {
                                auto msg = [&]() NO_INLINE
                                {
                                    return std::format("HTTP/2 send error: {}",
                                                       nghttp2_strerror(static_cast<int>(n)));
                                }();
                                self->failAll(std::make_exception_ptr(std::runtime_error(msg)));
                                self->stream_.close();
                                co_return;
                            }
                            if (n == 0)
                            {
                                break;
                            }
                            const auto* raw = reinterpret_cast<const std::byte*>(
                                ptr); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                            self->send_buf_.insert(
                                self->send_buf_.end(), raw,
                                raw + n); // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                        }
                        if (self->pool_dirty_)
                            self->notifyPool();
                        if (self->closed_)
                            break;
                        if (!self->send_buf_.empty())
                        {
                            co_await self->stream_.writeAll(self->send_buf_);
                            continue;
                        }
                        if (self->cleanDrain())
                        {
                            // The writer is the sole owner of TLS shutdown. No receive
                            // callback or application handle may still access this stream.
                            if (!self->reader_done_ || self->handles_ != 0U)
                            {
                                co_await self->write_signal_.wait();
                                continue;
                            }
                            static_cast<void>(co_await self->stream_.asyncFinishTls());
                            self->closed_ = true;
                            self->stream_.close();
                            self->notifyPool();
                            co_return;
                        }
                        if (nghttp2_session_want_read(self->session_) == 0 &&
                            nghttp2_session_want_write(self->session_) == 0)
                        {
                            self->failAll(std::make_exception_ptr(
                                std::runtime_error("HTTP/2 session ended")));
                            self->stream_.close();
                            break;
                        }
                        co_await self->write_signal_.wait();
                    }
                }
                catch (...)
                {
                    self->failAll(std::current_exception());
                    self->stream_.close();
                }
            }
    };

    Http2StreamHandle::Http2StreamHandle(std::shared_ptr<Http2Session> session,
                                         std::shared_ptr<State> state) noexcept
        : session_(std::move(session)), state_(std::move(state))
    {
        ++session_->impl_->handles_;
    }

    auto Http2StreamHandle::operator=(Http2StreamHandle&& other) noexcept -> Http2StreamHandle&
    {
        if (this != &other)
        {
            close();
            session_ = std::move(other.session_);
            state_ = std::move(other.state_);
        }
        return *this;
    }

    Http2StreamHandle::~Http2StreamHandle() { close(); }

    auto Http2StreamHandle::asyncReadHeaders() -> boost::cobalt::promise<Http2ResponseHeaders>
    {
        // close() can wake this wait and release the last handle before it resumes.
        const auto state = state_;
        while (!state->headers_done_ && !state->eof_ && !state->error_)
        {
            co_await state->headers_signal_.wait();
        }
        if (state->closed_by_caller_)
        {
            throw boost::system::system_error(boost::asio::error::operation_aborted);
        }
        if (state->headers_done_)
        {
            co_return state->headers_;
        }
        if (state->error_)
        {
            std::rethrow_exception(state->error_);
        }
        throw std::runtime_error("HTTP/2 stream closed before response headers arrived");
    }

    auto Http2StreamHandle::asyncReadData(std::span<std::byte> out)
        -> boost::cobalt::promise<std::size_t>
    {
        if (out.empty())
        {
            co_return 0U;
        }
        if (const std::size_t drained = state_->drainPending(out); drained > 0U)
        {
            session_->consumeWindow(state_->stream_id_, drained);
            co_return drained;
        }
        if (state_->error_)
        {
            std::rethrow_exception(state_->error_);
        }
        if (state_->eof_)
        {
            co_return 0U;
        }

        struct DirectGuard
        {
                State* st_;
                ~DirectGuard() noexcept { st_->direct_out_ = {}; }
        };
        state_->direct_out_ = out;
        state_->direct_written_ = 0U;
        DirectGuard guard{state_.get()};

        while (state_->direct_written_ == 0U && state_->pendingSize() == 0U && !state_->eof_ &&
               !state_->error_)
        {
            auto [wait_ec] = co_await boost::cobalt::as_tuple(DataWaitOp{state_->data_signal_});
            if (wait_ec)
            {
                state_->data_signal_.reset();
                throw boost::system::system_error(wait_ec);
            }
        }

        if (state_->direct_written_ > 0U)
        {
            const std::size_t got = state_->direct_written_;
            state_->direct_written_ = 0U;
            co_return got;
        }
        if (const std::size_t drained = state_->drainPending(out); drained > 0U)
        {
            session_->consumeWindow(state_->stream_id_, drained);
            co_return drained;
        }
        if (state_->error_)
        {
            std::rethrow_exception(state_->error_);
        }
        co_return 0U;
    }

    auto Http2StreamHandle::eof() const noexcept -> bool
    {
        return state_->eof_ && state_->pendingSize() == 0U;
    }

    auto Http2StreamHandle::close() noexcept -> void
    {
        if (state_ && !state_->closed_by_caller_)
        {
            state_->closed_by_caller_ = true;
            if (session_)
            {
                if (const std::size_t unconsumed = state_->clearPending(); unconsumed > 0U)
                {
                    session_->consumeConnectionWindow(unconsumed);
                }
                if (!state_->eof_)
                {
                    session_->impl_->abnormal_ = true;
                    session_->cancelStream(state_->stream_id_);
                }
                --session_->impl_->handles_;
                if (session_->impl_->cleanDrain())
                {
                    session_->impl_->write_signal_.notify();
                }
                if (!session_->impl_->closed_)
                    session_->impl_->notifyPool();
            }
        }
    }

    auto Http2Session::create(net::AnyStream stream) -> std::shared_ptr<Http2Session>
    {
        std::shared_ptr<Http2Session> session(new Http2Session(std::move(stream)));
        session->startLoops();
        return session;
    }

    Http2Session::Http2Session(net::AnyStream stream)
        : impl_(std::make_unique<Impl>(std::move(stream)))
    {
    }

    Http2Session::~Http2Session() = default;

    auto Http2Session::startLoops() -> void
    {
        if (impl_->loops_started_)
        {
            return;
        }
        impl_->loops_started_ = true;
        auto self = shared_from_this();
        boost::cobalt::spawn(impl_->executor_, Impl::runWriteLoop(self),
                             [](std::exception_ptr) noexcept -> void {});
        boost::cobalt::spawn(impl_->executor_, Impl::runReadLoop(self),
                             [](std::exception_ptr) noexcept -> void {});
    }

    auto Http2Session::isAlive() const noexcept -> bool
    {
        return impl_ != nullptr && !impl_->closed_ && impl_->session_ != nullptr;
    }

    auto Http2Session::activeStreams() const noexcept -> std::size_t
    {
        return impl_->streams_.size();
    }
    auto Http2Session::inUse() const noexcept -> bool
    {
        return impl_->handles_ != 0 || !impl_->streams_.empty();
    }
    auto Http2Session::draining() const noexcept -> bool { return impl_->goaway_received_; }
    auto Http2Session::paused() const noexcept -> bool
    {
        return impl_->peer_max_concurrent_streams_ == 0;
    }
    void Http2Session::observe(std::function<void()> changed)
    {
        impl_->changed_ = std::move(changed);
    }

    auto Http2Session::canAcceptNewStream() const noexcept -> bool
    {
        return isAlive() && !impl_->goaway_received_ &&
               impl_->streams_.size() < impl_->peer_max_concurrent_streams_;
    }

    auto Http2Session::openStream(std::string_view method, std::string_view scheme,
                                  std::string_view authority, std::string_view path,
                                  std::span<const std::pair<std::string, std::string>> headers)
        -> std::shared_ptr<Http2StreamHandle>
    {
        if (!canAcceptNewStream())
        {
            throw std::runtime_error("HTTP/2 session cannot accept new stream");
        }
        std::vector<nghttp2_nv> nva;
        nva.reserve(4U + headers.size());
        nva.push_back(makeNv(":method", method));
        nva.push_back(makeNv(":scheme", scheme));
        nva.push_back(makeNv(":authority", authority));
        nva.push_back(makeNv(":path", path));
        for (const auto& [name, value] : headers)
        {
            nva.push_back(makeNv(name, value));
        }

        const std::int32_t stream_id = nghttp2_submit_request2(impl_->session_, nullptr, nva.data(),
                                                               nva.size(), nullptr, nullptr);
        if (stream_id < 0)
        {
            throw std::runtime_error(std::string("Failed to submit HTTP/2 request: ") +
                                     nghttp2_strerror(stream_id));
        }
        auto state = std::make_shared<Http2StreamHandle::State>(impl_->executor_);
        state->stream_id_ = stream_id;
        impl_->streams_.emplace(stream_id, state);
        impl_->trackSingleStream(stream_id, state.get());
        impl_->wakeWriter();
        return std::make_shared<Http2StreamHandle>(shared_from_this(), std::move(state));
    }

    auto Http2Session::consumeWindow(std::int32_t stream_id, std::size_t bytes) noexcept -> void
    {
        if (!impl_->closed_ && impl_->session_ != nullptr && bytes > 0U)
        {
            static_cast<void>(nghttp2_session_consume(impl_->session_, stream_id, bytes));
            if (nghttp2_session_want_write(impl_->session_) != 0)
            {
                impl_->wakeWriter();
            }
        }
    }

    auto Http2Session::consumeConnectionWindow(std::size_t bytes) noexcept -> void
    {
        if (!impl_->closed_ && impl_->session_ != nullptr && bytes > 0U)
        {
            static_cast<void>(nghttp2_session_consume_connection(impl_->session_, bytes));
            impl_->wakeWriter();
        }
    }

    auto Http2Session::cancelStream(std::int32_t stream_id) noexcept -> void
    {
        auto it = impl_->streams_.find(stream_id);
        if (it == impl_->streams_.end())
        {
            return;
        }
        auto st = std::move(it->second);
        impl_->streams_.erase(it);
        impl_->untrackStream(stream_id);
        if (!impl_->closed_ && impl_->session_ != nullptr)
        {
            if (const std::size_t unconsumed = st->clearPending(); unconsumed > 0U)
            {
                static_cast<void>(nghttp2_session_consume_connection(impl_->session_, unconsumed));
            }
            static_cast<void>(nghttp2_submit_rst_stream(impl_->session_, NGHTTP2_FLAG_NONE,
                                                        stream_id, NGHTTP2_CANCEL));
            impl_->wakeWriter();
        }
        st->eof_ = true;
        st->headers_signal_.notify();
        impl_->notifyData(*st);
    }

    void Http2Session::retire() noexcept
    {
        if (impl_ && impl_->cleanDrain() && !inUse())
        {
            impl_->write_signal_.notify();
        }
        else
        {
            close();
        }
    }

    auto Http2Session::close() noexcept -> void
    {
        if (impl_ && !impl_->closed_)
        {
            impl_->failAll(std::make_exception_ptr(std::runtime_error("HTTP/2 session closed")));
            impl_->stream_.close();
        }
    }
} // namespace aria2_next::protocol::http
