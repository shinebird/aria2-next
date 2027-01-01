#include "net/TlsStream.hpp"
#include "net/CoroIoBridge.hpp"
#include "net/HandshakeSplit.hpp"
#include "net/StreamFacade.hpp"
#include "net/TlsContextFactory.hpp"
#include "util/Compiler.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <format>
#include <memory>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/error.hpp>
#include <boost/asio/ssl/host_name_verification.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/ssl/stream_base.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_coro.hpp>
#include <boost/system/error_code.hpp>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <proxy/proxy.h>

namespace aria2_next::net
{
    namespace
    {
        template <typename Seq> struct ConstBufferSeqBox
        {
                const Seq& seq_; // NOLINT(cppcoreguidelines-avoid-const-or-ref-data-members)

                [[nodiscard]] auto firstConst() const noexcept -> boost::asio::const_buffer
                {
                    for (auto it = boost::asio::buffer_sequence_begin(seq_);
                         it != boost::asio::buffer_sequence_end(seq_); ++it)
                    {
                        const boost::asio::const_buffer buf(*it);
                        if (buf.size() > 0U)
                        {
                            return buf;
                        }
                    }
                    return {};
                }
        };

        auto writeSplitCoro(CobaltTcpSocket& socket, std::vector<std::byte> flight,
                            std::size_t split_size, TlsSplitMode mode)
            -> boost::cobalt::task<IoOutcome>
        {
            const std::size_t original_size = flight.size();
            boost::system::error_code nodelay_ec;
            socket.set_option(boost::asio::ip::tcp::no_delay(true), nodelay_ec);

            if (mode == TlsSplitMode::record)
            {
                const auto frames = reframeTlsClientHelloRecords(flight, split_size);
                for (const auto& frame : frames)
                {
                    co_await boost::asio::async_write(
                        socket, boost::asio::buffer(frame.data(), frame.size()),
                        boost::cobalt::use_op);
                }
            }
            else
            {
                std::size_t offset = 0U;
                while (offset < flight.size())
                {
                    const std::size_t take = std::min(split_size, flight.size() - offset);
                    co_await boost::asio::async_write(
                        socket,
                        boost::asio::buffer(
                            flight.data() + static_cast<std::ptrdiff_t>(offset),
                            take), // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                        boost::cobalt::use_op);
                    offset += take;
                }
            }

            co_return IoOutcome{{}, original_size};
        }

        class HandshakeSplitLayer
        {
            public:
                using executor_type = CobaltTcpSocket::executor_type;
                using lowest_layer_type = CobaltTcpSocket::lowest_layer_type;

                HandshakeSplitLayer(CobaltTcpSocket socket, std::size_t split_size,
                                    TlsSplitMode split_mode) noexcept
                    : socket_(std::move(socket)), split_size_(split_size), split_mode_(split_mode),
                      splitting_active_(split_size > 0U)
                {
                }

                [[nodiscard]] auto get_executor() // NOLINT(readability-identifier-naming)
                    -> executor_type
                {
                    return socket_.get_executor();
                }

                [[nodiscard]] auto lowest_layer() // NOLINT(readability-identifier-naming)
                    -> lowest_layer_type&
                {
                    return socket_.lowest_layer();
                }

                [[nodiscard]] auto lowest_layer() const // NOLINT(readability-identifier-naming)
                    -> const lowest_layer_type&
                {
                    return socket_.lowest_layer();
                }

                auto transportSocket() noexcept -> CobaltTcpSocket& { return socket_; }
                auto finishHandshake() noexcept -> void { splitting_active_ = false; }

                [[nodiscard]] auto takeSocket() noexcept -> CobaltTcpSocket
                {
                    return std::move(socket_);
                }

                template <typename MutableBufferSequence, typename CompletionToken>
                auto async_read_some( // NOLINT(readability-identifier-naming)
                    const MutableBufferSequence& buffers, CompletionToken&& token)
                {
                    return socket_.async_read_some(buffers, std::forward<CompletionToken>(token));
                }

                template <typename ConstBufferSequence, typename CompletionToken>
                auto async_write_some( // NOLINT(readability-identifier-naming)
                    const ConstBufferSequence& buffers, CompletionToken&& token)
                {
                    return boost::asio::async_initiate<
                        CompletionToken, void(boost::system::error_code, std::size_t)>(
                        [this](auto handler, const auto& bufs) -> void
                        {
                            if (!splitting_active_)
                            {
                                socket_.async_write_some(bufs, std::move(handler));
                                return;
                            }
                            const ConstBufferSeqBox<std::remove_cvref_t<decltype(bufs)>> box{bufs};
                            asyncWriteSplitErased(
                                pro::make_proxy_view<const ConstBufferSeqFacade>(box),
                                IoCompletionHandler(std::move(handler)));
                        },
                        token, buffers);
                }

            private:
                auto asyncWriteSplitErased(pro::proxy_view<const ConstBufferSeqFacade> buffers,
                                           IoCompletionHandler handler) -> void
                {
                    const boost::asio::const_buffer first = buffers->firstConst();
                    splitting_active_ = false;

                    if (first.size() == 0U)
                    {
                        std::move(handler)(boost::system::error_code{}, 0U);
                        return;
                    }

                    const auto* raw = static_cast<const std::byte*>(first.data());
                    std::vector<std::byte> flight(
                        raw,
                        raw +
                            first
                                .size()); // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)

                    spawnIoTask(
                        boost::asio::any_io_executor(socket_.get_executor()),
                        writeSplitCoro(socket_, std::move(flight), split_size_, split_mode_),
                        std::move(handler));
                }

                mutable CobaltTcpSocket socket_;
                std::size_t split_size_ = 0U;
                TlsSplitMode split_mode_ = TlsSplitMode::record;
                bool splitting_active_ = false;
        };

        using CobaltSslStream = boost::asio::ssl::stream<HandshakeSplitLayer>;

        struct TlsSessionState
        {
                SSL* live_control_ssl_ = nullptr;
                SSL_SESSION* cached_session_ = nullptr;

                ~TlsSessionState()
                {
                    if (cached_session_ != nullptr)
                    {
                        SSL_SESSION_free(cached_session_);
                        cached_session_ = nullptr;
                    }
                }

                auto refreshFromControl() noexcept -> SSL_SESSION*
                {
                    if (live_control_ssl_ != nullptr)
                    {
                        SSL_SESSION* latest = SSL_get1_session(live_control_ssl_);
                        if (latest != nullptr)
                        {
                            if (cached_session_ != nullptr)
                            {
                                SSL_SESSION_free(cached_session_);
                            }
                            cached_session_ = latest;
                        }
                    }
                    return cached_session_;
                }
        };

        // Timer and TLS callbacks share the connection executor. A queued timer
        // completion cannot reach the socket after the operation has left scope.
        struct FinishDeadline
        {
                boost::asio::steady_timer timer_;
                bool expired_ = false;

                static auto start(CobaltTcpSocket& socket) -> std::shared_ptr<FinishDeadline>
                {
                    constexpr auto budget = std::chrono::milliseconds(50);
                    auto state = std::make_shared<FinishDeadline>(
                        boost::asio::steady_timer(socket.get_executor(), budget));
                    state->timer_.async_wait(
                        [weak = std::weak_ptr(state),
                         &socket](boost::system::error_code timer_error)
                        {
                            if (auto guard = weak.lock(); guard && !timer_error)
                            {
                                guard->expired_ = true;
                                boost::system::error_code ignored;
                                socket.close(ignored);
                            }
                        });
                    return state;
                }
        };

        class TlsStreamImpl
        {
            public:
                TlsStreamImpl(std::unique_ptr<CobaltSslStream> stream,
                              std::shared_ptr<TlsSessionState> bound_session_state) noexcept
                    : stream_(std::move(stream)),
                      bound_session_state_(std::move(bound_session_state))
                {
                    if (bound_session_state_ != nullptr && stream_ != nullptr)
                    {
                        bound_session_state_->live_control_ssl_ = stream_->native_handle();
                        bound_session_state_->refreshFromControl();
                    }
                }

                ~TlsStreamImpl()
                {
                    if (bound_session_state_ != nullptr && stream_ != nullptr &&
                        bound_session_state_->live_control_ssl_ == stream_->native_handle())
                    {
                        bound_session_state_->refreshFromControl();
                        bound_session_state_->live_control_ssl_ = nullptr;
                    }
                }

                TlsStreamImpl(TlsStreamImpl&& other) noexcept = default;
                auto operator=(TlsStreamImpl&& other) noexcept -> TlsStreamImpl& = default;

                TlsStreamImpl(const TlsStreamImpl&) = delete;
                auto operator=(const TlsStreamImpl&) -> TlsStreamImpl& = delete;

                auto asyncReadSome(boost::asio::mutable_buffer buffer, IoCompletionHandler handler)
                    -> void
                {
                    stream_->async_read_some(buffer, std::move(handler));
                }

                auto asyncWriteSome(boost::asio::const_buffer buffer, IoCompletionHandler handler)
                    -> void
                {
                    stream_->async_write_some(buffer, std::move(handler));
                }

                auto asyncWritePair(boost::asio::const_buffer first,
                                    boost::asio::const_buffer second, IoCompletionHandler handler)
                    -> void
                {
                    if (first.size() > 0U)
                    {
                        asyncWriteSome(first, std::move(handler));
                    }
                    else
                    {
                        asyncWriteSome(second, std::move(handler));
                    }
                }

                auto asyncWriteVec(std::span<const boost::asio::const_buffer> buffers,
                                   IoCompletionHandler handler) -> void
                {
                    for (const auto& b : buffers)
                    {
                        if (b.size() > 0U)
                        {
                            asyncWriteSome(b, std::move(handler));
                            return;
                        }
                    }
                    boost::asio::post(stream_->get_executor(),
                                      [h = std::move(handler)]() mutable -> void
                                      { std::move(h)(boost::system::error_code{}, 0U); });
                }

                [[nodiscard]] auto getExecutor() const -> boost::asio::any_io_executor
                {
                    return stream_->get_executor();
                }

                auto asyncFinishTls() -> boost::cobalt::task<TlsFinishResult>
                {
                    auto* ssl = stream_->native_handle();
                    if (!stream_->lowest_layer().is_open() ||
                        ::SSL_version(ssl) != TLS1_3_VERSION || ::SSL_is_init_finished(ssl) == 0 ||
                        !!(co_await boost::cobalt::this_coro::cancelled))
                    {
                        co_return TlsFinishResult::notApplicable;
                    }
                    auto deadline = FinishDeadline::start(stream_->next_layer().transportSocket());
                    auto [shutdown_error] = co_await boost::cobalt::as_tuple(
                        stream_->async_shutdown(boost::cobalt::use_op));
                    const bool complete = !shutdown_error && !deadline->expired_ &&
                                          stream_->lowest_layer().is_open() &&
                                          !(co_await boost::cobalt::this_coro::cancelled) &&
                                          (::SSL_get_shutdown(ssl) & SSL_SENT_SHUTDOWN) != 0;
                    finishTlsTickets(ssl, complete);
                    if (complete)
                    {
                        co_return TlsFinishResult::complete;
                    }
                    co_return deadline->expired_ ? TlsFinishResult::timedOut
                                                 : TlsFinishResult::failed;
                }

                auto cancel() noexcept -> void
                {
                    boost::system::error_code ignored;
                    stream_->lowest_layer().cancel(ignored);
                }

                auto close() noexcept -> void
                {
                    boost::system::error_code ignored;
                    stream_->lowest_layer().shutdown(boost::asio::ip::tcp::socket::shutdown_both,
                                                     ignored);
                    stream_->lowest_layer().close(ignored);
                }

            private:
                std::unique_ptr<CobaltSslStream> stream_;
                std::shared_ptr<TlsSessionState> bound_session_state_;
        };

        // Bulk outbound TLS stream using a custom BIO pair driven directly by Boost.Cobalt.
        // Unlike boost::asio::ssl::stream, this reads ciphertext straight into ext_bio_ via
        // BIO_nwrite0/BIO_nwrite, drains all complete TLS records in RAM with SSL_read_ex (up to
        // the caller's buffer size, e.g. 256 KiB), and never issues zero-byte WSARecv(0) calls.
        class BulkTlsStreamImpl
        {
            public:
                BulkTlsStreamImpl(CobaltTcpSocket socket, SSL* ssl, BIO* ext_bio,
                                  std::shared_ptr<TlsSessionState> bound_session_state) noexcept
                    : socket_(std::move(socket)), ssl_(ssl), ext_bio_(ext_bio),
                      bound_session_state_(std::move(bound_session_state))
                {
                    if (bound_session_state_ != nullptr && ssl_ != nullptr)
                    {
                        bound_session_state_->live_control_ssl_ = ssl_;
                        bound_session_state_->refreshFromControl();
                    }
                }

                ~BulkTlsStreamImpl()
                {
                    if (bound_session_state_ != nullptr && ssl_ != nullptr &&
                        bound_session_state_->live_control_ssl_ == ssl_)
                    {
                        bound_session_state_->refreshFromControl();
                        bound_session_state_->live_control_ssl_ = nullptr;
                    }
                    if (ext_bio_ != nullptr)
                    {
                        ::BIO_free(ext_bio_);
                        ext_bio_ = nullptr;
                    }
                    if (ssl_ != nullptr)
                    {
                        ::SSL_free(ssl_);
                        ssl_ = nullptr;
                    }
                }

                BulkTlsStreamImpl(BulkTlsStreamImpl&& other) noexcept
                    : socket_(std::move(other.socket_)), ssl_(std::exchange(other.ssl_, nullptr)),
                      ext_bio_(std::exchange(other.ext_bio_, nullptr)),
                      bound_session_state_(std::move(other.bound_session_state_)), eof_(other.eof_),
                      pending_error_(other.pending_error_)
                {
                }

                auto operator=(BulkTlsStreamImpl&& other) noexcept -> BulkTlsStreamImpl&
                {
                    if (this != &other)
                    {
                        this->~BulkTlsStreamImpl();
                        new (this) BulkTlsStreamImpl(std::move(other));
                    }
                    return *this;
                }

                BulkTlsStreamImpl(const BulkTlsStreamImpl&) = delete;
                auto operator=(const BulkTlsStreamImpl&) -> BulkTlsStreamImpl& = delete;

                auto asyncReadSome(boost::asio::mutable_buffer buffer, IoCompletionHandler handler)
                    -> void
                {
                    if (eof_ || pending_error_ || buffer.size() == 0U ||
                        ::BIO_ctrl_pending(ext_bio_) > 0U)
                    {
                        spawnIoTask(boost::asio::any_io_executor(socket_.get_executor()),
                                    readCoro(buffer), std::move(handler));
                        return;
                    }
                    startFastRead(buffer, std::move(handler));
                }

                auto asyncWriteSome(boost::asio::const_buffer buffer, IoCompletionHandler handler)
                    -> void
                {
                    if (buffer.size() == 0U || ::BIO_ctrl_pending(ext_bio_) > 0U)
                    {
                        spawnIoTask(boost::asio::any_io_executor(socket_.get_executor()),
                                    writeCoro(buffer), std::move(handler));
                        return;
                    }
                    startFastWrite(buffer, std::move(handler));
                }

                auto asyncWritePair(boost::asio::const_buffer first,
                                    boost::asio::const_buffer second, IoCompletionHandler handler)
                    -> void
                {
                    if (first.size() == 0U)
                    {
                        asyncWriteSome(second, std::move(handler));
                        return;
                    }
                    if (second.size() == 0U || ::BIO_ctrl_pending(ext_bio_) > 0U)
                    {
                        asyncWriteSome(first, std::move(handler));
                        return;
                    }
                    ::ERR_clear_error();
                    std::size_t w1 = 0U;
                    const int rc1 = ::SSL_write_ex(ssl_, first.data(), first.size(), &w1);
                    if (rc1 == 1 && w1 == first.size())
                    {
                        std::size_t w2 = 0U;
                        const int rc2 = ::SSL_write_ex(ssl_, second.data(), second.size(), &w2);
                        const std::size_t total = w1 + (rc2 == 1 ? w2 : 0U);
                        const std::size_t pending = ::BIO_ctrl_pending(ext_bio_);
                        if (pending > 0U)
                        {
                            spawnIoTask(boost::asio::any_io_executor(socket_.get_executor()),
                                        flushOutputThenReturn(total), std::move(handler));
                            return;
                        }
                        boost::asio::post(
                            socket_.get_executor(),
                            [handler = std::move(handler), total]() mutable -> void
                            { std::move(handler)(boost::system::error_code{}, total); });
                        return;
                    }
                    if (rc1 == 1 && w1 > 0U)
                    {
                        const std::size_t pending = ::BIO_ctrl_pending(ext_bio_);
                        if (pending > 0U)
                        {
                            spawnIoTask(boost::asio::any_io_executor(socket_.get_executor()),
                                        flushOutputThenReturn(w1), std::move(handler));
                            return;
                        }
                        boost::asio::post(socket_.get_executor(),
                                          [handler = std::move(handler), w1]() mutable -> void
                                          { std::move(handler)(boost::system::error_code{}, w1); });
                        return;
                    }
                    spawnIoTask(boost::asio::any_io_executor(socket_.get_executor()),
                                writeCoro(first), std::move(handler));
                }

                auto asyncWriteVec(std::span<const boost::asio::const_buffer> buffers,
                                   IoCompletionHandler handler) -> void
                {
                    if (buffers.empty())
                    {
                        boost::asio::post(socket_.get_executor(),
                                          [h = std::move(handler)]() mutable -> void
                                          { std::move(h)(boost::system::error_code{}, 0U); });
                        return;
                    }
                    if (buffers.size() == 1U || ::BIO_ctrl_pending(ext_bio_) > 0U)
                    {
                        asyncWriteSome(buffers.front(), std::move(handler));
                        return;
                    }
                    ::ERR_clear_error();
                    std::size_t total = 0U;
                    for (const auto& b : buffers)
                    {
                        if (b.size() == 0U)
                            continue;
                        std::size_t w = 0U;
                        const int rc = ::SSL_write_ex(ssl_, b.data(), b.size(), &w);
                        if (rc != 1)
                            break;
                        total += w;
                        if (w < b.size())
                            break;
                    }
                    if (total > 0U)
                    {
                        const std::size_t pending = ::BIO_ctrl_pending(ext_bio_);
                        if (pending > 0U)
                        {
                            spawnIoTask(boost::asio::any_io_executor(socket_.get_executor()),
                                        flushOutputThenReturn(total), std::move(handler));
                            return;
                        }
                        boost::asio::post(
                            socket_.get_executor(),
                            [handler = std::move(handler), total]() mutable -> void
                            { std::move(handler)(boost::system::error_code{}, total); });
                        return;
                    }
                    spawnIoTask(boost::asio::any_io_executor(socket_.get_executor()),
                                writeCoro(buffers.front()), std::move(handler));
                }

                [[nodiscard]] auto getExecutor() const -> boost::asio::any_io_executor
                {
                    return socket_.get_executor();
                }

                auto asyncFinishTls() -> boost::cobalt::task<TlsFinishResult>
                {
                    if (!socket_.is_open() || ssl_ == nullptr ||
                        ::SSL_version(ssl_) != TLS1_3_VERSION ||
                        ::SSL_is_init_finished(ssl_) == 0 || flush_in_flight_ || pending_error_ ||
                        ::SSL_pending(ssl_) != 0 ||
                        !!(co_await boost::cobalt::this_coro::cancelled))
                    {
                        co_return TlsFinishResult::notApplicable;
                    }
                    auto deadline = FinishDeadline::start(socket_);
                    auto result = co_await sendCloseNotify();
                    if (deadline->expired_)
                    {
                        result = TlsFinishResult::timedOut;
                    }
                    else if (!socket_.is_open() || !!(co_await boost::cobalt::this_coro::cancelled))
                    {
                        result = TlsFinishResult::cancelled;
                    }
                    finishTlsTickets(ssl_, result == TlsFinishResult::sent ||
                                               result == TlsFinishResult::complete);
                    co_return result;
                }

                auto cancel() noexcept -> void
                {
                    boost::system::error_code ignored;
                    socket_.cancel(ignored);
                }

                auto close() noexcept -> void
                {
                    boost::system::error_code ignored;
                    socket_.shutdown(boost::asio::ip::tcp::socket::shutdown_both, ignored);
                    socket_.close(ignored);
                }

            private:
                auto mapSslError(int ssl_err, int sys_err) noexcept -> boost::system::error_code
                {
                    if (ssl_err == SSL_ERROR_SSL)
                    {
                        return {sys_err, boost::asio::error::get_ssl_category()};
                    }
                    if (ssl_err == SSL_ERROR_SYSCALL)
                    {
                        return sys_err == 0 ? boost::system::error_code(
                                                  boost::asio::ssl::error::unspecified_system_error)
                                            : boost::system::error_code(
                                                  sys_err, boost::asio::error::get_ssl_category());
                    }
                    return boost::asio::ssl::error::unexpected_result;
                }

                // Returns true when no more immediate progress can be made (either done,
                // need socket read, or need flush).
                auto drainBuffered(std::byte* dst, std::size_t cap, std::size_t& total,
                                   boost::system::error_code& out_ec, bool& need_flush) noexcept
                    -> void
                {
                    need_flush = false;
                    out_ec = {};
                    while (total < cap)
                    {
                        ::ERR_clear_error();
                        std::size_t got = 0U;
                        const int rc = ::SSL_read_ex(
                            ssl_,
                            dst + total, // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                            cap - total, &got);
                        const int ssl_err = ::SSL_get_error(ssl_, rc);
                        const auto sys_err = static_cast<int>(::ERR_get_error());

                        if (rc == 1 && got > 0U)
                        {
                            total += got;
                        }
                        if (!flush_in_flight_ && ::BIO_ctrl_pending(ext_bio_) > 0U)
                        {
                            need_flush = true;
                            return;
                        }
                        if (rc == 1)
                        {
                            continue;
                        }
                        if (ssl_err == SSL_ERROR_WANT_WRITE)
                        {
                            need_flush = !flush_in_flight_;
                            return;
                        }
                        if (ssl_err == SSL_ERROR_WANT_READ)
                        {
                            return;
                        }
                        if (ssl_err == SSL_ERROR_ZERO_RETURN)
                        {
                            eof_ = true;
                            if (total == 0U)
                            {
                                out_ec = boost::asio::error::eof;
                            }
                            return;
                        }
                        const auto err_code = mapSslError(ssl_err, sys_err);
                        if (total > 0U)
                        {
                            pending_error_ = err_code;
                        }
                        else
                        {
                            out_ec = err_code;
                        }
                        return;
                    }
                }

                auto flushThenContinueCoro(std::byte* dst, std::size_t cap, std::size_t total)
                    -> boost::cobalt::task<IoOutcome>
                {
                    const auto flush_ec = co_await flushOutput();
                    if (flush_ec)
                    {
                        if (total > 0U)
                        {
                            pending_error_ = flush_ec;
                            co_return IoOutcome{{}, total};
                        }
                        co_return IoOutcome{flush_ec, 0U};
                    }
                    if (total >= cap)
                    {
                        co_return IoOutcome{{}, total};
                    }
                    auto rest = co_await readCoro(boost::asio::mutable_buffer(
                        dst + total, // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                        cap - total));
                    if (rest.bytes_transferred_ > 0U)
                    {
                        if (rest.ec_)
                        {
                            pending_error_ = rest.ec_;
                        }
                        co_return IoOutcome{{}, total + rest.bytes_transferred_};
                    }
                    if (total > 0U)
                    {
                        if (rest.ec_)
                        {
                            pending_error_ = rest.ec_;
                        }
                        co_return IoOutcome{{}, total};
                    }
                    co_return rest;
                }

                auto startFastRead(boost::asio::mutable_buffer buffer, IoCompletionHandler handler)
                    -> void
                {
                    auto* dst = static_cast<std::byte*>(buffer.data());
                    const std::size_t cap = buffer.size();
                    std::size_t total = 0U;
                    boost::system::error_code ec;
                    bool need_flush = false;
                    drainBuffered(dst, cap, total, ec, need_flush);
                    if (need_flush)
                    {
                        spawnIoTask(boost::asio::any_io_executor(socket_.get_executor()),
                                    flushThenContinueCoro(dst, cap, total), std::move(handler));
                        return;
                    }
                    if (total > 0U || ec)
                    {
                        boost::asio::post(
                            socket_.get_executor(),
                            [handler = std::move(handler), ec, total]() mutable -> void
                            { std::move(handler)(ec, total); });
                        return;
                    }
                    issueSocketRead(dst, cap, std::move(handler));
                }

                auto issueSocketRead(std::byte* dst, std::size_t cap, IoCompletionHandler handler)
                    -> void
                {
                    char* bio_dst = nullptr;
                    const int space = ::BIO_nwrite0(ext_bio_, &bio_dst);
                    if (space <= 0 || bio_dst == nullptr)
                    {
                        boost::asio::post(
                            socket_.get_executor(), [handler = std::move(handler)]() mutable -> void
                            { std::move(handler)(boost::asio::error::no_buffer_space, 0U); });
                        return;
                    }
                    socket_.async_read_some(
                        boost::asio::buffer(bio_dst, static_cast<std::size_t>(space)),
                        [this, dst, cap, bio_dst, handler = std::move(handler)](
                            const boost::system::error_code& read_ec, std::size_t n) mutable -> void
                        {
                            if (n > 0U)
                            {
                                char* cur = bio_dst;
                                ::BIO_nwrite(ext_bio_, &cur, static_cast<int>(n));
                            }
                            if (read_ec)
                            {
                                auto mapped = read_ec;
                                if (read_ec == boost::asio::error::eof)
                                {
                                    if (::BIO_ctrl_wpending(ext_bio_) > 0U ||
                                        (::SSL_get_shutdown(ssl_) & SSL_RECEIVED_SHUTDOWN) == 0)
                                    {
                                        mapped = boost::asio::ssl::error::stream_truncated;
                                    }
                                    else
                                    {
                                        eof_ = true;
                                    }
                                }
                                std::move(handler)(mapped, 0U);
                                return;
                            }
                            std::size_t total = 0U;
                            boost::system::error_code out_ec;
                            bool need_flush = false;
                            drainBuffered(dst, cap, total, out_ec, need_flush);
                            if (need_flush)
                            {
                                spawnIoTask(boost::asio::any_io_executor(socket_.get_executor()),
                                            flushThenContinueCoro(dst, cap, total),
                                            std::move(handler));
                                return;
                            }
                            if (total == 0U && !out_ec)
                            {
                                issueSocketRead(dst, cap, std::move(handler));
                                return;
                            }
                            std::move(handler)(out_ec, total);
                        });
                }

                auto flushOutputThenReturn(std::size_t written) -> boost::cobalt::task<IoOutcome>
                {
                    const auto flush_ec = co_await flushOutput();
                    if (flush_ec)
                    {
                        co_return IoOutcome{flush_ec, 0U};
                    }
                    co_return IoOutcome{{}, written};
                }

                auto startFastWrite(boost::asio::const_buffer in, IoCompletionHandler handler)
                    -> void
                {
                    ::ERR_clear_error();
                    std::size_t written = 0U;
                    const int rc = ::SSL_write_ex(ssl_, in.data(), in.size(), &written);
                    const int ssl_err = ::SSL_get_error(ssl_, rc);
                    const auto sys_err = static_cast<int>(::ERR_get_error());

                    if (rc == 1 && written > 0U)
                    {
                        char* src = nullptr;
                        const int avail = ::BIO_nread0(ext_bio_, &src);
                        const std::size_t pending = ::BIO_ctrl_pending(ext_bio_);
                        if (!flush_in_flight_ && avail > 0 && src != nullptr &&
                            static_cast<std::size_t>(avail) == pending)
                        {
                            flush_in_flight_ = true;
                            socket_.async_write_some(
                                boost::asio::buffer(src, static_cast<std::size_t>(avail)),
                                [this, src, pending, written,
                                 handler = std::move(handler)](const boost::system::error_code& ec,
                                                               std::size_t n) mutable -> void
                                {
                                    flush_in_flight_ = false;
                                    static_cast<void>(pending);
                                    if (n > 0U)
                                    {
                                        char* cur = src;
                                        ::BIO_nread(ext_bio_, &cur, static_cast<int>(n));
                                    }
                                    if (ec)
                                    {
                                        std::move(handler)(ec, 0U);
                                        return;
                                    }
                                    if (::BIO_ctrl_pending(ext_bio_) > 0U)
                                    {
                                        spawnIoTask(
                                            boost::asio::any_io_executor(socket_.get_executor()),
                                            flushOutputThenReturn(written), std::move(handler));
                                        return;
                                    }
                                    std::move(handler)(boost::system::error_code{}, written);
                                });
                            return;
                        }
                        if (pending > 0U)
                        {
                            spawnIoTask(boost::asio::any_io_executor(socket_.get_executor()),
                                        flushOutputThenReturn(written), std::move(handler));
                            return;
                        }
                        boost::asio::post(
                            socket_.get_executor(),
                            [handler = std::move(handler), written]() mutable -> void
                            { std::move(handler)(boost::system::error_code{}, written); });
                        return;
                    }

                    if (ssl_err == SSL_ERROR_WANT_WRITE || ssl_err == SSL_ERROR_WANT_READ)
                    {
                        spawnIoTask(boost::asio::any_io_executor(socket_.get_executor()),
                                    writeCoro(in), std::move(handler));
                        return;
                    }

                    const auto err_code = mapSslError(ssl_err, sys_err);
                    boost::asio::post(socket_.get_executor(),
                                      [handler = std::move(handler), err_code]() mutable -> void
                                      { std::move(handler)(err_code, 0U); });
                }

                auto sendCloseNotify() -> boost::cobalt::task<TlsFinishResult>
                {
                    constexpr unsigned max_steps = 16;
                    bool sent = false;
                    for (unsigned step = 0; step < max_steps; ++step)
                    {
                        ::ERR_clear_error();
                        const int result = ::SSL_shutdown(ssl_);
                        const int err = result < 0 ? ::SSL_get_error(ssl_, result) : SSL_ERROR_NONE;
                        if (result < 0 && err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
                        {
                            break;
                        }
                        if (::BIO_ctrl_pending(ext_bio_) != 0U)
                        {
                            if (co_await flushOutput())
                            {
                                break;
                            }
                            if (::BIO_ctrl_pending(ext_bio_) != 0U)
                            {
                                break;
                            }
                            sent = (::SSL_get_shutdown(ssl_) & SSL_SENT_SHUTDOWN) != 0;
                        }
                        else if (err == SSL_ERROR_WANT_WRITE)
                        {
                            break;
                        }
                        if (err == SSL_ERROR_WANT_WRITE)
                        {
                            continue;
                        }
                        if (!sent)
                        {
                            break;
                        }
                        if (result == 1)
                        {
                            co_return TlsFinishResult::complete;
                        }
                        // One-way shutdown is sufficient after a complete HTTP message.
                        // A sent flag alone is insufficient. The BIO must have been drained.
                        co_return TlsFinishResult::sent;
                    }
                    co_return TlsFinishResult::failed;
                }

                auto flushOutput() -> boost::cobalt::task<boost::system::error_code>
                {
                    if (flush_in_flight_)
                    {
                        co_return boost::system::error_code{};
                    }
                    struct FlushGuard
                    {
                            bool& flag_;
                            ~FlushGuard() noexcept { flag_ = false; }
                    };
                    flush_in_flight_ = true;
                    FlushGuard guard{flush_in_flight_};
                    while (::BIO_ctrl_pending(ext_bio_) > 0U)
                    {
                        char* src = nullptr;
                        const int avail = ::BIO_nread0(ext_bio_, &src);
                        if (avail <= 0 || src == nullptr)
                        {
                            break;
                        }
                        auto [ec, n] = co_await boost::cobalt::as_tuple(boost::asio::async_write(
                            socket_, boost::asio::buffer(src, static_cast<std::size_t>(avail)),
                            boost::cobalt::use_op));
                        if (n > 0U)
                        {
                            ::BIO_nread(ext_bio_, &src, static_cast<int>(n));
                        }
                        if (ec)
                        {
                            co_return ec;
                        }
                    }
                    co_return boost::system::error_code{};
                }

                auto readCoro(boost::asio::mutable_buffer out) -> boost::cobalt::task<IoOutcome>
                {
                    if (out.size() == 0U)
                    {
                        co_return IoOutcome{{}, 0U};
                    }
                    if (pending_error_)
                    {
                        co_return IoOutcome{std::exchange(pending_error_, {}), 0U};
                    }
                    if (eof_)
                    {
                        co_return IoOutcome{boost::asio::error::eof, 0U};
                    }

                    auto* dst = static_cast<std::byte*>(out.data());
                    const std::size_t cap = out.size();
                    std::size_t total = 0U;

                    while (total < cap)
                    {
                        ::ERR_clear_error();
                        std::size_t got = 0U;
                        const int rc = ::SSL_read_ex(
                            ssl_,
                            dst + total, // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                            cap - total, &got);
                        const int ssl_err = ::SSL_get_error(ssl_, rc);
                        const auto sys_err = static_cast<int>(::ERR_get_error());

                        if (rc == 1 && got > 0U)
                        {
                            total += got;
                        }

                        if (::BIO_ctrl_pending(ext_bio_) > 0U)
                        {
                            const auto flush_ec = co_await flushOutput();
                            if (flush_ec)
                            {
                                if (total > 0U)
                                {
                                    pending_error_ = flush_ec;
                                    co_return IoOutcome{{}, total};
                                }
                                co_return IoOutcome{flush_ec, 0U};
                            }
                            if (ssl_err == SSL_ERROR_WANT_WRITE)
                            {
                                continue;
                            }
                        }

                        if (rc == 1)
                        {
                            continue;
                        }

                        if (ssl_err == SSL_ERROR_WANT_WRITE)
                        {
                            continue;
                        }

                        if (ssl_err == SSL_ERROR_WANT_READ)
                        {
                            // Never wait on the socket once decrypted bytes are ready to return.
                            if (total > 0U)
                            {
                                co_return IoOutcome{{}, total};
                            }

                            char* bio_dst = nullptr;
                            const int space = ::BIO_nwrite0(ext_bio_, &bio_dst);
                            if (space <= 0 || bio_dst == nullptr)
                            {
                                co_return IoOutcome{boost::asio::error::no_buffer_space, 0U};
                            }

                            auto [read_ec, n] =
                                co_await boost::cobalt::as_tuple(socket_.async_read_some(
                                    boost::asio::buffer(bio_dst, static_cast<std::size_t>(space)),
                                    boost::cobalt::use_op));
                            if (n > 0U)
                            {
                                ::BIO_nwrite(ext_bio_, &bio_dst, static_cast<int>(n));
                            }
                            if (read_ec)
                            {
                                if (read_ec == boost::asio::error::eof)
                                {
                                    if (::BIO_ctrl_wpending(ext_bio_) > 0U ||
                                        (::SSL_get_shutdown(ssl_) & SSL_RECEIVED_SHUTDOWN) == 0)
                                    {
                                        co_return IoOutcome{
                                            boost::asio::ssl::error::stream_truncated, 0U};
                                    }
                                    eof_ = true;
                                }
                                co_return IoOutcome{read_ec, 0U};
                            }
                            continue;
                        }

                        if (ssl_err == SSL_ERROR_ZERO_RETURN)
                        {
                            eof_ = true;
                            co_return IoOutcome{total > 0U ? boost::system::error_code{}
                                                           : boost::asio::error::eof,
                                                total};
                        }

                        boost::system::error_code err_code;
                        if (ssl_err == SSL_ERROR_SSL)
                        {
                            err_code = boost::system::error_code(
                                sys_err, boost::asio::error::get_ssl_category());
                        }
                        else if (ssl_err == SSL_ERROR_SYSCALL)
                        {
                            err_code = sys_err == 0
                                           ? boost::asio::ssl::error::unspecified_system_error
                                           : boost::system::error_code(
                                                 sys_err, boost::asio::error::get_ssl_category());
                        }
                        else
                        {
                            err_code = boost::asio::ssl::error::unexpected_result;
                        }

                        if (total > 0U)
                        {
                            pending_error_ = err_code;
                            co_return IoOutcome{{}, total};
                        }
                        co_return IoOutcome{err_code, 0U};
                    }

                    co_return IoOutcome{{}, total};
                }

                auto writeCoro(boost::asio::const_buffer in) -> boost::cobalt::task<IoOutcome>
                {
                    if (in.size() == 0U)
                    {
                        co_return IoOutcome{{}, 0U};
                    }

                    for (;;)
                    {
                        ::ERR_clear_error();
                        std::size_t written = 0U;
                        const int rc = ::SSL_write_ex(ssl_, in.data(), in.size(), &written);
                        const int ssl_err = ::SSL_get_error(ssl_, rc);
                        const auto sys_err = static_cast<int>(::ERR_get_error());

                        if (::BIO_ctrl_pending(ext_bio_) > 0U)
                        {
                            const auto flush_ec = co_await flushOutput();
                            if (flush_ec)
                            {
                                co_return IoOutcome{flush_ec, 0U};
                            }
                        }

                        if (rc == 1 && written > 0U)
                        {
                            co_return IoOutcome{{}, written};
                        }

                        if (ssl_err == SSL_ERROR_WANT_WRITE)
                        {
                            continue;
                        }

                        if (ssl_err == SSL_ERROR_WANT_READ)
                        {
                            char* bio_dst = nullptr;
                            const int space = ::BIO_nwrite0(ext_bio_, &bio_dst);
                            if (space <= 0 || bio_dst == nullptr)
                            {
                                co_return IoOutcome{boost::asio::error::no_buffer_space, 0U};
                            }
                            auto [read_ec, n] =
                                co_await boost::cobalt::as_tuple(socket_.async_read_some(
                                    boost::asio::buffer(bio_dst, static_cast<std::size_t>(space)),
                                    boost::cobalt::use_op));
                            if (n > 0U)
                            {
                                ::BIO_nwrite(ext_bio_, &bio_dst, static_cast<int>(n));
                            }
                            if (read_ec)
                            {
                                co_return IoOutcome{read_ec, 0U};
                            }
                            continue;
                        }

                        if (ssl_err == SSL_ERROR_SSL)
                        {
                            co_return IoOutcome{
                                boost::system::error_code(sys_err,
                                                          boost::asio::error::get_ssl_category()),
                                0U};
                        }
                        if (ssl_err == SSL_ERROR_SYSCALL)
                        {
                            co_return IoOutcome{
                                sys_err == 0 ? boost::asio::ssl::error::unspecified_system_error
                                             : boost::system::error_code(
                                                   sys_err, boost::asio::error::get_ssl_category()),
                                0U};
                        }
                        co_return IoOutcome{boost::asio::ssl::error::unexpected_result, 0U};
                    }
                }

                mutable CobaltTcpSocket socket_;
                SSL* ssl_ = nullptr;
                BIO* ext_bio_ = nullptr;
                std::shared_ptr<TlsSessionState> bound_session_state_;
                bool eof_ = false;
                bool flush_in_flight_ = false;
                boost::system::error_code pending_error_;
        };
    } // namespace

    struct TlsSessionSlot::Impl
    {
            std::shared_ptr<TlsSessionState> state_ = std::make_shared<TlsSessionState>();
    };

    TlsSessionSlot::TlsSessionSlot() : impl_(std::make_shared<Impl>()) {}
    TlsSessionSlot::~TlsSessionSlot() = default;
    TlsSessionSlot::TlsSessionSlot(TlsSessionSlot&&) noexcept = default;
    auto TlsSessionSlot::operator=(TlsSessionSlot&&) noexcept -> TlsSessionSlot& = default;

    auto upgradeToTlsStream(CobaltTcpSocket socket, boost::asio::ssl::context& ssl_ctx,
                            TlsHandshakeOptions options) -> boost::cobalt::promise<AnyStream>
    {
        const bool use_bulk_tls = options.input_buffer_size_ >= 65536U;
        auto ssl_stream = std::make_unique<CobaltSslStream>(
            HandshakeSplitLayer(std::move(socket), options.split_client_hello_size_,
                                options.split_mode_),
            ssl_ctx, use_bulk_tls ? 0U : options.input_buffer_size_,
            use_bulk_tls ? 0U : options.output_buffer_size_);

        if (options.reuse_control_session_ && options.session_slot_ != nullptr &&
            options.session_slot_->impl_ != nullptr)
        {
            SSL_SESSION* sess = options.session_slot_->impl_->state_->refreshFromControl();
            if (sess != nullptr)
            {
                SSL_set_session(ssl_stream->native_handle(), sess);
            }
        }
        else if (!options.session_cache_key_.empty())
        {
            setTlsSessionCacheKey(ssl_stream->native_handle(), options.session_cache_key_);
            if (SSL_SESSION* cached =
                    acquireCachedTlsSession(ssl_ctx.native_handle(), options.session_cache_key_);
                cached != nullptr)
            {
                ::SSL_set_session(ssl_stream->native_handle(), cached);
                ::SSL_SESSION_free(cached);
            }
        }

        if (!options.sni_host_.empty())
        {
            boost::system::error_code ip_ec;
            boost::asio::ip::make_address(options.sni_host_, ip_ec);
            if (ip_ec)
            {
                if (SSL_set_tlsext_host_name(ssl_stream->native_handle(),
                                             options.sni_host_.c_str()) != 1)
                {
                    auto msg = [&]() NO_INLINE
                    { return std::format("Failed to set TLS SNI host '{}'", options.sni_host_); }();
                    throw std::runtime_error(msg);
                }
            }
            if (options.verify_peer_)
            {
                ssl_stream->set_verify_callback(
                    boost::asio::ssl::host_name_verification(options.sni_host_));
            }
        }

        if (!options.alpn_protocols_.empty())
        {
            std::vector<unsigned char> wire;
            for (const auto& proto : options.alpn_protocols_)
            {
                if (proto.empty() || proto.size() > 255U)
                {
                    throw std::invalid_argument("Invalid ALPN protocol name");
                }
                wire.push_back(static_cast<unsigned char>(proto.size()));
                wire.insert(wire.end(), proto.begin(), proto.end());
            }
            if (::SSL_set_alpn_protos(ssl_stream->native_handle(), wire.data(),
                                      static_cast<unsigned>(wire.size())) != 0)
            {
                throw std::runtime_error("Failed to configure TLS ALPN protocols");
            }
        }

        co_await ssl_stream->async_handshake(boost::asio::ssl::stream_base::client,
                                             boost::cobalt::use_op);
        ssl_stream->next_layer().finishHandshake();
        // The first small HTTP request follows the client's Finished record.
        // Avoid waiting for a delayed TCP ACK before sending that request.
        auto* established = ssl_stream->native_handle();
        if (options.session_cache_key_.starts_with("http:") &&
            ::SSL_version(established) == TLS1_3_VERSION && ::SSL_session_reused(established) == 1)
        {
            boost::system::error_code ignored;
            ssl_stream->next_layer().transportSocket().set_option(
                boost::asio::ip::tcp::no_delay(true), ignored);
        }

        if (options.negotiated_alpn_ != nullptr)
        {
            const unsigned char* selected = nullptr;
            unsigned int selected_len = 0U;
            ::SSL_get0_alpn_selected(ssl_stream->native_handle(), &selected, &selected_len);
            if (selected != nullptr && selected_len > 0U)
            {
                options.negotiated_alpn_->assign(
                    reinterpret_cast<const char*>(
                        selected), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                    selected_len);
            }
            else
            {
                options.negotiated_alpn_->clear();
            }
        }

        std::shared_ptr<TlsSessionState> bound_state;
        if (options.bind_control_session_ && options.session_slot_ != nullptr &&
            options.session_slot_->impl_ != nullptr)
        {
            bound_state = options.session_slot_->impl_->state_;
        }

        if (options.input_buffer_size_ >= 65536U)
        {
            SSL* ssl = ssl_stream->native_handle();
            if (ssl != nullptr && ::SSL_pending(ssl) == 0 &&
                ::BIO_ctrl_pending(::SSL_get_rbio(ssl)) == 0 &&
                ::BIO_ctrl_pending(::SSL_get_wbio(ssl)) == 0)
            {
                BIO* int_bio = nullptr;
                BIO* ext_bio = nullptr;
                const std::size_t out_buf_size =
                    options.output_buffer_size_ > 0U ? options.output_buffer_size_ : 17U * 1024U;
                if (::BIO_new_bio_pair(&int_bio, out_buf_size, &ext_bio,
                                       options.input_buffer_size_) == 1)
                {
                    // Keep the SSL handle alive across ssl_stream destruction. Handshake
                    // verification is complete, so drop Asio's private verify callback cleanly.
                    ::SSL_set_verify(ssl, SSL_VERIFY_NONE, nullptr);
                    ::SSL_up_ref(ssl);
                    auto raw_socket = ssl_stream->next_layer().takeSocket();
                    ssl_stream.reset();
                    ::SSL_set_bio(ssl, int_bio, int_bio);
                    if (options.output_buffer_size_ == 0U)
                    {
                        ::SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE);
                    }
                    ::SSL_set_mode(ssl, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
                    co_return AnyStream(pro::make_proxy<StreamFacade, BulkTlsStreamImpl>(
                        std::move(raw_socket), ssl, ext_bio, std::move(bound_state)));
                }
            }
        }

        co_return AnyStream(pro::make_proxy<StreamFacade, TlsStreamImpl>(std::move(ssl_stream),
                                                                         std::move(bound_state)));
    }
} // namespace aria2_next::net
