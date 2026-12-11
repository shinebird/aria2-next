#include "net/TlsStream.hpp"
#include "net/CoroIoBridge.hpp"
#include "net/HandshakeSplit.hpp"
#include "net/StreamFacade.hpp"
#include "util/Compiler.hpp"

#include <algorithm>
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
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/host_name_verification.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/ssl/stream_base.hpp>
#include <boost/asio/write.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/system/error_code.hpp>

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

                auto finishHandshake() noexcept -> void { splitting_active_ = false; }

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

                CobaltTcpSocket socket_;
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

                [[nodiscard]] auto getExecutor() const -> boost::asio::any_io_executor
                {
                    return stream_->get_executor();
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
        auto ssl_stream = std::make_unique<CobaltSslStream>(
            HandshakeSplitLayer(std::move(socket), options.split_client_hello_size_,
                                options.split_mode_),
            ssl_ctx);

        if (options.reuse_control_session_ && options.session_slot_ != nullptr &&
            options.session_slot_->impl_ != nullptr)
        {
            SSL_SESSION* sess = options.session_slot_->impl_->state_->refreshFromControl();
            if (sess != nullptr)
            {
                SSL_set_session(ssl_stream->native_handle(), sess);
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

        co_await ssl_stream->async_handshake(boost::asio::ssl::stream_base::client,
                                             boost::cobalt::use_op);
        ssl_stream->next_layer().finishHandshake();

        std::shared_ptr<TlsSessionState> bound_state;
        if (options.bind_control_session_ && options.session_slot_ != nullptr &&
            options.session_slot_->impl_ != nullptr)
        {
            bound_state = options.session_slot_->impl_->state_;
        }

        co_return AnyStream(pro::make_proxy<StreamFacade, TlsStreamImpl>(std::move(ssl_stream),
                                                                         std::move(bound_state)));
    }
} // namespace aria2_next::net
