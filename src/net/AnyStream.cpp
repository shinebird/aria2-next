#include "net/AnyStream.hpp"

#include <cstddef>
#include <span>
#include <utility>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/ssl/error.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <proxy/proxy.h>

namespace aria2_next::net
{
    namespace
    {
        struct ErasedReadOp final : boost::cobalt::op<boost::system::error_code, std::size_t>
        {
                pro::proxy<StreamFacade>* impl_ = nullptr;
                boost::asio::mutable_buffer buffer_;

                ErasedReadOp(pro::proxy<StreamFacade>& impl,
                             boost::asio::mutable_buffer buffer) noexcept
                    : impl_(&impl), buffer_(buffer)
                {
                }

                auto
                initiate(boost::cobalt::completion_handler<boost::system::error_code, std::size_t>
                             complete) -> void override
                {
                    (*impl_)->asyncReadSome(buffer_, IoCompletionHandler(std::move(complete)));
                }
        };

        struct ErasedWriteOp final : boost::cobalt::op<boost::system::error_code, std::size_t>
        {
                pro::proxy<StreamFacade>* impl_ = nullptr;
                boost::asio::const_buffer buffer_;

                ErasedWriteOp(pro::proxy<StreamFacade>& impl,
                              boost::asio::const_buffer buffer) noexcept
                    : impl_(&impl), buffer_(buffer)
                {
                }

                auto
                initiate(boost::cobalt::completion_handler<boost::system::error_code, std::size_t>
                             complete) -> void override
                {
                    (*impl_)->asyncWriteSome(buffer_, IoCompletionHandler(std::move(complete)));
                }
        };

        class TcpStreamImpl
        {
            public:
                explicit TcpStreamImpl(CobaltTcpSocket socket) noexcept : socket_(std::move(socket))
                {
                }

                auto asyncReadSome(boost::asio::mutable_buffer buffer, IoCompletionHandler handler)
                    -> void
                {
                    socket_.async_read_some(buffer, std::move(handler));
                }

                auto asyncWriteSome(boost::asio::const_buffer buffer, IoCompletionHandler handler)
                    -> void
                {
                    socket_.async_write_some(buffer, std::move(handler));
                }

                [[nodiscard]] auto getExecutor() const -> boost::asio::any_io_executor
                {
                    return const_cast<CobaltTcpSocket&>(socket_).get_executor();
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
                CobaltTcpSocket socket_;
        };
    } // namespace

    AnyStream::AnyStream(pro::proxy<StreamFacade> impl) noexcept : impl_(std::move(impl)) {}

    auto AnyStream::valid() const noexcept -> bool { return impl_.has_value(); }

    auto AnyStream::readSome(std::span<std::byte> buffer) -> boost::cobalt::promise<std::size_t>
    {
        if (!impl_.has_value())
        {
            throw boost::system::system_error(boost::asio::error::bad_descriptor);
        }
        co_return co_await ErasedReadOp{impl_, boost::asio::buffer(buffer.data(), buffer.size())};
    }

    auto AnyStream::asyncReadDirect(std::span<std::byte> buffer, IoCompletionHandler handler)
        -> void
    {
        if (!impl_.has_value())
        {
            throw boost::system::system_error(boost::asio::error::bad_descriptor);
        }
        impl_->asyncReadSome(boost::asio::buffer(buffer.data(), buffer.size()), std::move(handler));
    }

    auto AnyStream::readSomeOrEof(std::span<std::byte> buffer)
        -> boost::cobalt::promise<std::size_t>
    {
        if (!impl_.has_value())
        {
            throw boost::system::system_error(boost::asio::error::bad_descriptor);
        }
        try
        {
            co_return co_await ErasedReadOp{impl_,
                                            boost::asio::buffer(buffer.data(), buffer.size())};
        }
        catch (const boost::system::system_error& se)
        {
            if (se.code() == boost::asio::error::eof ||
                se.code() == boost::asio::ssl::error::stream_truncated)
            {
                co_return 0U;
            }
            throw;
        }
    }

    auto AnyStream::writeSome(std::span<const std::byte> buffer)
        -> boost::cobalt::promise<std::size_t>
    {
        if (!impl_.has_value())
        {
            throw boost::system::system_error(boost::asio::error::bad_descriptor);
        }
        co_return co_await ErasedWriteOp{impl_, boost::asio::buffer(buffer.data(), buffer.size())};
    }

    auto AnyStream::writeAll(std::span<const std::byte> buffer) -> boost::cobalt::promise<void>
    {
        std::size_t written = 0U;
        while (written < buffer.size())
        {
            const auto n = co_await writeSome(buffer.subspan(written));
            if (n == 0U)
            {
                throw boost::system::system_error(boost::asio::error::eof);
            }
            written += n;
        }
    }

    auto AnyStream::asyncReadErased(pro::proxy_view<const MutableBufferSeqFacade> buffers,
                                    IoCompletionHandler handler) -> void
    {
        // Synchronously extract value-type buffer before suspending (box lives on caller's stack).
        const boost::asio::mutable_buffer buf = buffers->firstMutable();
        impl_->asyncReadSome(buf, std::move(handler));
    }

    auto AnyStream::asyncWriteErased(pro::proxy_view<const ConstBufferSeqFacade> buffers,
                                     IoCompletionHandler handler) -> void
    {
        const boost::asio::const_buffer buf = buffers->firstConst();
        impl_->asyncWriteSome(buf, std::move(handler));
    }

    auto AnyStream::getExecutor() const -> boost::asio::any_io_executor
    {
        return impl_->getExecutor();
    }

    auto AnyStream::cancel() noexcept -> void
    {
        if (impl_.has_value())
        {
            impl_->cancel();
        }
    }

    auto AnyStream::close() noexcept -> void
    {
        if (impl_.has_value())
        {
            impl_->close();
        }
    }

    auto wrapTcpSocket(CobaltTcpSocket socket) -> AnyStream
    {
        return AnyStream(pro::make_proxy<StreamFacade, TcpStreamImpl>(std::move(socket)));
    }
} // namespace aria2_next::net
