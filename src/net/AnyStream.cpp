#include "net/AnyStream.hpp"

#include <array>
#include <cstddef>
#include <span>
#include <utility>
#include <vector>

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

        struct ErasedWritePairOp final : boost::cobalt::op<boost::system::error_code, std::size_t>
        {
                pro::proxy<StreamFacade>* impl_ = nullptr;
                boost::asio::const_buffer first_;
                boost::asio::const_buffer second_;

                ErasedWritePairOp(pro::proxy<StreamFacade>& impl, boost::asio::const_buffer first,
                                  boost::asio::const_buffer second) noexcept
                    : impl_(&impl), first_(first), second_(second)
                {
                }

                auto
                initiate(boost::cobalt::completion_handler<boost::system::error_code, std::size_t>
                             complete) -> void override
                {
                    (*impl_)->asyncWritePair(first_, second_,
                                             IoCompletionHandler(std::move(complete)));
                }
        };

        struct ErasedWriteVecOp final : boost::cobalt::op<boost::system::error_code, std::size_t>
        {
                pro::proxy<StreamFacade>* impl_ = nullptr;
                std::span<const boost::asio::const_buffer> buffers_;

                ErasedWriteVecOp(pro::proxy<StreamFacade>& impl,
                                 std::span<const boost::asio::const_buffer> buffers) noexcept
                    : impl_(&impl), buffers_(buffers)
                {
                }

                auto
                initiate(boost::cobalt::completion_handler<boost::system::error_code, std::size_t>
                             complete) -> void override
                {
                    (*impl_)->asyncWriteVec(buffers_, IoCompletionHandler(std::move(complete)));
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

                auto asyncWritePair(boost::asio::const_buffer first,
                                    boost::asio::const_buffer second, IoCompletionHandler handler)
                    -> void
                {
                    const std::array<boost::asio::const_buffer, 2> bufs{first, second};
                    socket_.async_write_some(bufs, std::move(handler));
                }

                auto asyncWriteVec(std::span<const boost::asio::const_buffer> buffers,
                                   IoCompletionHandler handler) -> void
                {
                    socket_.async_write_some(buffers, std::move(handler));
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

    auto AnyStream::writeAll(std::span<const std::byte> first, std::span<const std::byte> second)
        -> boost::cobalt::promise<void>
    {
        if (second.empty())
        {
            co_await writeAll(first);
            co_return;
        }
        if (first.empty())
        {
            co_await writeAll(second);
            co_return;
        }
        if (!impl_.has_value())
        {
            throw boost::system::system_error(boost::asio::error::bad_descriptor);
        }
        std::size_t off1 = 0U;
        std::size_t off2 = 0U;
        while (off1 < first.size())
        {
            const auto s1 = first.subspan(off1);
            const auto n =
                co_await ErasedWritePairOp{impl_, boost::asio::buffer(s1.data(), s1.size()),
                                           boost::asio::buffer(second.data(), second.size())};
            if (n == 0U)
            {
                throw boost::system::system_error(boost::asio::error::eof);
            }
            if (n < s1.size())
            {
                off1 += n;
            }
            else
            {
                off2 = n - s1.size();
                off1 = first.size();
            }
        }
        if (off2 < second.size())
        {
            co_await writeAll(second.subspan(off2));
        }
    }

    auto AnyStream::writeAllVec(std::span<const std::span<const std::byte>> buffers)
        -> boost::cobalt::promise<void>
    {
        if (buffers.empty())
        {
            co_return;
        }
        if (!impl_.has_value())
        {
            throw boost::system::system_error(boost::asio::error::bad_descriptor);
        }
        std::array<boost::asio::const_buffer, 16> stack_bufs{};
        std::vector<boost::asio::const_buffer> heap_bufs;
        boost::asio::const_buffer* ptr = stack_bufs.data();
        std::size_t count = 0U;
        if (buffers.size() > stack_bufs.size())
        {
            heap_bufs.reserve(buffers.size());
            for (const auto& s : buffers)
            {
                if (!s.empty())
                    heap_bufs.push_back(boost::asio::buffer(s.data(), s.size()));
            }
            ptr = heap_bufs.data();
            count = heap_bufs.size();
        }
        else
        {
            for (const auto& s : buffers)
            {
                if (!s.empty())
                    stack_bufs[count++] = boost::asio::buffer(s.data(), s.size());
            }
        }
        std::size_t idx = 0U;
        while (idx < count)
        {
            const std::span<const boost::asio::const_buffer> rem(ptr + idx, count - idx);
            const auto n = co_await ErasedWriteVecOp{impl_, rem};
            if (n == 0U)
            {
                throw boost::system::system_error(boost::asio::error::eof);
            }
            std::size_t left = n;
            while (idx < count && left > 0U)
            {
                const std::size_t sz = ptr[idx].size();
                if (left < sz)
                {
                    ptr[idx] += left;
                    left = 0U;
                }
                else
                {
                    left -= sz;
                    ++idx;
                }
            }
        }
    }

    auto AnyStream::asyncWritePairDirect(std::span<const std::byte> first,
                                         std::span<const std::byte> second,
                                         IoCompletionHandler handler) -> void
    {
        impl_->asyncWritePair(boost::asio::buffer(first.data(), first.size()),
                              boost::asio::buffer(second.data(), second.size()),
                              std::move(handler));
    }

    auto AnyStream::asyncWriteVecDirect(std::span<const std::span<const std::byte>> buffers,
                                        IoCompletionHandler handler) -> void
    {
        std::array<boost::asio::const_buffer, 16> stack_bufs{};
        std::vector<boost::asio::const_buffer> heap_bufs;
        boost::asio::const_buffer* ptr = stack_bufs.data();
        std::size_t count = 0U;
        if (buffers.size() > stack_bufs.size())
        {
            heap_bufs.reserve(buffers.size());
            for (const auto& s : buffers)
            {
                if (!s.empty())
                {
                    heap_bufs.push_back(boost::asio::buffer(s.data(), s.size()));
                }
            }
            ptr = heap_bufs.data();
            count = heap_bufs.size();
        }
        else
        {
            for (const auto& s : buffers)
            {
                if (!s.empty())
                {
                    stack_bufs[count++] = boost::asio::buffer(s.data(), s.size());
                }
            }
        }
        impl_->asyncWriteVec(std::span<const boost::asio::const_buffer>(ptr, count),
                             std::move(handler));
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

    auto AnyStream::asyncFinishTls() -> boost::cobalt::task<TlsFinishResult>
    {
        if (!impl_.has_value())
        {
            co_return TlsFinishResult::notApplicable;
        }
        co_return co_await impl_->asyncFinishTls();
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
