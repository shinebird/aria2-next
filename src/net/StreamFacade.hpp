#pragma once

#include "net/CoroIoBridge.hpp"

#include <span>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/cobalt/task.hpp>

#include <proxy/proxy.h>
#include <proxy/proxy_macros.h>

namespace aria2_next::net
{
    enum class TlsFinishResult : unsigned char
    {
        notApplicable,
        sent,
        complete,
        failed,
        timedOut,
        cancelled,
    };

    inline auto noTlsFinish() -> boost::cobalt::task<TlsFinishResult>
    {
        co_return TlsFinishResult::notApplicable;
    }

    template <class Stream>
    auto finishTransport(Stream& stream) -> boost::cobalt::task<TlsFinishResult>
    {
        if constexpr (requires { stream.asyncFinishTls(); })
        {
            return stream.asyncFinishTls();
        }
        else
        {
            return noTlsFinish();
        }
    }

    PRO_DEF_MEM_DISPATCH(MemFirstMutable, firstMutable);
    PRO_DEF_MEM_DISPATCH(MemFirstConst, firstConst);

    struct MutableBufferSeqFacade
        : pro::facade_builder::add_convention<MemFirstMutable, auto() const noexcept
                                              -> boost::asio::mutable_buffer>::build
    {
    };

    struct ConstBufferSeqFacade
        : pro::facade_builder::add_convention<MemFirstConst, auto() const noexcept
                                              -> boost::asio::const_buffer>::build
    {
    };

    PRO_DEF_MEM_DISPATCH(MemAsyncReadSome, asyncReadSome);
    PRO_DEF_MEM_DISPATCH(MemAsyncWriteSome, asyncWriteSome);
    PRO_DEF_MEM_DISPATCH(MemAsyncWritePair, asyncWritePair);
    PRO_DEF_MEM_DISPATCH(MemAsyncWriteVec, asyncWriteVec);
    PRO_DEF_MEM_DISPATCH(MemGetExecutor, getExecutor);
    PRO_DEF_MEM_DISPATCH(MemCancel, cancel);
    PRO_DEF_FREE_AS_MEM_DISPATCH(MemFinishTls, finishTransport, asyncFinishTls);
    PRO_DEF_MEM_DISPATCH(MemClose, close);

    struct StreamFacade
        : pro::facade_builder::add_convention<
              MemAsyncReadSome, auto(boost::asio::mutable_buffer, IoCompletionHandler)->void>::
              add_convention<MemAsyncWriteSome,
                             auto(boost::asio::const_buffer, IoCompletionHandler)->void>::
                  add_convention<MemAsyncWritePair,
                                 auto(boost::asio::const_buffer, boost::asio::const_buffer,
                                      IoCompletionHandler)
                                     ->void>::
                      add_convention<
                          MemAsyncWriteVec,
                          auto(std::span<const boost::asio::const_buffer>, IoCompletionHandler)
                              ->void>::add_convention<MemGetExecutor,
                                                      auto() const->boost::asio::any_io_executor>::
                          add_convention<MemCancel, auto() noexcept -> void>::
                              add_convention<MemClose, auto() noexcept -> void>::add_convention<
                                  MemFinishTls, auto()->boost::cobalt::task<TlsFinishResult>>::build
    {
    };
} // namespace aria2_next::net
