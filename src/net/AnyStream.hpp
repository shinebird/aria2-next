#pragma once

#include "net/StreamFacade.hpp"

#include <cstddef>
#include <span>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/cobalt/config.hpp>
#include <boost/cobalt/promise.hpp>

#include <proxy/proxy.h>

namespace aria2_next::net
{
    using CobaltTcpSocket =
        boost::asio::basic_stream_socket<boost::asio::ip::tcp, boost::cobalt::executor>;

    class AnyStream
    {
        public:
            AnyStream() noexcept = default;
            explicit AnyStream(pro::proxy<StreamFacade> impl) noexcept;

            [[nodiscard]] auto valid() const noexcept -> bool;

            [[nodiscard]] auto readSome(std::span<std::byte> buffer)
                -> boost::cobalt::promise<std::size_t>;
            auto asyncReadDirect(std::span<std::byte> buffer, IoCompletionHandler handler) -> void;
            auto asyncWritePairDirect(std::span<const std::byte> first,
                                      std::span<const std::byte> second,
                                      IoCompletionHandler handler) -> void;
            auto asyncWriteVecDirect(std::span<const std::span<const std::byte>> buffers,
                                     IoCompletionHandler handler) -> void;
            [[nodiscard]] auto readSomeOrEof(std::span<std::byte> buffer)
                -> boost::cobalt::promise<std::size_t>;
            [[nodiscard]] auto writeSome(std::span<const std::byte> buffer)
                -> boost::cobalt::promise<std::size_t>;
            auto writeAll(std::span<const std::byte> buffer) -> boost::cobalt::promise<void>;
            auto writeAll(std::span<const std::byte> first, std::span<const std::byte> second)
                -> boost::cobalt::promise<void>;
            auto writeAllVec(std::span<const std::span<const std::byte>> buffers)
                -> boost::cobalt::promise<void>;

            auto asyncReadErased(pro::proxy_view<const MutableBufferSeqFacade> buffers,
                                 IoCompletionHandler handler) -> void;
            auto asyncWriteErased(pro::proxy_view<const ConstBufferSeqFacade> buffers,
                                  IoCompletionHandler handler) -> void;

            [[nodiscard]] auto getExecutor() const -> boost::asio::any_io_executor;
            auto cancel() noexcept -> void;
            [[nodiscard]] auto asyncFinishTls() -> boost::cobalt::task<TlsFinishResult>;
            auto close() noexcept -> void;

        private:
            pro::proxy<StreamFacade> impl_;
    };

    [[nodiscard]] auto wrapTcpSocket(CobaltTcpSocket socket) -> AnyStream;
} // namespace aria2_next::net
