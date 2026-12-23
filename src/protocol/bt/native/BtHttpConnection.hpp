#pragma once

#include "net/HandshakeSplit.hpp"

#include <chrono>
#include <cstddef>
#include <memory>
#include <string>
#include <string_view>

#include <boost/asio/ip/tcp.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::net
{
    class AnyStream;
    class ClientTlsContext;
} // namespace aria2_next::net

namespace aria2_next::bt::native
{
    struct BtHttpTls
    {
            net::ClientTlsContext* context_{};
            bool verify_{true};
            std::size_t split_size_{};
            net::TlsSplitMode split_mode_{net::TlsSplitMode::record};
    };

    // Parse at admission without an executor. All operations after begin()
    // belong to one executor and borrow the task's TLS context.
    class BtHttpConnection
    {
        public:
            enum class Role
            {
                tracker,
                web_seed
            };
            BtHttpConnection(std::string_view url, Role role, BtHttpTls tls);
            ~BtHttpConnection();
            BtHttpConnection(const BtHttpConnection&) = delete;
            auto operator=(const BtHttpConnection&) -> BtHttpConnection& = delete;

            [[nodiscard]] auto https() const noexcept -> bool { return https_; }
            [[nodiscard]] auto authority() const noexcept -> std::string_view { return authority_; }
            [[nodiscard]] auto path() const noexcept -> std::string_view { return path_; }
            // Includes the delimiter, even for an empty query.
            [[nodiscard]] auto query() const noexcept -> std::string_view { return query_; }

            // One deadline covers connect, request, body and any tracker peer DNS.
            // Always await finish before reusing or destroying the connection.
            void begin(std::chrono::milliseconds timeout);
            auto connect() -> boost::cobalt::promise<net::AnyStream*>;
            auto resolve(std::string_view host, std::string_view service)
                -> boost::cobalt::promise<boost::asio::ip::tcp::resolver::results_type>;
            auto finish(bool keepAlive) -> boost::cobalt::promise<void>;
            void cancel() noexcept;

        private:
            struct State;
            std::string host_, service_, authority_, path_, query_;
            BtHttpTls tls_;
            Role role_;
            bool https_{};
            std::unique_ptr<State> state_;
    };
} // namespace aria2_next::bt::native
