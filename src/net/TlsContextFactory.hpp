#pragma once

#include <memory>
#include <mutex>
#include <optional>
#include <string>

#include <boost/asio/ssl/context.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::core
{
    class BlockingPool;
}

namespace aria2_next::net
{
    struct TlsContextOptions
    {
            bool check_certificate_ = true;
            std::string min_tls_version_ = "TLSv1.2";
            std::string ca_certificate_path_;
            std::string client_certificate_path_;
            std::string client_private_key_path_;
    };

    [[nodiscard]] auto createClientTlsContext(const TlsContextOptions& options)
        -> boost::asio::ssl::context;

    // Owned by one download. Its HTTP and FTP segments run on the same I/O executor.
    class ClientTlsContext
    {
        public:
            ClientTlsContext(core::BlockingPool& pool, TlsContextOptions options);
            [[nodiscard]] auto asyncGet() -> boost::cobalt::promise<boost::asio::ssl::context*>;

        private:
            struct State
            {
                    TlsContextOptions options_;
                    std::once_flag once_;
                    std::optional<boost::asio::ssl::context> context_;

                    explicit State(TlsContextOptions options) : options_(std::move(options)) {}
            };

            core::BlockingPool* pool_;
            std::shared_ptr<State> state_;
            bool ready_ = false;
    };
} // namespace aria2_next::net
