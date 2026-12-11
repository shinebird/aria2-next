#include "net/DnsResolver.hpp"
#include "util/Compiler.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <format>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/error_code.hpp>

#include <ares.h>

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
#else
    #include <netdb.h>
    #include <netinet/in.h>
#endif

namespace aria2_next::net
{
    namespace
    {
        struct AresLibraryGuard
        {
                AresLibraryGuard() { ares_library_init(ARES_LIB_INIT_ALL); }
                ~AresLibraryGuard() { ares_library_cleanup(); }
        };

        auto ensureAresInitialized() -> void
        {
            static const AresLibraryGuard guard;
            (void)guard;
        }

        struct AresResolveResult
        {
                int status_ = ARES_SUCCESS;
                std::vector<boost::asio::ip::tcp::endpoint> endpoints_;
        };

        struct AresResolveContext
        {
                boost::cobalt::executor resume_exec_;
                boost::cobalt::completion_handler<AresResolveResult> complete_;
                std::uint16_t port_ = 0U;

                AresResolveContext(boost::cobalt::executor resume_exec,
                                   boost::cobalt::completion_handler<AresResolveResult> complete,
                                   std::uint16_t port) noexcept
                    : resume_exec_(resume_exec), complete_(std::move(complete)), port_(port)
                {
                }
        };

        auto aresAddrInfoCallback(void* arg, int status, int /*timeouts*/, ares_addrinfo* result)
            -> void
        {
            std::unique_ptr<AresResolveContext> ctx(static_cast<AresResolveContext*>(arg));
            AresResolveResult out;
            out.status_ = status;

            if (status == ARES_SUCCESS && result != nullptr)
            {
                for (const ares_addrinfo_node* node = result->nodes; node != nullptr;
                     node = node->ai_next)
                {
                    if (node->ai_family == AF_INET &&
                        node->ai_addrlen >= static_cast<ares_socklen_t>(sizeof(sockaddr_in)))
                    {
                        const auto* sin = reinterpret_cast<const sockaddr_in*>(
                            node->ai_addr); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                        boost::asio::ip::address_v4::bytes_type bytes{};
                        std::memcpy(bytes.data(), &sin->sin_addr, bytes.size());
                        out.endpoints_.emplace_back(boost::asio::ip::make_address_v4(bytes),
                                                    ctx->port_);
                    }
                    else if (node->ai_family == AF_INET6 &&
                             node->ai_addrlen >= static_cast<ares_socklen_t>(sizeof(sockaddr_in6)))
                    {
                        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(
                            node->ai_addr); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                        boost::asio::ip::address_v6::bytes_type bytes{};
                        std::memcpy(bytes.data(), &sin6->sin6_addr, bytes.size());
                        out.endpoints_.emplace_back(
                            boost::asio::ip::make_address_v6(bytes, sin6->sin6_scope_id),
                            ctx->port_);
                    }
                }
            }

            if (result != nullptr)
            {
                ares_freeaddrinfo(result);
            }

            const auto exec = ctx->resume_exec_;
            auto shared_ctx = std::shared_ptr<AresResolveContext>(std::move(ctx));
            boost::asio::post(
                exec,
                [shared_ctx = std::move(shared_ctx), out = std::move(out)]() mutable -> void
                {
                    auto slot = shared_ctx->complete_.get_cancellation_slot();
                    if (slot.is_connected())
                        slot.clear();
                    shared_ctx->complete_(std::move(out));
                });
        }

        struct AresResolveOp final : boost::cobalt::op<AresResolveResult>
        {
                ares_channel_t* channel_ = nullptr;
                std::string host_;
                std::uint16_t port_ = 0U;
                bool disable_ipv6_ = false;
                boost::cobalt::executor resume_exec_;

                AresResolveOp(ares_channel_t* channel, std::string host, std::uint16_t port,
                              bool disable_ipv6, boost::cobalt::executor resume_exec) noexcept
                    : channel_(channel), host_(std::move(host)), port_(port),
                      disable_ipv6_(disable_ipv6), resume_exec_(resume_exec)
                {
                }

                auto initiate(boost::cobalt::completion_handler<AresResolveResult> complete)
                    -> void override
                {
                    auto ctx = std::make_unique<AresResolveContext>(resume_exec_,
                                                                    std::move(complete), port_);

                    auto slot = ctx->complete_.get_cancellation_slot();
                    if (slot.is_connected())
                        slot.assign(
                            [channel = channel_](boost::asio::cancellation_type type)
                            {
                                if (type != boost::asio::cancellation_type::none)
                                    ares_cancel(channel);
                            });

                    ares_addrinfo_hints hints{};
                    hints.ai_family = disable_ipv6_ ? AF_INET : AF_UNSPEC;
                    hints.ai_socktype = SOCK_STREAM;

                    ares_getaddrinfo(channel_, host_.c_str(), nullptr, &hints,
                                     &aresAddrInfoCallback, ctx.release());
                }
        };
        struct SystemResolveOp final
            : boost::cobalt::op<boost::system::error_code,
                                std::vector<boost::asio::ip::tcp::endpoint>>
        {
                boost::asio::ip::tcp::resolver resolver_;
                std::string host_;
                std::string port_str_;
                bool disable_ipv6_ = false;

                SystemResolveOp(boost::cobalt::executor exec, std::string host,
                                std::string port_str, bool disable_ipv6)
                    : resolver_(exec), host_(std::move(host)), port_str_(std::move(port_str)),
                      disable_ipv6_(disable_ipv6)
                {
                }

                auto initiate(
                    boost::cobalt::completion_handler<boost::system::error_code,
                                                      std::vector<boost::asio::ip::tcp::endpoint>>
                        complete) -> void override
                {
                    auto slot = complete.get_cancellation_slot();
                    if (slot.is_connected())
                        slot.assign(
                            [this](boost::asio::cancellation_type type)
                            {
                                if (type != boost::asio::cancellation_type::none)
                                    resolver_.cancel();
                            });
                    const bool skip_v6 = disable_ipv6_;
                    resolver_.async_resolve(
                        host_, port_str_,
                        [complete = std::move(complete), skip_v6](
                            const boost::system::error_code& ec,
                            const boost::asio::ip::tcp::resolver::results_type& results) mutable
                            -> void
                        {
                            std::vector<boost::asio::ip::tcp::endpoint> out;
                            if (!ec)
                            {
                                for (const auto& entry : results)
                                {
                                    if (skip_v6 && entry.endpoint().address().is_v6())
                                    {
                                        continue;
                                    }
                                    out.push_back(entry.endpoint());
                                }
                            }
                            auto slot = complete.get_cancellation_slot();
                            if (slot.is_connected())
                                slot.clear();
                            complete(ec, std::move(out));
                        });
                }
        };
    } // namespace

    struct DnsResolver::Impl
    {
            DnsConfig config_;
            ares_channel_t* channel_ = nullptr;

            explicit Impl(DnsConfig config) : config_(std::move(config))
            {
                if (!config_.async_dns_)
                {
                    return;
                }
                ensureAresInitialized();

                ares_options opts{};
                opts.evsys = ARES_EVSYS_DEFAULT;
                const int optmask = ARES_OPT_EVENT_THREAD;
                if (ares_init_options(&channel_, &opts, optmask) != ARES_SUCCESS)
                {
                    channel_ = nullptr;
                    return;
                }

                if (!config_.async_dns_servers_.empty())
                {
                    ares_set_servers_csv(channel_, config_.async_dns_servers_.c_str());
                }
            }

            ~Impl()
            {
                if (channel_ != nullptr)
                {
                    ares_destroy(channel_);
                    channel_ = nullptr;
                }
            }
    };

    DnsResolver::DnsResolver(DnsConfig config) : impl_(std::make_shared<Impl>(std::move(config))) {}

    DnsResolver::~DnsResolver() = default;

    auto DnsResolver::asyncResolve(std::string_view host, std::uint16_t port)
        -> boost::cobalt::promise<std::vector<boost::asio::ip::tcp::endpoint>>
    {
        // Fast path: literal IP address (strip IPv6 brackets if present).
        std::string_view clean_host = host;
        if (clean_host.size() >= 2U && clean_host.front() == '[' && clean_host.back() == ']')
        {
            clean_host = clean_host.substr(1U, clean_host.size() - 2U);
        }

        boost::system::error_code ip_ec;
        const auto literal_addr = boost::asio::ip::make_address(clean_host, ip_ec);
        if (!ip_ec)
        {
            if (impl_->config_.disable_ipv6_ && literal_addr.is_v6())
            {
                auto msg = [&]() NO_INLINE
                { return std::format("IPv6 disabled for literal address '{}'", clean_host); }();
                throw std::runtime_error(msg);
            }
            co_return std::vector<boost::asio::ip::tcp::endpoint>{
                boost::asio::ip::tcp::endpoint(literal_addr, port)};
        }

        if (impl_->channel_ != nullptr)
        {
            auto res = co_await AresResolveOp{impl_->channel_, std::string(clean_host), port,
                                              impl_->config_.disable_ipv6_,
                                              boost::cobalt::this_thread::get_executor()};
            if (res.status_ == ARES_ECANCELLED)
                throw boost::system::system_error(boost::asio::error::operation_aborted);
            if (res.status_ == ARES_SUCCESS && !res.endpoints_.empty())
            {
                co_return std::move(res.endpoints_);
            }
            // Fall through to system resolver for localhost / hosts-file edge cases.
        }

        const auto port_str = [&]() NO_INLINE { return std::format("{}", port); }();
        auto out = co_await SystemResolveOp{boost::cobalt::this_thread::get_executor(),
                                            std::string(clean_host), port_str,
                                            impl_->config_.disable_ipv6_};

        if (out.empty())
        {
            auto msg = [&]() NO_INLINE
            { return std::format("Failed to resolve host '{}'", clean_host); }();
            throw std::runtime_error(msg);
        }
        co_return out;
    }
} // namespace aria2_next::net
