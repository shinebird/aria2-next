#include "rpc/Rpc.hpp"
#include "util/Log.hpp"
#include "util/StringUtil.hpp"

#if defined(ARIA2_NEXT_ENABLE_WEBUI)
    #include "EmbedData.hpp"
#endif

#include <algorithm>
#include <chrono>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>

#include <boost/asio/ip/v6_only.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast.hpp>
#include <boost/beast/ssl.hpp>
#include <boost/beast/websocket/ssl.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/result.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/url.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>

namespace aria2_next::rpc
{
    namespace asio = boost::asio;
    namespace beast = boost::beast;
    namespace http = beast::http;
    namespace ws = beast::websocket;
    namespace co = boost::cobalt;
    using tcp = asio::ip::tcp;
    using option::PrefId;
    using namespace std::chrono_literals;
    namespace
    {
        std::string decoded(std::string_view s)
        {
            if (s.empty())
                return {};
            if (s.size() % 4)
                throw std::invalid_argument("Invalid base64");
            std::string out(3 * (s.size() / 4), '\0');
            int len = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                                      reinterpret_cast<const unsigned char*>(s.data()),
                                      static_cast<int>(s.size()));
            if (len < 0)
                throw std::invalid_argument("Invalid base64");
            if (s.ends_with("="))
                --len;
            if (s.ends_with("=="))
                --len;
            out.resize(static_cast<size_t>(len));
            return out;
        }

#if defined(ARIA2_NEXT_ENABLE_WEBUI)
        constexpr std::string_view webui_csp =
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self' ws: wss:";

        auto mimeTypeForPath(std::string_view path) -> std::string_view
        {
            const std::filesystem::path p(
                std::u8string_view(reinterpret_cast<const char8_t*>(path.data()), path.size()));
            const auto ext = util::toLowerAscii(p.extension().string());
            if (ext == ".html" || ext == ".htm")
                return "text/html; charset=utf-8";
            if (ext == ".js" || ext == ".mjs")
                return "application/javascript; charset=utf-8";
            if (ext == ".css")
                return "text/css; charset=utf-8";
            if (ext == ".json")
                return "application/json; charset=utf-8";
            if (ext == ".svg")
                return "image/svg+xml";
            if (ext == ".png")
                return "image/png";
            if (ext == ".jpg" || ext == ".jpeg")
                return "image/jpeg";
            if (ext == ".ico")
                return "image/x-icon";
            if (ext == ".woff2")
                return "font/woff2";
            if (ext == ".wasm")
                return "application/wasm";
            return "application/octet-stream";
        }

        auto setWebUiSecurityHeaders(http::response<http::string_body>& res) -> void
        {
            res.set(http::field::content_security_policy, webui_csp);
            res.set("X-Content-Type-Options", "nosniff");
        }

        auto serveWebUiAsset(const http::request<http::string_body>& req,
                             http::response<http::string_body>& res, std::string_view path,
                             std::string_view dev_dir) -> void
        {
            std::string_view clean_path = path;
            if (clean_path.find("..") != std::string_view::npos ||
                clean_path.find('\\') != std::string_view::npos ||
                clean_path.find('\0') != std::string_view::npos)
            {
                res.result(http::status::not_found);
                res.prepare_payload();
                return;
            }
            if (clean_path == "/ui/")
                clean_path = "/ui/index.html";

            const auto is_head = req.method() == http::verb::head;
            setWebUiSecurityHeaders(res);

    #if defined(ARIA2_NEXT_ENABLE_WEBUI_DIR)
            if (!dev_dir.empty())
            {
                namespace fs = std::filesystem;
                std::error_code ec;
                const fs::path root = fs::weakly_canonical(
                    fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(dev_dir.data()),
                                                dev_dir.size())),
                    ec);
                if (!ec && fs::is_directory(root, ec))
                {
                    std::string_view rel =
                        clean_path.starts_with("/ui/") ? clean_path.substr(4) : clean_path;
                    fs::path target = fs::weakly_canonical(
                        root / fs::path(std::u8string_view(
                                   reinterpret_cast<const char8_t*>(rel.data()), rel.size())),
                        ec);
                    if (ec || !fs::is_regular_file(target, ec))
                    {
                        if (!fs::path(std::u8string_view(
                                          reinterpret_cast<const char8_t*>(rel.data()), rel.size()))
                                 .has_extension())
                        {
                            target = fs::weakly_canonical(root / "index.html", ec);
                        }
                    }
                    const auto root_str = root.generic_u8string();
                    const auto target_str = target.generic_u8string();
                    const bool inside =
                        target_str.starts_with(root_str) && (target_str.size() == root_str.size() ||
                                                             target_str[root_str.size()] == u8'/');
                    if (!ec && inside && fs::is_regular_file(target, ec))
                    {
                        std::ifstream in(target, std::ios::binary);
                        if (in.is_open())
                        {
                            std::string content((std::istreambuf_iterator<char>(in)),
                                                std::istreambuf_iterator<char>());
                            const auto target_utf8 =
                                std::string(reinterpret_cast<const char*>(target_str.data()),
                                            target_str.size());
                            res.set(http::field::content_type, mimeTypeForPath(target_utf8));
                            res.content_length(content.size());
                            if (!is_head)
                                res.body() = std::move(content);
                            return;
                        }
                    }
                }
                res.result(http::status::not_found);
                res.prepare_payload();
                return;
            }
    #else
            (void)dev_dir;
    #endif

            auto entry = webui::findEmbeddedAsset(clean_path);
            if (!entry.has_value())
            {
                const std::filesystem::path rel(std::u8string_view(
                    reinterpret_cast<const char8_t*>(clean_path.data()), clean_path.size()));
                if (!rel.has_extension())
                {
                    entry = webui::findEmbeddedAsset("/ui/index.html");
                }
            }
            if (!entry.has_value())
            {
                res.result(http::status::not_found);
                res.prepare_payload();
                return;
            }
            res.set(http::field::etag, entry->etag_);
            res.set(http::field::cache_control,
                    entry->path_ == "/ui/index.html" ? "no-cache" : "public, max-age=31536000");
            if (req[http::field::if_none_match] == entry->etag_)
            {
                res.result(http::status::not_modified);
                res.prepare_payload();
                return;
            }
            res.set(http::field::content_type, entry->mime_type_);
            res.content_length(entry->data_.size());
            if (!is_head && !entry->data_.empty())
            {
                res.body().assign(reinterpret_cast<const char*>(entry->data_.data()),
                                  entry->data_.size());
            }
        }
#endif
    } // namespace
    struct Server::State : std::enable_shared_from_this<State>
    {
            core::DownloadEngine& engine;
            Dispatcher dispatcher;
            co::executor exec = co::this_thread::get_executor();
            std::optional<asio::ssl::context> tls;
            std::vector<std::unique_ptr<tcp::acceptor>> acceptors;
            struct Client
            {
                    virtual void close() = 0;
                    virtual void notify(const std::string&) = 0;
                    virtual ~Client() = default;
            };
            std::set<std::shared_ptr<Client>> clients;
            asio::steady_timer closed{exec};
            bool stopped = false;
            explicit State(core::DownloadEngine& e) : engine(e), dispatcher(e) {}
            template <class Stream>
            struct Session final : Client, std::enable_shared_from_this<Session<Stream>>
            {
                    std::shared_ptr<State> server;
                    ws::stream<Stream> socket;
                    bool upgraded = false, writing = false;
                    std::deque<std::pair<std::string, bool>> queue;
                    std::size_t queued = 0;
                    template <class... Args>
                    Session(std::shared_ptr<State> state, Args&&... args)
                        : server(std::move(state)), socket(std::forward<Args>(args)...)
                    {
                    }
                    void close() override
                    {
                        boost::system::error_code ec;
                        beast::get_lowest_layer(socket).socket().close(ec);
                    }
                    void send(std::string text, bool shutdown)
                    {
                        if (queue.size() >= 256 || queued > 8 * 1024 * 1024)
                        {
                            close();
                            return;
                        }
                        queued += text.size();
                        queue.emplace_back(std::move(text), shutdown);
                        if (!writing)
                            +drain(this->shared_from_this());
                    }
                    void notify(const std::string& s) override
                    {
                        if (upgraded)
                            send(s, false);
                    }
                    static co::promise<void> drain(std::shared_ptr<Session> self)
                    {
                        self->writing = true;
                        try
                        {
                            while (!self->queue.empty() && !self->server->stopped)
                            {
                                const auto& [data, shutdown] = self->queue.front();
                                co_await self->socket.async_write(asio::buffer(data), co::use_op);
                                if (shutdown && !self->server->stopped)
                                    self->server->engine.requestStop();
                                self->queued -= data.size();
                                self->queue.pop_front();
                            }
                        }
                        catch (const std::exception&)
                        {
                            self->close();
                        }
                        self->writing = false;
                    }
                    static co::promise<void> run(std::shared_ptr<Session> self)
                    {
                        try
                        {
                            co_await self->serve();
                        }
                        catch (const std::exception& ex)
                        {
                            A2_LOG_DEBUG("RPC connection ended: {}", ex.what());
                        }
                        self->close();
                        self->server->clients.erase(self);
                        self->server->closed.cancel();
                    }
                    co::promise<void> serve()
                    {
                        auto& stream = socket.next_layer();
                        auto& lowest = beast::get_lowest_layer(socket);
                        lowest.expires_after(30s);
                        if constexpr (!std::same_as<Stream, beast::tcp_stream>)
                            co_await stream.async_handshake(asio::ssl::stream_base::server,
                                                            co::use_op);
                        beast::flat_buffer buf;
                        auto& opts = server->engine.options();
                        const auto limit =
                            util::parseUnitNumber(opts.getView(PrefId::rpc_max_request_size))
                                .value();
                        while (!server->stopped)
                        {
                            http::request_parser<http::string_body> parser;
                            parser.body_limit(static_cast<uint64_t>(limit));
                            auto [read_error, n] = co_await co::as_tuple(
                                http::async_read(stream, buf, parser, co::use_op));
                            if (read_error)
                            {
                                if (read_error == http::error::body_limit)
                                {
                                    http::response<http::empty_body> too_big{
                                        http::status::payload_too_large, 11};
                                    too_big.keep_alive(false);
                                    too_big.content_length(0);
                                    co_await http::async_write(stream, too_big, co::use_op);
                                }
                                co_return;
                            }
                            if (server->stopped)
                                co_return;
                            auto req = parser.release();
                            http::response<http::string_body> res{http::status::ok, req.version()};
                            bool shutdown = false;
                            co_await server->prepareResponse(req, res, shutdown);
                            if (res.result() == http::status::switching_protocols)
                            {
                                lowest.expires_never();
                                socket.set_option(
                                    ws::stream_base::timeout::suggested(beast::role_type::server));
                                socket.read_message_max(static_cast<uint64_t>(limit));
                                co_await socket.async_accept(req, co::use_op);
                                socket.text(true);
                                upgraded = true;
                                while (!server->stopped)
                                {
                                    beast::flat_buffer msg;
                                    co_await socket.async_read(msg, co::use_op);
                                    if (server->stopped)
                                        break;
                                    auto r = co_await server->jsonReply(
                                        beast::buffers_to_string(msg.data()));
                                    send(json::serialize(r.body), r.shutdown);
                                }
                                co_return;
                            }
                            lowest.expires_after(30s);
                            co_await http::async_write(stream, res, co::use_op);
                            if (server->stopped)
                                co_return;
                            if (shutdown)
                            {
                                server->engine.requestStop();
                                co_return;
                            }
                            if (!res.keep_alive())
                                co_return;
                        }
                    }
            };
            co::promise<Reply> jsonReply(std::string body)
            {
                boost::system::error_code ec;
                auto v = json::parse(body, ec);
                if (ec)
                    co_return Reply{
                        json::object{{"jsonrpc", "2.0"},
                                     {"id", nullptr},
                                     {"error", {{"code", -32700}, {"message", "Parse error"}}}}
                    };
                co_return co_await dispatcher.handle(std::move(v));
            }
            co::promise<void> prepareResponse(const http::request<http::string_body>& req,
                                              http::response<http::string_body>& res,
                                              bool& shutdown)
            {
                const auto& opts = engine.options();
                auto path = req.target().substr(0, req.target().find('?'));

                res.keep_alive(req.keep_alive());

#if defined(ARIA2_NEXT_ENABLE_WEBUI)
                if (opts.getBool(PrefId::enable_webui) &&
                    (path == "/" || path == "/ui" || path.starts_with("/ui/")))
                {
                    if (path == "/" || path == "/ui")
                    {
                        res.result(http::status::found);
                        res.set(http::field::location, "/ui/");
                        res.prepare_payload();
                        co_return;
                    }
                    if (req.method() != http::verb::get && req.method() != http::verb::head)
                    {
                        res.result(http::status::method_not_allowed);
                        res.prepare_payload();
                        co_return;
                    }
    #if defined(ARIA2_NEXT_ENABLE_WEBUI_DIR)
                    serveWebUiAsset(req, res, path, opts.getView(PrefId::webui_dir));
    #else
                    serveWebUiAsset(req, res, path, {});
    #endif
                    co_return;
                }
#endif

                if (opts.getBool(PrefId::rpc_allow_origin_all))
                {
                    res.set(http::field::access_control_allow_origin, "*");
                    res.set(http::field::access_control_allow_methods, "GET, POST, OPTIONS");
                    res.set(http::field::access_control_allow_headers,
                            "Content-Type, Authorization");
                }
                bool authorized = true;
                if (!opts.isBlank(PrefId::rpc_user) || !opts.isBlank(PrefId::rpc_passwd))
                {
                    auto auth = req[http::field::authorization];
                    std::string actual;
                    if (auth.starts_with("Basic "))
                        try
                        {
                            actual = decoded(auth.substr(6));
                        }
                        catch (const std::invalid_argument&)
                        {
                        }
                    auto expected = std::string(opts.getView(PrefId::rpc_user)) + ":" +
                                    std::string(opts.getView(PrefId::rpc_passwd));
                    authorized = actual.size() == expected.size() &&
                                 !CRYPTO_memcmp(actual.data(), expected.data(), actual.size());
                }
                if (!authorized)
                {
                    res.result(http::status::unauthorized);
                    res.set(http::field::www_authenticate, "Basic realm=\"aria2\"");
                }
                else if (path != "/jsonrpc" && path != "/rpc")
                    res.result(http::status::not_found);
                else if (req.method() == http::verb::options)
                {
                }
                else if (ws::is_upgrade(req) && path == "/jsonrpc")
                {
                    res.result(http::status::switching_protocols);
                }
                else if (req.method() == http::verb::post && path == "/rpc")
                {
                    try
                    {
                        auto call = parseXml(req.body());
                        bool multi = call.as_object().at("method") == "system.multicall";
                        auto r = co_await dispatcher.handle(std::move(call));
                        res.body() = encodeXml(r.body, multi);
                        shutdown = r.shutdown;
                    }
                    catch (const std::exception&)
                    {
                        res.result(http::status::bad_request);
                    }
                    res.set(http::field::content_type, "text/xml");
                }
                else if (path == "/jsonrpc" &&
                         (req.method() == http::verb::post || req.method() == http::verb::get))
                {
                    try
                    {
                        std::string callback;
                        Reply r;
                        if (req.method() == http::verb::post)
                            r = co_await jsonReply(req.body());
                        else
                        {
                            auto url = boost::urls::parse_origin_form(req.target()).value();
                            json::object call{
                                {"jsonrpc",   "2.0"},
                                {     "id", nullptr}
                            };
                            for (auto q : url.params())
                            {
                                if (q.key == "id" || q.key == "method")
                                    call[q.key] = q.value;
                                else if (q.key == "params")
                                    call["params"] = json::parse(decoded(q.value));
                                else if (q.key == "jsoncallback")
                                    callback = q.value;
                            }
                            if (callback.find_first_not_of(
                                    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwx"
                                    "yz0123456789_$") != std::string::npos)
                                throw std::invalid_argument("Invalid callback");
                            r = co_await dispatcher.handle(std::move(call));
                        }
                        res.body() = json::serialize(r.body);
                        shutdown = r.shutdown;
                        if (!callback.empty())
                            res.body() = callback + "(" + res.body() + ");";
                        res.set(http::field::content_type,
                                callback.empty() ? "application/json" : "application/javascript");
                    }
                    catch (const std::exception&)
                    {
                        res.result(http::status::bad_request);
                    }
                }
                else
                    res.result(http::status::method_not_allowed);
                res.prepare_payload();
            }
            static co::promise<void> accept(std::shared_ptr<State> state, tcp::acceptor& listener)
            {
                while (!state->stopped)
                {
                    tcp::socket socket(state->exec);
                    auto [ec] = co_await co::as_tuple(listener.async_accept(socket, co::use_op));
                    if (ec || state->stopped)
                        co_return;
                    if (state->tls)
                    {
                        using S = Session<beast::ssl_stream<beast::tcp_stream>>;
                        auto s = std::make_shared<S>(state, std::move(socket), *state->tls);
                        state->clients.insert(s);
                        +S::run(s);
                    }
                    else
                    {
                        using S = Session<beast::tcp_stream>;
                        auto s = std::make_shared<S>(state, std::move(socket));
                        state->clients.insert(s);
                        +S::run(s);
                    }
                }
            }
    };
    Server::Server(core::DownloadEngine& e) : state_(std::make_shared<State>(e)) {}
    Server::~Server() { stop(); }
    void Server::stop()
    {
        auto& s = *state_;
        if (s.stopped)
            return;
        s.stopped = true;
        s.engine.setListener({});
        boost::system::error_code ec;
        for (auto& a : s.acceptors)
            a->close(ec);
        for (auto& c : s.clients)
            c->close();
    }
    co::promise<void> Server::asyncClose()
    {
        stop();
        while (!state_->clients.empty())
        {
            state_->closed.expires_at(std::chrono::steady_clock::time_point::max());
            (void)co_await co::as_tuple(state_->closed.async_wait(co::use_op));
        }
    }
    void Server::start()
    {
        auto& s = *state_;
        auto& opts = s.engine.options();
        if (opts.getBool(PrefId::rpc_secure))
        {
            s.tls.emplace(asio::ssl::context::tls_server);
            s.tls->use_certificate_chain_file(std::string(opts.getView(PrefId::rpc_certificate)));
            s.tls->use_private_key_file(std::string(opts.getView(PrefId::rpc_private_key)),
                                        asio::ssl::context::pem);
        }
        auto all = opts.getBool(PrefId::rpc_listen_all);
        auto port = static_cast<unsigned short>(opts.getInt64(PrefId::rpc_listen_port));
        boost::system::error_code ec;
        for (auto addr : {all ? "0.0.0.0" : "127.0.0.1", all ? "::" : "::1"})
        {
            tcp::endpoint ep(asio::ip::make_address(addr), port);
            auto a = std::make_unique<tcp::acceptor>(s.exec);
            a->open(ep.protocol(), ec);
            if (!ec && ep.address().is_v6())
                a->set_option(asio::ip::v6_only(true), ec);
            if (!ec)
                a->bind(ep, ec);
            if (!ec)
                a->listen(asio::socket_base::max_listen_connections, ec);
            if (ec)
                continue;
            s.acceptors.push_back(std::move(a));
            +State::accept(state_, *s.acceptors.back());
        }
        if (s.acceptors.empty())
            throw boost::system::system_error(ec);
        s.engine.setListener(
            [state = state_](std::string_view method, std::string_view gid)
            {
                auto msg = json::serialize(json::object{
                    {"jsonrpc",                                   "2.0"},
                    { "method",                                  method},
                    { "params", json::array{json::object{{"gid", gid}}}}
                });
                for (auto& c : state->clients)
                    c->notify(msg);
            });
    }
} // namespace aria2_next::rpc
