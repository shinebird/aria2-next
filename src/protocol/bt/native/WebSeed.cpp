#include "protocol/bt/native/WebSeed.hpp"

#include "protocol/bt/native/PeerProtocol.hpp"
#include "protocol/bt/native/V1Payload.hpp"
#include "protocol/http/HttpClient.hpp"

#include <exception>
#include <utility>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace co = boost::cobalt;

        void appendEncodedPath(std::string& target, std::string_view path)
        {
            constexpr char hex[] = "0123456789ABCDEF";
            for (;;)
            {
                const auto slash = path.find('/');
                const auto part = path.substr(0, slash);
                if (part.empty() || part == "." || part == ".." || part.contains('\\') ||
                    part.contains(char{}))
                    throw ProtocolError("Invalid WebSeed path component");
                if (!target.ends_with('/'))
                    target += '/';
                for (const unsigned char c : part)
                {
                    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~')
                        target += static_cast<char>(c);
                    else
                    {
                        target += '%';
                        target += hex[c >> 4];
                        target += hex[c & 15];
                    }
                }
                if (slash == path.npos)
                    return;
                path.remove_prefix(slash + 1);
            }
        }
    } // namespace

    WebSeed::WebSeed(std::string_view url, bool multi, BtHttpTls tls)
        : connection_(url, BtHttpConnection::Role::web_seed, tls), multi_(multi)
    {
    }

    auto WebSeed::target(std::string_view originalPath) const -> std::string
    {
        std::string result(connection_.path());
        if (multi_ || (result.ends_with('/') && connection_.query().empty()))
        {
            if (multi_ != originalPath.contains('/'))
                throw ProtocolError("Expected original WebSeed torrent path");
            appendEncodedPath(result, originalPath);
        }
        result += connection_.query();
        return result;
    }

    auto WebSeed::buildBep17Target(std::string_view base_url,
                                   std::span<const std::byte, 20> info_hash, std::uint32_t piece,
                                   std::optional<std::pair<std::uint64_t, std::uint64_t>> range)
        -> std::string
    {
        constexpr char hex[] = "0123456789ABCDEF";
        std::string out(base_url);
        out += out.contains('?') ? '&' : '?';
        out += "info_hash=";
        for (const auto b : info_hash)
        {
            const auto u = std::to_integer<unsigned char>(b);
            if ((u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') ||
                u == '-' || u == '_' || u == '.' || u == '~')
                out.push_back(static_cast<char>(u));
            else
            {
                out.push_back('%');
                out.push_back(hex[u >> 4]);
                out.push_back(hex[u & 15]);
            }
        }
        out += "&piece=";
        out += std::to_string(piece);
        if (range)
        {
            out += "&ranges=";
            out += std::to_string(range->first);
            out.push_back('-');
            out += std::to_string(range->second);
        }
        return out;
    }

    auto WebSeed::fetch(std::string_view path, std::uint64_t size, std::uint64_t first,
                        std::span<std::byte> out) -> co::promise<bool>
    {
        if (target_.empty() || path != last_path_)
        {
            auto next = target(path);
            last_path_ = path;
            target_ = std::move(next);
        }
        auto* stream = co_await connection_.connect();
        const auto request_target = connection_.requestTarget(target_);
        co_return co_await protocol::http::getExactRange(
            *stream, connection_.authority(), request_target, size, first, out,
            connection_.proxyAuth(), connection_.basicAuth());
    }

    auto WebSeed::read(std::string_view originalPath, std::uint64_t fileSize, std::uint64_t first,
                       std::span<std::byte> out, std::chrono::milliseconds timeout)
        -> co::promise<void>
    {
        if (out.empty() || out.size() > V1Payload::max_piece_size || first >= fileSize ||
            out.size() > fileSize - first || timeout.count() <= 0)
            throw ProtocolError("Invalid WebSeed request");
        connection_.begin(timeout);
        const auto [error, reusable] =
            co_await co::as_tuple(fetch(originalPath, fileSize, first, out));
        co_await connection_.finish(!error && reusable);
        if (error)
            std::rethrow_exception(error);
    }

    void WebSeed::cancel() noexcept { connection_.cancel(); }

    auto WebSeed::fetchBep17(const InfoHash& info_hash, std::uint32_t piece, std::uint64_t begin,
                             std::span<std::byte> out) -> co::promise<bool>
    {
        std::string base(connection_.path());
        base += connection_.query();
        const auto target =
            buildBep17Target(base, info_hash, piece, std::pair{begin, begin + out.size() - 1U});
        auto* stream = co_await connection_.connect();
        const auto request_target = connection_.requestTarget(target);
        co_return co_await protocol::http::getExactBytes(
            *stream, connection_.authority(), request_target, out, connection_.proxyAuth(),
            connection_.basicAuth());
    }

    auto WebSeed::readBep17(const InfoHash& info_hash, std::uint32_t piece_size,
                            std::uint64_t global_offset, std::span<std::byte> out,
                            std::chrono::milliseconds timeout) -> co::promise<void>
    {
        if (out.empty() || out.size() > V1Payload::max_piece_size || !piece_size ||
            timeout.count() <= 0)
            throw ProtocolError("Invalid BEP 17 WebSeed request");
        std::size_t done = 0;
        while (done < out.size())
        {
            const auto off = global_offset + done;
            const auto piece = static_cast<std::uint32_t>(off / piece_size);
            const auto begin = off % piece_size;
            const auto chunk = std::min<std::size_t>(out.size() - done,
                                                     piece_size - static_cast<std::size_t>(begin));
            connection_.begin(timeout);
            const auto [error, reusable] = co_await co::as_tuple(
                fetchBep17(info_hash, piece, begin, out.subspan(done, chunk)));
            co_await connection_.finish(!error && reusable);
            if (error)
                std::rethrow_exception(error);
            done += chunk;
        }
    }

    WebSeedMirrors::WebSeedMirrors(std::span<const std::string> urls, bool multi, BtHttpTls tls,
                                   std::span<const std::string> http_seeds, InfoHash info_hash,
                                   std::uint32_t piece_size)
        : urls_(urls), http_seeds_(http_seeds), info_hash_(info_hash), piece_size_(piece_size),
          multi_(multi), tls_(tls)
    {
    }

    auto WebSeedMirrors::current() -> WebSeed&
    {
        if (!active_)
        {
            const auto& url = !urls_.empty() ? urls_.front() : http_seeds_.front();
            active_ = std::make_unique<WebSeed>(url, multi_, tls_);
        }
        return *active_;
    }

    auto WebSeedMirrors::advance() noexcept -> bool
    {
        close();
        if (!urls_.empty())
            urls_ = urls_.subspan(1);
        else if (!http_seeds_.empty())
            http_seeds_ = http_seeds_.subspan(1);
        return available();
    }

    void WebSeedMirrors::retryPiece() noexcept
    {
        // Preserve the single-source retry policy if there is no fresh mirror.
        if (urls_.size() + http_seeds_.size() > 1)
            advance();
    }

    void WebSeedMirrors::cancel() noexcept
    {
        if (active_)
            active_->cancel();
    }
} // namespace aria2_next::bt::native
