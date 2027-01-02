#include "core/DownloadSourceValidator.hpp"
#include "core/StreamDownloadTask.hpp"
#include "option/PrefId.hpp"
#include "protocol/http/HttpClient.hpp"
#include "util/PathUtil.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <atomic>
#include <format>
#include <fstream>
#include <span>
#include <stdexcept>

#include <boost/cobalt/this_coro.hpp>
#include <boost/url.hpp>

namespace aria2_next::core
{
    namespace
    {
        using option::PrefId;
        using segment::ByteRange;
        constexpr std::uint64_t block = 64ULL * 1024ULL;

        auto strong(std::string_view tag) -> bool
        {
            return tag.size() >= 2 && tag.front() == '"' && tag.back() == '"';
        }

        auto stamp(const storage::ResumeRecord& rec) -> FileStamp
        {
            const auto path = util::pathFromUtf8(rec.primary_path_);
            std::error_code ec;
            const auto size = std::filesystem::file_size(path, ec);
            if (ec || size > rec.total_length_ ||
                (!rec.completed_ranges_.empty() &&
                 rec.completed_ranges_.intervals().back().endOffset() > size))
                throw std::runtime_error(
                    "Local partial file is missing or has an incompatible size");
            const auto modified = std::filesystem::last_write_time(path, ec);
            if (ec)
                throw std::runtime_error("Cannot inspect local partial file");
            return {size, modified};
        }

    } // namespace

    // Walk committed bytes, never the physical extent of a preallocated file.
    auto validationRanges(const segment::ByteRangeSet& ranges, bool full) -> std::vector<ByteRange>
    {
        const auto n = ranges.completedBytes();
        if (!n)
            return {
                {0, 1}
            };
        const auto parts = ranges.intervals();
        if (full || (n <= 4 * block && parts.size() <= 4))
            return {parts.begin(), parts.end()};
        segment::ByteRangeSet chosen;
        for (const auto pos : {std::uint64_t{0}, n / 3, n - 1 - n / 3, n - 1})
        {
            auto skip = pos;
            for (const auto& part : parts)
            {
                if (skip >= part.length_)
                {
                    skip -= part.length_;
                    continue;
                }
                const auto bytes = std::min(block, part.length_);
                const auto at = std::min(skip, part.length_ - bytes);
                chosen.add(part.offset_ + at, bytes);
                break;
            }
        }
        return {chosen.intervals().begin(), chosen.intervals().end()};
    }

    namespace
    {
        auto readLocal(const storage::ResumeRecord& rec, std::uint64_t offset,
                       std::span<std::byte> dest) -> void
        {
            std::ifstream input(util::pathFromUtf8(rec.primary_path_), std::ios::binary);
            if (!input.seekg(static_cast<std::streamoff>(offset)) ||
                !input.read(reinterpret_cast<char*>(dest.data()),
                            static_cast<std::streamsize>(dest.size())))
                throw std::runtime_error("Cannot read local checkpoint bytes");
        }
    } // namespace

    auto replacementOrigin(std::string_view uri) -> std::string
    {
        const auto parsed = boost::urls::parse_uri(uri);
        if (!parsed || parsed->host().empty() || parsed->has_userinfo() || parsed->has_fragment() ||
            (parsed->has_port() && !parsed->port_number()) || uri.size() > 32768 ||
            uri.find_first_of("\r\n\t") != std::string_view::npos)
            throw std::invalid_argument(
                "Expected an absolute HTTP(S) URL without credentials or fragments");
        const auto scheme = util::toLowerAscii(parsed->scheme());
        if (scheme != "https" && scheme != "http")
            throw std::invalid_argument("Only HTTP(S) downloads can be refreshed");
        const auto port = parsed->port_number();
        return scheme + "://" + util::toLowerAscii(parsed->host()) +
               ((port == 0 || (scheme == "http" && port == 80) ||
                 (scheme == "https" && port == 443))
                    ? std::string{}
                    : ":" + std::to_string(port));
    }

    namespace
    {
        // A closed file must still match the version seen during validation.
        // The DB is local. An incompatible filesystem clock safely forces revalidation.
        auto encodeStamp(const FileStamp& value) -> std::vector<std::byte>
        {
            const auto saved =
                std::format("{}:{}", value.size_, value.modified_.time_since_epoch().count());
            const auto bytes = std::as_bytes(std::span(saved));
            return {bytes.begin(), bytes.end()};
        }
    } // namespace

    auto replacementGuard(const ReplacementState& state) -> storage::ProtocolExtensionBlob
    {
        storage::ProtocolExtensionBlob guard{replacement_ns, 1, {}, state.origin_};
        if (state.stamp_)
            guard.payload_blob_ = encodeStamp(*state.stamp_);
        return guard;
    }

    void updatePausedStamp(storage::ResumeRecord& record)
    {
        const auto guard = std::ranges::find(record.proto_extensions_, replacement_ns,
                                             &storage::ProtocolExtensionBlob::proto_ns_);
        if (guard == record.proto_extensions_.end() || record.completed_ranges_.empty())
            return;
        try
        {
            guard->payload_blob_ = encodeStamp(stamp(record));
        }
        catch (const std::runtime_error&)
        {
            // Preserve committed ranges even if the closed file became unavailable.
            guard->payload_blob_ = {std::byte{0}};
        }
    }

    auto guardOrigin(const storage::ResumeRecord& record) -> std::optional<std::string>
    {
        const auto it = std::ranges::find(record.proto_extensions_, replacement_ns,
                                          &storage::ProtocolExtensionBlob::proto_ns_);
        if (it == record.proto_extensions_.end())
            return std::nullopt;
        if (it->ext_version_ != 1 || it->payload_json_.empty())
            throw std::runtime_error("Unsupported replacement checkpoint");
        return it->payload_json_;
    }

    void protectReplacement(protocol::http::HttpClientConfig& config, std::string_view origin,
                            const std::vector<std::string>& uris)
    {
        config.accept_gzip_ = false;
        // Request framing and validators belong to the downloader, not custom headers.
        std::erase_if(config.custom_headers_,
                      [](const auto& header)
                      {
                          const auto key = util::toLowerAscii(header.first);
                          return key == "host" || key == "range" || key == "accept-encoding" ||
                                 key.starts_with("if-") || key == "content-length" ||
                                 key == "transfer-encoding";
                      });
        if (std::ranges::any_of(uris,
                                [&](const auto& uri) { return replacementOrigin(uri) != origin; }))
        {
            config.http_user_.clear();
            config.http_passwd_.clear();
            config.referer_.clear();
            config.custom_headers_.clear();
            config.netrc_.reset();
            config.tls_options_.client_certificate_path_.clear();
            config.tls_options_.client_private_key_path_.clear();
        }
    }

    auto checkLocalStamp(BlockingPool& pool, const ReplacementState& state)
        -> boost::cobalt::promise<void>
    {
        if (state.stamp_)
            co_await pool.asyncRun(
                [&state]
                {
                    if (stamp(*state.record_) != *state.stamp_)
                        throw std::runtime_error("Partial file changed during validation");
                });
    }

    auto validateSource(std::shared_ptr<ReplacementState> state, option::OptionStore options,
                        BlockingPool& pool, RateLimiter& limiter, storage::ResumeDatabase& db,
                        std::uint64_t downloaded) -> boost::cobalt::promise<void>
    {
        state->record_ = co_await db.asyncFindByGid(state->gid_);
        if (state->cancelled_ || !!(co_await boost::cobalt::this_coro::cancelled))
            throw std::runtime_error("Link validation cancelled");
        if (!state->record_ && downloaded)
            throw std::runtime_error("Cannot replace a partial file without a checkpoint");
        if (state->record_)
        {
            const auto& record = *state->record_;
            if (record.downloaded_bytes_ != record.completed_ranges_.completedBytes() ||
                (downloaded && !record.downloaded_bytes_) ||
                (record.protocol_ != "http" && record.protocol_ != "https"))
                throw std::runtime_error("Inconsistent HTTP download checkpoint");
            if (auto origin = guardOrigin(*state->record_))
                state->origin_ = std::move(*origin);
        }

        // Run just the shared connection setup and validation branch. It returns
        // before probing an output name, reserving a path or opening any writer.
        std::atomic<bool> stop{false};
        DownloadRuntime runtime;
        runtime.validation_ = state.get();
        StreamDownloadTask task(state->request_.uris_, options, pool, db, limiter, stop, &runtime);
        (void)co_await task.asyncRun();
        if (state->cancelled_ || state->report_.status_ == "checking")
            throw std::runtime_error("Link validation cancelled");
    }

    auto compareSources(protocol::http::HttpClient& client, BlockingPool& pool,
                        RateLimiter& limiter, const option::OptionStore& options,
                        ReplacementState& state, bool resuming) -> boost::cobalt::promise<void>
    {
        auto& report = state.report_;
        const auto* rec = state.record_ ? &*state.record_ : nullptr;
        if (rec)
        {
            report.total_ = rec->total_length_;
            report.completed_ = rec->completed_ranges_.completedBytes();
            if (report.completed_ > report.total_ || (report.completed_ && !report.total_))
                throw std::runtime_error("Invalid checkpoint size");
            if (report.completed_)
            {
                co_await pool.asyncRun([&state, rec] { state.stamp_ = stamp(*rec); });
                const auto guard = std::ranges::find(rec->proto_extensions_, replacement_ns,
                                                     &storage::ProtocolExtensionBlob::proto_ns_);
                if (guard != rec->proto_extensions_.end() && !guard->payload_blob_.empty() &&
                    (resuming || !state.request_.full_) &&
                    guard->payload_blob_ != encodeStamp(*state.stamp_))
                    throw std::runtime_error("Local file changed, full verification required");
            }
        }
        const auto parts = rec ? validationRanges(rec->completed_ranges_, state.request_.full_)
                               : std::vector<ByteRange>{
                                     {0, 1}
        };
        const auto old_tag =
            rec && !rec->sources_.empty() ? rec->sources_.front().etag_ : std::string{};
        const auto bucket = limiter.createTaskDownloadBucket(static_cast<std::uint64_t>(
            std::max<std::int64_t>(0, options.getInt64(PrefId::max_download_limit))));
        std::vector<std::byte> local(block), remote(block);
        report.matched_ = strong(old_tag);
        report.range_ = true;
        for (const auto& uri : state.request_.uris_)
        {
            storage::ResumeSourceEntry entry{uri, {}, {}};
            bool first = true;
            for (const auto part : parts)
            {
                if (state.cancelled_ || !!(co_await boost::cobalt::this_coro::cancelled))
                    throw std::runtime_error("Link validation cancelled");
                protocol::http::HttpRangeStream stream;
                try
                {
                    stream = co_await client.asyncOpenRange(
                        uri, part.offset_, part.endOffset() - 1,
                        strong(entry.etag_) ? std::string_view(entry.etag_) : std::string_view{});
                }
                catch (...)
                {
                    throw std::runtime_error("Cannot validate HTTP link, Range or content type");
                }
                if (stream.statusCode() == 200 && !report.completed_)
                {
                    report.range_ = false;
                    const auto size = stream.contentLength().value_or(0);
                    if (!size || (report.total_ && report.total_ != size) ||
                        state.request_.uris_.size() != 1)
                        throw std::runtime_error("Cannot determine compatible file size");
                    report.total_ = size;
                    stream.close();
                    break;
                }
                if (stream.statusCode() != 206 || !stream.isPartialContent() ||
                    stream.startOffset() != part.offset_ || !stream.rangeTotal() ||
                    *stream.rangeTotal() < part.endOffset() ||
                    (report.total_ && stream.rangeTotal() != report.total_) ||
                    (stream.contentLength() && *stream.contentLength() != part.length_))
                    throw std::runtime_error("Incompatible file length or Range response");
                report.total_ = *stream.rangeTotal();
                if (first)
                {
                    entry.etag_ = stream.etag();
                    entry.last_modified_ = stream.lastModified();
                    first = false;
                    if (report.completed_ && !resuming && !state.request_.full_ &&
                        strong(old_tag) && strong(entry.etag_) && old_tag != entry.etag_)
                        throw std::runtime_error("ETag changed, full verification required");
                    report.matched_ = report.matched_ && old_tag == entry.etag_;
                }
                else if (stream.etag() != entry.etag_ ||
                         stream.lastModified() != entry.last_modified_)
                    throw std::runtime_error("Source changed during validation");

                for (std::uint64_t offset = part.offset_; offset < part.endOffset();)
                {
                    if (state.cancelled_ || !!(co_await boost::cobalt::this_coro::cancelled))
                        throw std::runtime_error("Link validation cancelled");
                    const auto n =
                        static_cast<std::size_t>(std::min(block, part.endOffset() - offset));
                    co_await limiter.acquireDownload(ProtocolBucket::http, bucket, n);
                    auto dest = std::span(remote).first(n);
                    while (!dest.empty())
                    {
                        if (state.cancelled_ || !!(co_await boost::cobalt::this_coro::cancelled))
                            throw std::runtime_error("Link validation cancelled");
                        const auto got = co_await stream.asyncReadChunk(dest);
                        if (!got || got > dest.size())
                            throw std::runtime_error("Incomplete validation response");
                        dest = dest.subspan(got);
                    }
                    if (report.completed_)
                    {
                        const auto src = std::span(local).first(n);
                        co_await pool.asyncRun([rec, offset, src]
                                               { readLocal(*rec, offset, src); });
                        if (!std::ranges::equal(src, std::span(remote).first(n)))
                            throw std::runtime_error("Remote bytes differ from the partial file");
                        report.checked_ += n;
                    }
                    offset += n;
                }
                if (state.cancelled_ || !!(co_await boost::cobalt::this_coro::cancelled))
                    throw std::runtime_error("Link validation cancelled");
                if (co_await stream.asyncReadChunk(std::span(remote).first(1)))
                    throw std::runtime_error("Overlong validation response");
                if (state.cancelled_ || !!(co_await boost::cobalt::this_coro::cancelled))
                    throw std::runtime_error("Link validation cancelled");
                co_await stream.asyncFinishClean();
            }
            state.sources_.push_back(std::move(entry));
        }
        if (state.cancelled_ || !!(co_await boost::cobalt::this_coro::cancelled))
            throw std::runtime_error("Link validation cancelled");
        co_await checkLocalStamp(pool, state);
        const bool all =
            !report.completed_ || report.checked_ / state.sources_.size() == report.completed_;
        report.status_ = all ? "verified" : "sampled";
        report.confirm_ = !all && !report.matched_;
    }
} // namespace aria2_next::core
