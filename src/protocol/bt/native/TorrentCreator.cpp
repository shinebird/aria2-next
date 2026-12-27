#include "protocol/bt/native/TorrentCreator.hpp"
#include "protocol/bt/native/TorrentInfo.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <deque>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <thread>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/cobalt/io/stream_file.hpp>
#include <boost/cobalt/op.hpp>

#include <openssl/evp.h>

namespace aria2_next::bt::native
{
    namespace fs = std::filesystem;

    namespace
    {
        void appendStr(std::string& out, std::string_view s)
        {
            out += std::to_string(s.size());
            out.push_back(':');
            out.append(s);
        }

        void appendInt(std::string& out, std::int64_t v)
        {
            out.push_back('i');
            out += std::to_string(v);
            out.push_back('e');
        }

        auto toHex(const InfoHash& hash) -> std::string
        {
            constexpr char hex[] = "0123456789abcdef";
            std::string s;
            s.reserve(40);
            for (const auto b : hash)
            {
                const auto u = std::to_integer<unsigned>(b);
                s.push_back(hex[u >> 4]);
                s.push_back(hex[u & 15]);
            }
            return s;
        }

        auto utf8Str(const fs::path& p) -> std::string
        {
            const auto u = p.u8string();
            return std::string(reinterpret_cast<const char*>(u.data()), u.size());
        }

        struct FileEntry
        {
                fs::path abs_path_;
                std::vector<std::string> rel_parts_;
                std::uint64_t length_{};
        };

#if !defined(BOOST_ASIO_HAS_FILE)
        auto buildTorrentSync(const CreateTorrentOptions& opts) -> CreateTorrentResult
        {
            if (opts.source_.empty())
                throw std::invalid_argument("Source path is required");
            if (opts.output_.empty())
                throw std::invalid_argument("Output path is required");

            std::error_code ec;
            const auto src = fs::canonical(opts.source_, ec);
            if (ec)
                throw std::runtime_error("Source path does not exist");

            std::vector<FileEntry> files;
            std::uint64_t total_bytes = 0;
            bool multi = false;
            const auto name = utf8Str(src.filename());
            if (name.empty() || name == "." || name == "..")
                throw std::invalid_argument("Invalid source name");

            if (fs::is_regular_file(src, ec) && !ec)
            {
                const auto sz = fs::file_size(src, ec);
                if (ec)
                    throw std::runtime_error("Failed to stat source file");
                files.push_back({src, {}, sz});
                total_bytes = sz;
            }
            else if (fs::is_directory(src, ec) && !ec)
            {
                multi = true;
                for (const auto& entry : fs::recursive_directory_iterator(
                         src, fs::directory_options::skip_permission_denied))
                {
                    if (!entry.is_regular_file(ec) || ec)
                        continue;
                    const auto rel = fs::relative(entry.path(), src, ec);
                    if (ec)
                        continue;
                    std::vector<std::string> parts;
                    for (const auto& comp : rel)
                    {
                        const auto part = utf8Str(comp);
                        if (part.empty() || part == "." || part == "..")
                            throw std::invalid_argument("Invalid relative path component");
                        parts.push_back(part);
                    }
                    if (parts.empty())
                        continue;
                    const auto sz = entry.file_size(ec);
                    if (ec)
                        throw std::runtime_error("Failed to stat directory entry");
                    files.push_back({entry.path(), std::move(parts), sz});
                    total_bytes += sz;
                }
                if (files.empty())
                    throw std::invalid_argument("Source directory contains no regular files");
                std::sort(files.begin(), files.end(), [](const FileEntry& a, const FileEntry& b)
                          { return a.rel_parts_ < b.rel_parts_; });
            }
            else
            {
                throw std::invalid_argument("Source path must be a regular file or directory");
            }

            std::uint32_t piece_len = opts.piece_length_;
            if (!piece_len)
                piece_len = chooseTorrentPieceLength(total_bytes);
            if (piece_len < 16384U || piece_len > 16U * 1024U * 1024U ||
                !std::has_single_bit(piece_len))
                throw std::invalid_argument(
                    "Piece length must be a power of 2 between 16 KiB and 16 MiB");

            // Stream SHA-1 hashing across all files without loading the payload into RAM.
            std::string pieces_blob;
            const auto expected_pieces =
                total_bytes ? static_cast<std::size_t>((total_bytes + piece_len - 1U) / piece_len)
                            : 0U;
            pieces_blob.reserve(expected_pieces * 20U);

            std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),
                                                                        EVP_MD_CTX_free);
            if (!ctx)
                throw std::runtime_error("Failed to allocate SHA-1 context");
            if (EVP_DigestInit_ex(ctx.get(), EVP_sha1(), nullptr) != 1)
                throw std::runtime_error("Failed to initialize SHA-1");

            std::vector<char> io_buf(std::min<std::size_t>(piece_len, 256U * 1024U));
            std::size_t in_piece = 0;
            std::uint32_t piece_count = 0;
            auto flush_piece = [&]
            {
                unsigned char digest[20]{};
                unsigned dlen = 0;
                if (EVP_DigestFinal_ex(ctx.get(), digest, &dlen) != 1 || dlen != 20)
                    throw std::runtime_error("Failed to finalize SHA-1");
                pieces_blob.append(reinterpret_cast<const char*>(digest), 20);
                ++piece_count;
                in_piece = 0;
                if (EVP_DigestInit_ex(ctx.get(), EVP_sha1(), nullptr) != 1)
                    throw std::runtime_error("Failed to reinitialize SHA-1");
            };

            for (const auto& f : files)
            {
                if (!f.length_)
                    continue;
                std::ifstream in(f.abs_path_, std::ios::binary);
                if (!in)
                    throw std::runtime_error("Failed to open file while hashing");
                std::uint64_t left = f.length_;
                while (left > 0)
                {
                    const auto to_read = static_cast<std::size_t>(
                        std::min<std::uint64_t>({left, io_buf.size(), piece_len - in_piece}));
                    in.read(io_buf.data(), static_cast<std::streamsize>(to_read));
                    if (!in || static_cast<std::size_t>(in.gcount()) != to_read)
                        throw std::runtime_error("Short read while hashing torrent source");
                    if (EVP_DigestUpdate(ctx.get(), io_buf.data(), to_read) != 1)
                        throw std::runtime_error("SHA-1 update failed");
                    in_piece += to_read;
                    left -= to_read;
                    if (in_piece == piece_len)
                        flush_piece();
                }
            }
            if (in_piece > 0)
                flush_piece();

            // Build canonical sorted-key bencoded info dictionary.
            std::string info;
            info.push_back('d');
            if (multi)
            {
                appendStr(info, "files");
                info.push_back('l');
                for (const auto& f : files)
                {
                    info.push_back('d');
                    appendStr(info, "length");
                    appendInt(info, static_cast<std::int64_t>(f.length_));
                    appendStr(info, "path");
                    info.push_back('l');
                    for (const auto& part : f.rel_parts_)
                        appendStr(info, part);
                    info.push_back('e');
                    info.push_back('e');
                }
                info.push_back('e');
            }
            else
            {
                appendStr(info, "length");
                appendInt(info, static_cast<std::int64_t>(total_bytes));
            }
            appendStr(info, "name");
            appendStr(info, name);
            appendStr(info, "piece length");
            appendInt(info, piece_len);
            appendStr(info, "pieces");
            appendStr(info, pieces_blob);
            if (opts.is_private_)
            {
                appendStr(info, "private");
                appendInt(info, 1);
            }
            info.push_back('e');

            const auto info_hash = sha1Digest(std::as_bytes(std::span(info)));

            // Build top-level bencoded torrent dict in strict key order.
            std::string torrent;
            torrent.push_back('d');
            if (!opts.trackers_.empty())
            {
                appendStr(torrent, "announce");
                appendStr(torrent, opts.trackers_.front());
                if (opts.trackers_.size() > 1)
                {
                    appendStr(torrent, "announce-list");
                    torrent.push_back('l');
                    for (const auto& tr : opts.trackers_)
                    {
                        torrent.push_back('l');
                        appendStr(torrent, tr);
                        torrent.push_back('e');
                    }
                    torrent.push_back('e');
                }
            }
            if (!opts.comment_.empty())
            {
                appendStr(torrent, "comment");
                appendStr(torrent, opts.comment_);
            }
            if (!opts.created_by_.empty())
            {
                appendStr(torrent, "created by");
                appendStr(torrent, opts.created_by_);
            }
            appendStr(torrent, "creation date");
            appendInt(torrent, std::chrono::duration_cast<std::chrono::seconds>(
                                   std::chrono::system_clock::now().time_since_epoch())
                                   .count());
            appendStr(torrent, "info");
            torrent.append(info);
            if (!opts.web_seeds_.empty())
            {
                appendStr(torrent, "url-list");
                torrent.push_back('l');
                for (const auto& ws : opts.web_seeds_)
                    appendStr(torrent, ws);
                torrent.push_back('e');
            }
            torrent.push_back('e');

            if (const auto parent = opts.output_.parent_path(); !parent.empty())
                fs::create_directories(parent, ec);
            std::ofstream out(opts.output_, std::ios::binary | std::ios::trunc);
            if (!out)
                throw std::runtime_error("Failed to create output torrent file");
            out.write(torrent.data(), static_cast<std::streamsize>(torrent.size()));
            if (!out)
                throw std::runtime_error("Failed to write output torrent file");

            return CreateTorrentResult{.output_ = opts.output_,
                                       .info_hash_ = info_hash,
                                       .info_hash_hex_ = toHex(info_hash),
                                       .piece_length_ = piece_len,
                                       .pieces_ = piece_count,
                                       .total_length_ = total_bytes};
        }
#endif
    } // namespace

    auto chooseTorrentPieceLength(std::uint64_t total_bytes) noexcept -> std::uint32_t
    {
        constexpr std::uint32_t min_pl = 16U * 1024U;
        constexpr std::uint32_t max_pl = 16U * 1024U * 1024U;
        std::uint32_t pl = min_pl;
        while (pl < max_pl && total_bytes / pl > 1500U)
            pl <<= 1U;
        return pl;
    }

    auto asyncCreateTorrent(CreateTorrentOptions opts, core::BlockingPool& pool)
        -> boost::cobalt::promise<CreateTorrentResult>
    {
#if defined(BOOST_ASIO_HAS_FILE)
        if (opts.source_.empty())
            throw std::invalid_argument("Source path is required");
        if (opts.output_.empty())
            throw std::invalid_argument("Output path is required");

        std::vector<FileEntry> files;
        std::uint64_t total_bytes = 0;
        bool multi = false;
        std::string name;
        co_await pool.asyncRun(
            [&]
            {
                std::error_code ec;
                const auto src = fs::canonical(opts.source_, ec);
                if (ec)
                    throw std::runtime_error("Source path does not exist");
                name = utf8Str(src.filename());
                if (name.empty() || name == "." || name == "..")
                    throw std::invalid_argument("Invalid source name");
                if (fs::is_regular_file(src, ec) && !ec)
                {
                    const auto sz = fs::file_size(src, ec);
                    if (ec)
                        throw std::runtime_error("Failed to stat source file");
                    files.push_back({src, {}, sz});
                    total_bytes = sz;
                }
                else if (fs::is_directory(src, ec) && !ec)
                {
                    multi = true;
                    for (const auto& entry : fs::recursive_directory_iterator(
                             src, fs::directory_options::skip_permission_denied))
                    {
                        if (!entry.is_regular_file(ec) || ec)
                            continue;
                        const auto rel = fs::relative(entry.path(), src, ec);
                        if (ec)
                            continue;
                        std::vector<std::string> parts;
                        for (const auto& comp : rel)
                        {
                            const auto part = utf8Str(comp);
                            if (part.empty() || part == "." || part == "..")
                                throw std::invalid_argument("Invalid relative path component");
                            parts.push_back(part);
                        }
                        if (parts.empty())
                            continue;
                        const auto sz = entry.file_size(ec);
                        if (ec)
                            throw std::runtime_error("Failed to stat directory entry");
                        files.push_back({entry.path(), std::move(parts), sz});
                        total_bytes += sz;
                    }
                    if (files.empty())
                        throw std::invalid_argument("Source directory contains no regular files");
                    std::sort(files.begin(), files.end(), [](const FileEntry& a, const FileEntry& b)
                              { return a.rel_parts_ < b.rel_parts_; });
                }
                else
                {
                    throw std::invalid_argument("Source path must be a regular file or directory");
                }
            });

        std::uint32_t piece_len = opts.piece_length_;
        if (!piece_len)
            piece_len = chooseTorrentPieceLength(total_bytes);
        if (piece_len < 16384U || piece_len > 16U * 1024U * 1024U ||
            !std::has_single_bit(piece_len))
            throw std::invalid_argument(
                "Piece length must be a power of 2 between 16 KiB and 16 MiB");

        std::string pieces_blob;
        const auto expected_pieces =
            total_bytes ? static_cast<std::size_t>((total_bytes + piece_len - 1U) / piece_len) : 0U;
        pieces_blob.reserve(expected_pieces * 20U);
        std::uint32_t piece_count = 0;

        if (piece_len <= 8U * 1024U * 1024U && expected_pieces >= 2U)
        {
            const std::size_t hw = std::max<std::size_t>(1U, std::thread::hardware_concurrency());
            const std::size_t budget_slots = std::max<std::size_t>(
                1U, (16U * 1024U * 1024U) / static_cast<std::size_t>(piece_len));
            const std::size_t slot_count =
                std::clamp<std::size_t>(std::min(hw, budget_slots), 2U, 8U);
            struct HashSlot
            {
                    std::vector<std::byte> buf_;
                    std::array<unsigned char, 20> digest_{};
                    std::optional<boost::cobalt::promise<void>> job_;
            };
            std::vector<HashSlot> slots(slot_count);
            for (auto& s : slots)
                s.buf_.resize(piece_len);

            std::deque<std::size_t> in_flight;
            std::size_t next_free = 0U;
            std::size_t filled = 0U;
            std::exception_ptr first_err;
            auto drain_one = [&]() -> boost::cobalt::promise<void>
            {
                const auto sid = in_flight.front();
                in_flight.pop_front();
                auto& s = slots[sid];
                try
                {
                    co_await *s.job_;
                }
                catch (...)
                {
                    if (!first_err)
                        first_err = std::current_exception();
                }
                s.job_.reset();
                if (!first_err)
                {
                    pieces_blob.append(reinterpret_cast<const char*>(s.digest_.data()), 20);
                    ++piece_count;
                }
            };
            auto submit_slot = [&](std::size_t sid, std::size_t bytes) -> void
            {
                auto& s = slots[sid];
                s.job_.emplace(pool.asyncRunEager(
                    [&s, bytes]
                    {
                        thread_local std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(
                            EVP_MD_CTX_new(), EVP_MD_CTX_free);
                        unsigned dlen = 0;
                        if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha1(), nullptr) != 1 ||
                            EVP_DigestUpdate(ctx.get(), s.buf_.data(), bytes) != 1 ||
                            EVP_DigestFinal_ex(ctx.get(), s.digest_.data(), &dlen) != 1 ||
                            dlen != 20)
                            throw std::runtime_error("SHA-1 piece hashing failed");
                    }));
                in_flight.push_back(sid);
            };

            for (const auto& f : files)
            {
                if (!f.length_)
                    continue;
                const auto path_utf8 = utf8Str(f.abs_path_);
                boost::cobalt::io::stream_file file;
                co_await pool.asyncRun(
                    [&]
                    {
                        auto res = file.open(path_utf8, boost::cobalt::io::file::read_only);
                        if (!res)
                            throw std::runtime_error("Failed to open file while hashing");
                    });
                std::uint64_t left = f.length_;
                while (left > 0U && !first_err)
                {
                    const auto take =
                        static_cast<std::size_t>(std::min<std::uint64_t>(left, piece_len - filled));
                    std::size_t total_got = 0U;
                    while (total_got < take)
                    {
                        const auto [ec, got] = co_await boost::cobalt::as_tuple(file.read_some(
                            boost::asio::buffer(slots[next_free].buf_.data() + filled + total_got,
                                                take - total_got)));
                        if ((ec && ec != boost::asio::error::eof) || got == 0U)
                            throw std::runtime_error("Short read while hashing torrent source");
                        total_got += got;
                    }
                    filled += take;
                    left -= take;
                    if (filled == piece_len)
                    {
                        const auto sid = next_free;
                        submit_slot(sid, piece_len);
                        filled = 0U;
                        next_free = (next_free + 1U) % slot_count;
                        if (in_flight.size() == slot_count)
                            co_await drain_one();
                    }
                }
                if (first_err)
                    break;
            }
            if (!first_err && filled > 0U)
            {
                const auto sid = next_free;
                submit_slot(sid, filled);
                filled = 0U;
            }
            while (!in_flight.empty())
                co_await drain_one();
            if (first_err)
                std::rethrow_exception(first_err);
        }
        else
        {
            std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),
                                                                        EVP_MD_CTX_free);
            if (!ctx)
                throw std::runtime_error("Failed to allocate SHA-1 context");
            if (EVP_DigestInit_ex(ctx.get(), EVP_sha1(), nullptr) != 1)
                throw std::runtime_error("Failed to initialize SHA-1");

            const auto chunk_cap = std::min<std::size_t>(piece_len, 256U * 1024U);
            std::array<std::vector<std::byte>, 2> buffers{std::vector<std::byte>(chunk_cap),
                                                          std::vector<std::byte>(chunk_cap)};
            std::size_t in_piece = 0;
            auto flush_piece = [&]
            {
                unsigned char digest[20]{};
                unsigned dlen = 0;
                if (EVP_DigestFinal_ex(ctx.get(), digest, &dlen) != 1 || dlen != 20)
                    throw std::runtime_error("Failed to finalize SHA-1");
                pieces_blob.append(reinterpret_cast<const char*>(digest), 20);
                ++piece_count;
                in_piece = 0;
                if (EVP_DigestInit_ex(ctx.get(), EVP_sha1(), nullptr) != 1)
                    throw std::runtime_error("Failed to reinitialize SHA-1");
            };

            for (const auto& f : files)
            {
                if (!f.length_)
                    continue;
                const auto path_utf8 = utf8Str(f.abs_path_);
                boost::cobalt::io::stream_file file;
                co_await pool.asyncRun(
                    [&]
                    {
                        auto res = file.open(path_utf8, boost::cobalt::io::file::read_only);
                        if (!res)
                            throw std::runtime_error("Failed to open file while hashing");
                    });
                std::uint64_t left = f.length_;
                std::size_t buf_idx = 0;
                std::size_t read_pending = std::min<std::uint64_t>(left, buffers[buf_idx].size());
                auto readChunk = [&](std::size_t idx,
                                     std::size_t max_n) -> boost::cobalt::promise<std::size_t>
                {
                    std::size_t total_got = 0;
                    while (total_got < max_n)
                    {
                        const auto [ec, got] =
                            co_await boost::cobalt::as_tuple(file.read_some(boost::asio::buffer(
                                buffers[idx].data() + total_got, max_n - total_got)));
                        if (ec && ec != boost::asio::error::eof)
                            throw std::runtime_error("Short read while hashing torrent source");
                        if (got == 0)
                            throw std::runtime_error("Short read while hashing torrent source");
                        total_got += got;
                    }
                    co_return total_got;
                };
                auto count = co_await readChunk(buf_idx, read_pending);
                left -= count;
                while (count > 0)
                {
                    const std::size_t cur_idx = buf_idx;
                    const std::size_t cur_count = count;
                    auto hash_job = pool.asyncRunEager(
                        [&, cur_idx, cur_count]
                        {
                            std::size_t pos = 0;
                            while (pos < cur_count)
                            {
                                const auto take =
                                    std::min<std::size_t>(cur_count - pos, piece_len - in_piece);
                                if (EVP_DigestUpdate(ctx.get(), buffers[cur_idx].data() + pos,
                                                     take) != 1)
                                    throw std::runtime_error("SHA-1 update failed");
                                in_piece += take;
                                pos += take;
                                if (in_piece == piece_len)
                                    flush_piece();
                            }
                        });
                    std::exception_ptr failure;
                    std::size_t next_count = 0;
                    if (left > 0)
                    {
                        buf_idx = 1 - buf_idx;
                        const auto next_want = static_cast<std::size_t>(
                            std::min<std::uint64_t>(left, buffers[buf_idx].size()));
                        try
                        {
                            next_count = co_await readChunk(buf_idx, next_want);
                            left -= next_count;
                        }
                        catch (...)
                        {
                            failure = std::current_exception();
                        }
                    }
                    co_await std::move(hash_job);
                    if (failure)
                        std::rethrow_exception(failure);
                    count = next_count;
                }
            }
            if (in_piece > 0)
                flush_piece();
        }

        CreateTorrentResult result;
        co_await pool.asyncRun(
            [&]
            {
                std::string info;
                info.push_back('d');
                if (multi)
                {
                    appendStr(info, "files");
                    info.push_back('l');
                    for (const auto& f : files)
                    {
                        info.push_back('d');
                        appendStr(info, "length");
                        appendInt(info, static_cast<std::int64_t>(f.length_));
                        appendStr(info, "path");
                        info.push_back('l');
                        for (const auto& part : f.rel_parts_)
                            appendStr(info, part);
                        info.push_back('e');
                        info.push_back('e');
                    }
                    info.push_back('e');
                }
                else
                {
                    appendStr(info, "length");
                    appendInt(info, static_cast<std::int64_t>(total_bytes));
                }
                appendStr(info, "name");
                appendStr(info, name);
                appendStr(info, "piece length");
                appendInt(info, piece_len);
                appendStr(info, "pieces");
                appendStr(info, pieces_blob);
                if (opts.is_private_)
                {
                    appendStr(info, "private");
                    appendInt(info, 1);
                }
                info.push_back('e');

                const auto info_hash = sha1Digest(std::as_bytes(std::span(info)));

                std::string torrent;
                torrent.reserve(info.size() + 256U);
                torrent.push_back('d');
                if (!opts.trackers_.empty())
                {
                    appendStr(torrent, "announce");
                    appendStr(torrent, opts.trackers_.front());
                    if (opts.trackers_.size() > 1U)
                    {
                        appendStr(torrent, "announce-list");
                        torrent.push_back('l');
                        for (const auto& tr : opts.trackers_)
                        {
                            torrent.push_back('l');
                            appendStr(torrent, tr);
                            torrent.push_back('e');
                        }
                        torrent.push_back('e');
                    }
                }
                if (!opts.comment_.empty())
                {
                    appendStr(torrent, "comment");
                    appendStr(torrent, opts.comment_);
                }
                if (!opts.created_by_.empty())
                {
                    appendStr(torrent, "created by");
                    appendStr(torrent, opts.created_by_);
                }
                appendStr(torrent, "creation date");
                appendInt(torrent, std::chrono::duration_cast<std::chrono::seconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count());
                appendStr(torrent, "info");
                torrent.append(info);
                if (!opts.web_seeds_.empty())
                {
                    appendStr(torrent, "url-list");
                    torrent.push_back('l');
                    for (const auto& ws : opts.web_seeds_)
                        appendStr(torrent, ws);
                    torrent.push_back('e');
                }
                torrent.push_back('e');

                std::error_code ec;
                if (const auto parent = opts.output_.parent_path(); !parent.empty())
                    fs::create_directories(parent, ec);
                std::ofstream out(opts.output_, std::ios::binary | std::ios::trunc);
                if (!out)
                    throw std::runtime_error("Failed to create output torrent file");
                out.write(torrent.data(), static_cast<std::streamsize>(torrent.size()));
                if (!out)
                    throw std::runtime_error("Failed to write output torrent file");

                result = CreateTorrentResult{.output_ = opts.output_,
                                             .info_hash_ = info_hash,
                                             .info_hash_hex_ = toHex(info_hash),
                                             .piece_length_ = piece_len,
                                             .pieces_ = piece_count,
                                             .total_length_ = total_bytes};
            });
        co_return result;
#else
        CreateTorrentResult result;
        co_await pool.asyncRun([&] { result = buildTorrentSync(opts); });
        co_return result;
#endif
    }
} // namespace aria2_next::bt::native
