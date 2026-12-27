#include "protocol/bt/native/SeedSource.hpp"

#include "protocol/bt/native/VerifiedPieces.hpp"
#include "util/PathUtil.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <memory>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/cobalt/io/random_access_file.hpp>
#include <boost/cobalt/op.hpp>

namespace aria2_next::bt::native
{
    namespace co = boost::cobalt;
    namespace fs = std::filesystem;

    auto openSeedRange(const fs::path& path, std::uint64_t length, std::uint64_t offset,
                       bool strictSize) -> std::ifstream
    {
        if (path.empty() || offset > length)
            throw ProtocolError("Invalid seed range");
        std::ifstream in(path, std::ios::binary | std::ios::ate);
        const auto size = static_cast<std::streamoff>(in.tellg());
        if (!in || size < 0 || static_cast<std::uint64_t>(size) > length ||
            (strictSize && static_cast<std::uint64_t>(size) != length) ||
            !in.seekg(static_cast<std::streamoff>(offset)))
            throw ProtocolError("Seed file changed or unreadable");
        return in;
    }

    void readSeedRange(std::ifstream& in, std::span<std::byte> buffer)
    {
        if (!in.read(reinterpret_cast<char*>(buffer.data()),
                     static_cast<std::streamsize>(buffer.size())))
            throw ProtocolError("Seed file changed or unreadable");
    }

    struct SeedSource::OpenFileCache
    {
            static constexpr std::size_t max_entries = 16U;
#if defined(BOOST_ASIO_HAS_FILE)
            struct Entry
            {
                    std::size_t index_{};
                    std::shared_ptr<boost::cobalt::io::random_access_file> file_;
            };
            std::list<Entry> lru_;
            std::unordered_map<std::size_t, std::list<Entry>::iterator> map_;

            auto find(std::size_t idx) -> std::shared_ptr<boost::cobalt::io::random_access_file>
            {
                if (const auto it = map_.find(idx); it != map_.end())
                {
                    lru_.splice(lru_.begin(), lru_, it->second);
                    return it->second->file_;
                }
                return nullptr;
            }

            void put(std::size_t idx, std::shared_ptr<boost::cobalt::io::random_access_file> file)
            {
                if (const auto it = map_.find(idx); it != map_.end())
                {
                    it->second->file_ = std::move(file);
                    lru_.splice(lru_.begin(), lru_, it->second);
                    return;
                }
                while (lru_.size() >= max_entries)
                {
                    const auto last = std::prev(lru_.end());
                    map_.erase(last->index_);
                    lru_.pop_back();
                }
                lru_.push_front(Entry{idx, std::move(file)});
                map_[idx] = lru_.begin();
            }

            void erase(std::size_t idx)
            {
                if (const auto it = map_.find(idx); it != map_.end())
                {
                    lru_.erase(it->second);
                    map_.erase(it);
                }
            }
#endif
    };

    SeedSource::SeedSource(const fs::path& root, std::span<const File> files,
                           const V1Payload& payload, core::BlockingPool& pool)
        : layout_(files, payload.offsets()), payload_(payload), pool_(pool),
          open_files_(std::make_unique<OpenFileCache>())
    {
        if (!payload.valid() || layout_.size() != payload.length_)
            throw ProtocolError("Invalid seed layout");
        paths_.reserve(files.size());
        for (const auto& file : files)
            if (payload.selection_ && !file.selected_)
                paths_.emplace_back();
            else
                paths_.push_back(root / util::pathFromUtf8(file.path_));
    }

    SeedSource::~SeedSource() = default;

    auto SeedSource::prepareHashes(const fs::path& root, std::span<const File> files)
        -> co::promise<void>
    {
        if (payload_.v2_ && !hashes_)
            co_await pool_.asyncRun(
                [&]
                { hashes_ = std::make_unique<V2HashSource>(*payload_.v2_, root, files, true); });
    }

    auto SeedSource::pieceLength(std::uint32_t index) const -> std::uint32_t
    {
        if (index >= payload_.pieceCount())
            throw ProtocolError("Invalid seed piece");
        return payload_.slotLength(index);
    }

    auto SeedSource::verify(const bool& stopping) const -> co::promise<void>
    {
        // Empty members are never visited by locate(). Check those too.
        for (std::size_t base = 0; base < paths_.size() && !stopping; base += 64)
            co_await pool_.asyncRun(
                [&]
                {
                    const auto end = std::min(base + 64, paths_.size());
                    for (auto i = base; i < end; ++i)
                        if (!fs::is_regular_file(paths_[i]) ||
                            fs::file_size(paths_[i]) != layout_.end(i) - layout_.begin(i))
                            throw ProtocolError("Missing or wrong-sized seed file");
                });
#if defined(BOOST_ASIO_HAS_FILE)
        const auto total_pieces = payload_.pieceCount();
        if (total_pieces == 0U || stopping)
            co_return;
        std::array<std::unique_ptr<std::byte[]>, 2> bufs{
            std::make_unique_for_overwrite<std::byte[]>(payload_.piece_size_),
            std::make_unique_for_overwrite<std::byte[]>(payload_.piece_size_)};
        std::uint32_t idx = 0U;
        std::size_t buf_i = 0U;
        co_await readPieceRaw(idx, {bufs[buf_i].get(), pieceLength(idx)}, true);
        while (idx < total_pieces && !stopping)
        {
            const std::uint32_t cur_idx = idx;
            const std::size_t cur_buf = buf_i;
            const auto cur_len = pieceLength(cur_idx);
            const std::span<const std::byte> full_span(bufs[cur_buf].get(), cur_len);
            const auto data =
                payload_.pureV2() ? full_span.first(payload_.v2_->piece(cur_idx).size_) : full_span;
            bool ok = false;
            auto verify_job = pool_.asyncRunEager([&, cur_idx, data]
                                                  { ok = payload_.verifyPiece(cur_idx, data); });
            std::exception_ptr read_err;
            const std::uint32_t next_idx = idx + 1U;
            if (next_idx < total_pieces && !stopping)
            {
                buf_i = 1U - buf_i;
                try
                {
                    co_await readPieceRaw(next_idx, {bufs[buf_i].get(), pieceLength(next_idx)},
                                          true);
                }
                catch (...)
                {
                    read_err = std::current_exception();
                }
            }
            co_await std::move(verify_job);
            if (!ok)
                throw ProtocolError("Corrupt seed piece " + std::to_string(cur_idx));
            if (read_err)
                std::rethrow_exception(read_err);
            idx = next_idx;
        }
#else
        auto bytes = std::make_unique_for_overwrite<std::byte[]>(payload_.piece_size_);
        for (std::uint32_t i = 0; i < payload_.pieceCount() && !stopping; ++i)
            co_await readVerified(i, {bytes.get(), pieceLength(i)});
#endif
    }

    auto SeedSource::scan(VerifiedPieces& verified, const bool& stopping) const -> co::promise<bool>
    {
        // A short member leaves a hole only up to the next member, even when
        // the first missing byte belongs to a piece spanning several paths.
        std::vector<std::uint64_t> ends(paths_.size());
        bool missingEmpty = false;
        for (std::size_t base = 0; base < paths_.size() && !stopping; base += 64)
            co_await pool_.asyncRun(
                [&]
                {
                    const auto end = std::min(base + 64, paths_.size());
                    for (auto i = base; i < end; ++i)
                    {
                        const auto length = layout_.end(i) - layout_.begin(i);
                        // Unselected ranges remain holes even when a file already exists.
                        if (paths_[i].empty())
                        {
                            ends[i] = layout_.begin(i);
                            continue;
                        }
                        const bool present = fs::exists(paths_[i]);
                        const auto size = present ? fs::file_size(paths_[i]) : 0;
                        if (size > length)
                            throw Error(core::ExitCode::cannot_resume,
                                        "Native torrent output exceeds expected length");
                        if (!present && !length)
                            missingEmpty = true;
                        ends[i] = layout_.begin(i) + size;
                    }
                });
        const auto size = std::min<std::uint64_t>(payload_.piece_size_, payload_.length_);
        std::unique_ptr<std::byte[]> scratch;
        std::uint32_t index = 0;
        // Scan each contiguous run once. Skip whole holes without reading zeros.
        for (std::size_t i = 0; i <= ends.size() && !stopping; ++i)
        {
            if (i < ends.size() && ends[i] == layout_.end(i))
                continue;
            // Trailing virtual bytes are available even after the last real file.
            const auto available = i < ends.size() ? ends[i] : layout_.size();
            while (index < verified.count() && !stopping)
            {
                const auto n = pieceLength(index);
                if (std::uint64_t(index) * payload_.piece_size_ + n > available)
                    break;
                if (verified.has(index))
                {
                    ++index;
                    continue;
                }
                if (!scratch)
                    scratch = std::make_unique_for_overwrite<std::byte[]>(size);
                if (co_await readPiece(index, {scratch.get(), n}, false))
                    verified.mark(index);
                ++index;
            }
            if (i == ends.size())
                break;
            index = static_cast<std::uint32_t>((layout_.end(i) + payload_.piece_size_ - 1) /
                                               payload_.piece_size_);
        }
        co_return missingEmpty;
    }

    auto SeedSource::assumeComplete(VerifiedPieces& verified, const bool& stopping) const
        -> co::promise<bool>
    {
        bool all_complete = true;
        for (std::size_t base = 0; base < paths_.size() && !stopping; base += 64)
            co_await pool_.asyncRun(
                [&]
                {
                    const auto end = std::min(base + 64, paths_.size());
                    for (auto i = base; i < end; ++i)
                    {
                        if (paths_[i].empty())
                        {
                            all_complete = false;
                            continue;
                        }
                        const auto length = layout_.end(i) - layout_.begin(i);
                        std::error_code ec;
                        const bool present = fs::is_regular_file(paths_[i], ec);
                        const auto size = present && !ec ? fs::file_size(paths_[i], ec) : 0;
                        if (present && !ec && size > length)
                            throw Error(core::ExitCode::cannot_resume,
                                        "Native torrent output exceeds expected length");
                        if (!present || ec || size != length)
                            all_complete = false;
                    }
                });
        if (!stopping && all_complete)
        {
            for (std::uint32_t i = 0; i < verified.count(); ++i)
                verified.mark(i);
            co_return false;
        }
        co_return co_await scan(verified, stopping);
    }

    auto SeedSource::readVerifiedRange(std::uint32_t index, std::span<std::byte> buffer) const
        -> co::promise<void>
    {
        if (!(co_await readPiece(index, buffer, false)))
            throw ProtocolError("Corrupt downloaded piece " + std::to_string(index));
    }

    auto SeedSource::readVerified(std::uint32_t index, std::span<std::byte> buffer) const
        -> co::promise<void>
    {
        if (!(co_await readPiece(index, buffer, true)))
            throw ProtocolError("Corrupt seed piece " + std::to_string(index));
    }

    void SeedSource::setCacheBudget(std::size_t max_bytes) noexcept
    {
        cache_budget_ = max_bytes;
        if (!cache_budget_)
        {
            cache_map_.clear();
            cache_lru_.clear();
            cache_bytes_ = 0;
            return;
        }
        while (cache_bytes_ > cache_budget_ && !cache_lru_.empty())
        {
            const auto last = std::prev(cache_lru_.end());
            cache_bytes_ -= last->bytes_.size();
            cache_map_.erase(last->index_);
            cache_lru_.pop_back();
        }
    }

    auto SeedSource::readPieceRaw(std::uint32_t index, std::span<std::byte> buffer,
                                  bool strictSize) const -> co::promise<void>
    {
        if (buffer.size() != pieceLength(index))
            throw ProtocolError("Invalid seed buffer");
#if defined(BOOST_ASIO_HAS_FILE)
        auto offset = static_cast<std::uint64_t>(index) * payload_.piece_size_;
        auto remaining = buffer;
        while (!remaining.empty())
        {
            const auto i = layout_.locate(offset);
            if (const auto n = layout_.readPadding(i, offset, remaining))
            {
                remaining = remaining.subspan(n);
                offset += n;
                continue;
            }
            const auto expected_len = layout_.end(i) - layout_.begin(i);
            const auto file_off = offset - layout_.begin(i);
            const auto count = std::min<std::uint64_t>(remaining.size(), layout_.end(i) - offset);
            if (paths_[i].empty() || file_off > expected_len)
                throw ProtocolError("Invalid seed range");

            auto file = open_files_->find(i);
            if (!file)
            {
                const auto u8 = paths_[i].u8string();
                std::string path_utf8(reinterpret_cast<const char*>(u8.data()), u8.size());
                auto opened = std::make_shared<boost::cobalt::io::random_access_file>();
                co_await pool_.asyncRun(
                    [&]
                    {
                        auto res = opened->open(path_utf8, boost::cobalt::io::file::read_only);
                        if (!res)
                            throw ProtocolError("Seed file changed or unreadable");
                    });
                file = std::move(opened);
                open_files_->put(i, file);
            }
            const auto sz_res = file->size();
            if (!sz_res || *sz_res > expected_len || (strictSize && *sz_res != expected_len))
            {
                open_files_->erase(i);
                throw ProtocolError("Seed file changed or unreadable");
            }
            std::size_t done = 0U;
            while (done < count)
            {
                const auto slice = remaining.subspan(done, count - done);
                const auto [ec, got] = co_await boost::cobalt::as_tuple(file->read_some_at(
                    file_off + done, boost::asio::buffer(slice.data(), slice.size())));
                if (ec || got == 0U)
                {
                    open_files_->erase(i);
                    throw ProtocolError("Seed file changed or unreadable");
                }
                done += got;
            }
            remaining = remaining.subspan(count);
            offset += count;
        }
#else
        co_await pool_.asyncRun(
            [&]
            {
                auto offset = static_cast<std::uint64_t>(index) * payload_.piece_size_;
                auto remaining = buffer;
                while (!remaining.empty())
                {
                    const auto i = layout_.locate(offset);
                    if (const auto n = layout_.readPadding(i, offset, remaining))
                    {
                        remaining = remaining.subspan(n);
                        offset += n;
                        continue;
                    }
                    const auto count =
                        std::min<std::uint64_t>(remaining.size(), layout_.end(i) - offset);
                    auto in = openSeedRange(paths_[i], layout_.end(i) - layout_.begin(i),
                                            offset - layout_.begin(i), strictSize);
                    readSeedRange(in, remaining.first(count));
                    remaining = remaining.subspan(count);
                    offset += count;
                }
            });
#endif
    }

    auto SeedSource::readPiece(std::uint32_t index, std::span<std::byte> buffer,
                               bool strictSize) const -> co::promise<bool>
    {
        bool matches = false;
        if (buffer.size() != pieceLength(index))
            throw ProtocolError("Invalid seed buffer");
        if (cache_budget_ > 0)
        {
            if (const auto it = cache_map_.find(index); it != cache_map_.end())
            {
                if (it->second->bytes_.size() == buffer.size())
                {
                    std::memcpy(buffer.data(), it->second->bytes_.data(), buffer.size());
                    cache_lru_.splice(cache_lru_.begin(), cache_lru_, it->second);
                    ++cache_hits_;
                    co_return true;
                }
            }
            ++cache_misses_;
        }
        co_await readPieceRaw(index, buffer, strictSize);
        const auto data =
            payload_.pureV2() ? buffer.first(payload_.v2_->piece(index).size_) : buffer;
        co_await pool_.asyncRun([&] { matches = payload_.verifyPiece(index, data); });
        if (matches && cache_budget_ > 0 && buffer.size() <= cache_budget_ / 2U)
        {
            if (const auto it = cache_map_.find(index); it != cache_map_.end())
                cache_lru_.splice(cache_lru_.begin(), cache_lru_, it->second);
            else
            {
                while (cache_bytes_ + buffer.size() > cache_budget_ && !cache_lru_.empty())
                {
                    const auto last = std::prev(cache_lru_.end());
                    cache_bytes_ -= last->bytes_.size();
                    cache_map_.erase(last->index_);
                    cache_lru_.pop_back();
                }
                if (cache_bytes_ + buffer.size() <= cache_budget_)
                {
                    std::vector<std::byte> copy(buffer.begin(), buffer.end());
                    cache_bytes_ += copy.size();
                    cache_lru_.push_front(CacheEntry{index, std::move(copy)});
                    cache_map_[index] = cache_lru_.begin();
                }
            }
        }
        co_return matches;
    }
} // namespace aria2_next::bt::native
