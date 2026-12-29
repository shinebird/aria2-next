#include "protocol/bt/native/SeedSource.hpp"

#include "protocol/bt/native/VerifiedPieces.hpp"
#include "util/PathUtil.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <deque>
#include <fstream>
#include <memory>
#include <optional>
#include <thread>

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
        const std::size_t hw = std::max<std::size_t>(1U, std::thread::hardware_concurrency());
        const std::size_t budget_slots = std::max<std::size_t>(
            1U, (16U * 1024U * 1024U) / std::max<std::size_t>(1U, payload_.piece_size_));
        const std::size_t slot_count = std::clamp<std::size_t>(std::min(hw, budget_slots), 2U, 8U);
        struct VerifySlot
        {
                std::unique_ptr<std::byte[]> buf_;
                std::uint32_t index_{};
                bool ok_{false};
                std::optional<co::promise<void>> job_;
        };
        std::vector<VerifySlot> slots(slot_count);
        for (auto& s : slots)
            s.buf_ = std::make_unique_for_overwrite<std::byte[]>(payload_.piece_size_);

        std::deque<std::size_t> in_flight;
        std::size_t next_free = 0U;
        std::exception_ptr first_error;
        auto wait_oldest = [&]() -> co::promise<void>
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
                if (!first_error)
                    first_error = std::current_exception();
            }
            s.job_.reset();
            if (!first_error && !s.ok_)
                first_error = std::make_exception_ptr(
                    ProtocolError("Corrupt seed piece " + std::to_string(s.index_)));
        };

        for (std::uint32_t idx = 0U; idx < total_pieces && !stopping && !first_error; ++idx)
        {
            if (in_flight.size() == slot_count)
                co_await wait_oldest();
            if (first_error)
                break;
            const auto sid = next_free;
            next_free = (next_free + 1U) % slot_count;
            auto& s = slots[sid];
            const auto cur_len = pieceLength(idx);
            try
            {
                co_await readPieceRaw(idx, {s.buf_.get(), cur_len}, true);
            }
            catch (...)
            {
                first_error = std::current_exception();
                break;
            }
            s.index_ = idx;
            s.ok_ = false;
            const std::span<const std::byte> full_span(s.buf_.get(), cur_len);
            const auto data =
                payload_.pureV2() ? full_span.first(payload_.v2_->piece(idx).size_) : full_span;
            s.job_.emplace(pool_.asyncRunEager([this, &s, idx, data]
                                               { s.ok_ = payload_.verifyPiece(idx, data); }));
            in_flight.push_back(sid);
        }
        while (!in_flight.empty())
            co_await wait_oldest();
        if (first_error)
            std::rethrow_exception(first_error);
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
#if defined(BOOST_ASIO_HAS_FILE)
        const std::size_t hw = std::max<std::size_t>(1U, std::thread::hardware_concurrency());
        const std::size_t budget_slots = std::max<std::size_t>(
            1U, (16U * 1024U * 1024U) / std::max<std::size_t>(1U, payload_.piece_size_));
        const std::size_t slot_count = std::clamp<std::size_t>(std::min(hw, budget_slots), 2U, 8U);
        struct ScanSlot
        {
                std::unique_ptr<std::byte[]> buf_;
                std::uint32_t index_{};
                bool ok_{false};
                std::optional<co::promise<void>> job_;
        };
        std::vector<ScanSlot> slots;
        std::deque<std::size_t> in_flight;
        std::size_t next_free = 0U;
        std::exception_ptr first_error;
        auto wait_oldest = [&]() -> co::promise<void>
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
                if (!first_error)
                    first_error = std::current_exception();
            }
            s.job_.reset();
            if (!first_error && s.ok_)
                verified.mark(s.index_);
        };

        std::uint32_t index = 0;
        // Scan each contiguous run once. Skip whole holes without reading zeros.
        for (std::size_t i = 0; i <= ends.size() && !stopping && !first_error; ++i)
        {
            if (i < ends.size() && ends[i] == layout_.end(i))
                continue;
            // Trailing virtual bytes are available even after the last real file.
            const auto available = i < ends.size() ? ends[i] : layout_.size();
            while (index < verified.count() && !stopping && !first_error)
            {
                const auto n = pieceLength(index);
                if (std::uint64_t(index) * payload_.piece_size_ + n > available)
                    break;
                if (verified.has(index))
                {
                    ++index;
                    continue;
                }
                if (cache_budget_ > 0U)
                {
                    if (const auto it = cache_map_.find(index);
                        it != cache_map_.end() && it->second->bytes_->size() == n)
                    {
                        cache_lru_.splice(cache_lru_.begin(), cache_lru_, it->second);
                        ++cache_hits_;
                        verified.mark(index);
                        ++index;
                        continue;
                    }
                    ++cache_misses_;
                }
                if (slots.empty())
                {
                    slots.resize(slot_count);
                    for (auto& s : slots)
                        s.buf_ = std::make_unique_for_overwrite<std::byte[]>(
                            std::min<std::uint64_t>(payload_.piece_size_, payload_.length_));
                }
                if (in_flight.size() == slot_count)
                    co_await wait_oldest();
                if (first_error)
                    break;
                const auto sid = next_free;
                next_free = (next_free + 1U) % slot_count;
                auto& s = slots[sid];
                try
                {
                    co_await readPieceRaw(index, {s.buf_.get(), n}, false);
                }
                catch (...)
                {
                    first_error = std::current_exception();
                    break;
                }
                s.index_ = index;
                s.ok_ = false;
                const std::span<const std::byte> full_span(s.buf_.get(), n);
                const auto data = payload_.pureV2()
                                      ? full_span.first(payload_.v2_->piece(index).size_)
                                      : full_span;
                s.job_.emplace(pool_.asyncRunEager([this, &s, idx = index, data]
                                                   { s.ok_ = payload_.verifyPiece(idx, data); }));
                in_flight.push_back(sid);
                ++index;
            }
            if (i == ends.size())
                break;
            index = static_cast<std::uint32_t>((layout_.end(i) + payload_.piece_size_ - 1) /
                                               payload_.piece_size_);
        }
        while (!in_flight.empty())
            co_await wait_oldest();
        if (first_error)
            std::rethrow_exception(first_error);
#else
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
#endif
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

    auto SeedSource::readVerifiedRangeShared(std::uint32_t index) const
        -> co::promise<std::shared_ptr<const PieceBytes>>
    {
        auto out = co_await readPieceShared(index, false);
        if (!out)
            throw ProtocolError("Corrupt downloaded piece " + std::to_string(index));
        co_return out;
    }

    auto SeedSource::readVerifiedShared(std::uint32_t index) const
        -> co::promise<std::shared_ptr<const PieceBytes>>
    {
        auto out = co_await readPieceShared(index, true);
        if (!out)
            throw ProtocolError("Corrupt seed piece " + std::to_string(index));
        co_return out;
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
            cache_bytes_ -= last->bytes_->size();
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
                        const auto sz_res = opened->size();
                        if (!sz_res || *sz_res > expected_len ||
                            (strictSize && *sz_res != expected_len))
                            throw ProtocolError("Seed file changed or unreadable");
                    });
                file = std::move(opened);
                open_files_->put(i, file);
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

    auto SeedSource::readPieceShared(std::uint32_t index, bool strictSize) const
        -> co::promise<std::shared_ptr<const PieceBytes>>
    {
        const auto len = pieceLength(index);
        if (cache_budget_ > 0)
        {
            if (const auto it = cache_map_.find(index); it != cache_map_.end())
            {
                if (it->second->bytes_->size() == len)
                {
                    cache_lru_.splice(cache_lru_.begin(), cache_lru_, it->second);
                    ++cache_hits_;
                    co_return it->second->bytes_;
                }
            }
            ++cache_misses_;
        }
        auto buf = std::make_shared<PieceBytes>(len);
        co_await readPieceRaw(index, {buf->data_.get(), len}, strictSize);
        const auto full_span = buf->span();
        const auto data =
            payload_.pureV2() ? full_span.first(payload_.v2_->piece(index).size_) : full_span;
        bool matches = false;
        co_await pool_.asyncRun([&] { matches = payload_.verifyPiece(index, data); });
        if (!matches)
            co_return nullptr;
        std::shared_ptr<const PieceBytes> shared = std::move(buf);
        if (cache_budget_ > 0 && shared->size() <= cache_budget_ / 2U)
        {
            if (const auto it = cache_map_.find(index); it != cache_map_.end())
                cache_lru_.splice(cache_lru_.begin(), cache_lru_, it->second);
            else
            {
                while (cache_bytes_ + shared->size() > cache_budget_ && !cache_lru_.empty())
                {
                    const auto last = std::prev(cache_lru_.end());
                    cache_bytes_ -= last->bytes_->size();
                    cache_map_.erase(last->index_);
                    cache_lru_.pop_back();
                }
                if (cache_bytes_ + shared->size() <= cache_budget_)
                {
                    cache_bytes_ += shared->size();
                    cache_lru_.push_front(CacheEntry{index, shared});
                    cache_map_[index] = cache_lru_.begin();
                }
            }
        }
        co_return shared;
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
                if (it->second->bytes_->size() == buffer.size())
                {
                    std::memcpy(buffer.data(), it->second->bytes_->data(), buffer.size());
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
                    cache_bytes_ -= last->bytes_->size();
                    cache_map_.erase(last->index_);
                    cache_lru_.pop_back();
                }
                if (cache_bytes_ + buffer.size() <= cache_budget_)
                {
                    auto copy = std::make_shared<PieceBytes>(buffer.size());
                    std::memcpy(copy->data_.get(), buffer.data(), buffer.size());
                    cache_bytes_ += copy->size();
                    cache_lru_.push_front(CacheEntry{index, std::move(copy)});
                    cache_map_[index] = cache_lru_.begin();
                }
            }
        }
        co_return matches;
    }
} // namespace aria2_next::bt::native
