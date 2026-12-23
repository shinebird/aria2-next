#include "protocol/bt/native/SeedSource.hpp"

#include "protocol/bt/native/VerifiedPieces.hpp"

#include <algorithm>
#include <fstream>
#include <memory>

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

    SeedSource::SeedSource(const fs::path& root, std::span<const File> files,
                           const V1Payload& payload, core::BlockingPool& pool)
        : layout_(files, payload.offsets()), payload_(payload), pool_(pool)
    {
        if (!payload.valid() || layout_.size() != payload.length_)
            throw ProtocolError("Invalid seed layout");
        paths_.reserve(files.size());
        for (const auto& file : files)
            if (payload.selection_ && !file.selected_)
                paths_.emplace_back();
            else
                paths_.push_back(root / fs::u8path(file.path_));
    }

    auto SeedSource::prepareHashes(const fs::path& root, std::span<const File> files)
        -> co::promise<void>
    {
        if (payload_.hybrid_ && !hashes_)
            co_await pool_.asyncRun(
                [&]
                {
                    hashes_ = std::make_unique<V2HashSource>(*payload_.hybrid_, root, files, true);
                });
    }

    auto SeedSource::pieceLength(std::uint32_t index) const -> std::uint32_t
    {
        if (index >= payload_.pieceHashes().size())
            throw ProtocolError("Invalid seed piece");
        const auto offset = static_cast<std::uint64_t>(index) * payload_.piece_size_;
        return static_cast<std::uint32_t>(
            std::min<std::uint64_t>(payload_.piece_size_, layout_.size() - offset));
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
        auto bytes = std::make_unique_for_overwrite<std::byte[]>(payload_.piece_size_);
        for (std::uint32_t i = 0; i < payload_.pieceHashes().size() && !stopping; ++i)
            co_await readVerified(i, {bytes.get(), pieceLength(i)});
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

    auto SeedSource::readPiece(std::uint32_t index, std::span<std::byte> buffer,
                               bool strictSize) const -> co::promise<bool>
    {
        bool matches = false;
        if (buffer.size() != pieceLength(index))
            throw ProtocolError("Invalid seed buffer");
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
                matches = payload_.verifyPiece(index, buffer);
            });
        co_return matches;
    }
} // namespace aria2_next::bt::native
