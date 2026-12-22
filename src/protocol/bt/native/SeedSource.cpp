#include "protocol/bt/native/SeedSource.hpp"

#include "checksum/DigestEngine.hpp"
#include "protocol/bt/native/VerifiedPieces.hpp"

#include <algorithm>
#include <fstream>
#include <memory>

namespace aria2_next::bt::native
{
    namespace co = boost::cobalt;
    namespace fs = std::filesystem;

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

    auto SeedSource::pieceLength(std::uint32_t index) const -> std::uint32_t
    {
        if (index >= payload_.piece_hashes_.size())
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
        for (std::uint32_t i = 0; i < payload_.piece_hashes_.size() && !stopping; ++i)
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
                    if (paths_[i].empty())
                        throw ProtocolError("Unselected seed range");
                    std::ifstream in(paths_[i], std::ios::binary | std::ios::ate);
                    const auto length =
                        static_cast<std::streamoff>(layout_.end(i) - layout_.begin(i));
                    const auto size = in.tellg();
                    if (!in || size > length || (strictSize && size != length) ||
                        !in.seekg(static_cast<std::streamoff>(offset - layout_.begin(i)))
                             .read(reinterpret_cast<char*>(remaining.data()),
                                   static_cast<std::streamsize>(count)))
                        throw ProtocolError("Seed file changed or unreadable");
                    remaining = remaining.subspan(count);
                    offset += count;
                }
                auto digest = checksum::DigestEngine::create("sha-1");
                if (!digest)
                    throw ProtocolError("Missing v1 piece digest");
                digest->update(buffer);
                matches =
                    std::ranges::equal(digest->finalizeBytes(), payload_.piece_hashes_[index]);
            });
        co_return matches;
    }
} // namespace aria2_next::bt::native
