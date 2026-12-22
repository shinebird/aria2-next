#include "protocol/bt/native/SeedSource.hpp"

#include "checksum/DigestEngine.hpp"

#include <algorithm>
#include <fstream>
#include <memory>

namespace aria2_next::bt::native
{
    namespace co = boost::cobalt;
    namespace fs = std::filesystem;

    SeedSource::SeedSource(const fs::path& root, std::span<const File> files,
                           const V1Payload& payload, core::BlockingPool& pool)
        : layout_(files), payload_(payload), pool_(pool)
    {
        if (!payload.valid() || layout_.size() != payload.length_)
            throw ProtocolError("Invalid seed layout");
        paths_.reserve(files.size());
        for (const auto& file : files)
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

    auto SeedSource::readVerified(std::uint32_t index, std::span<std::byte> buffer) const
        -> co::promise<void>
    {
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
                    const auto count =
                        std::min<std::uint64_t>(remaining.size(), layout_.end(i) - offset);
                    std::ifstream in(paths_[i], std::ios::binary | std::ios::ate);
                    if (!in ||
                        in.tellg() !=
                            static_cast<std::streamoff>(layout_.end(i) - layout_.begin(i)) ||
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
                if (!std::ranges::equal(digest->finalizeBytes(), payload_.piece_hashes_[index]))
                    throw ProtocolError("Corrupt seed piece " + std::to_string(index));
            });
    }
} // namespace aria2_next::bt::native
