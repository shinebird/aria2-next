#include "protocol/bt/native/V2HashResponder.hpp"

#include "core/BlockingPool.hpp"
#include "protocol/bt/native/PeerWire.hpp"
#include "protocol/bt/native/SeedSource.hpp"
#include "protocol/bt/native/V2Payload.hpp"

#include <algorithm>
#include <bit>
#include <exception>
#include <map>
#include <mutex>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aria2_next::bt::native
{
    namespace fs = std::filesystem;
    namespace
    {
        struct Copy
        {
                std::uint32_t first_;
                fs::path path_;
        };

        struct Layer
        {
                std::uint64_t length_{};
                std::span<const V2Hash> pieces_;
                unsigned base_{}, height_{};
                std::vector<Copy> selected_;

                // Shared across copies and connections. Allocate only if a proof reaches
                // above the piece layer or needs its implicit padding.
                mutable std::once_flag ready_;
                mutable std::vector<V2Hash> parents_;

                auto node(unsigned level, std::uint32_t index) const -> V2Hash
                {
                    if (level == base_ && index < pieces_.size())
                        return pieces_[index];
                    std::call_once(ready_,
                                   [&]
                                   {
                                       parents_.resize(std::bit_ceil(pieces_.size()));
                                       V2Payload::buildParents(pieces_, base_, parents_);
                                   });
                    if (level == base_)
                        return parents_[0];
                    return parents_[(parents_.size() >> (level - base_)) + index];
                }
        };

        // Snapshot only the sources needed by this request. A copy can be missing
        // some pieces while a second occurrence of the same root has them.
        struct Proof
        {
                const Layer& layer_;
                HashRequest request_;
                std::vector<const Copy*> sources_;
                std::vector<V2Hash> hashes_;

                auto plan(const V2HashResponder::Available& available) -> bool
                {
                    const auto& r = request_;
                    const auto base = r.base_;
                    if (!r.valid() || (base && base != layer_.base_) || base >= layer_.height_ ||
                        r.proof_layers_ >= layer_.height_ - base)
                        return false;
                    const auto width = 1U << (layer_.height_ - base);
                    if (r.count_ > width || r.index_ > width - r.count_)
                        return false;
                    if (base == layer_.base_)
                        return true;

                    const auto first = r.index_ >> layer_.base_;
                    const auto end = ((r.index_ + r.count_ - 1) >> layer_.base_) + 1;
                    sources_.reserve(end - first);
                    for (auto i = first; i < end && i < layer_.pieces_.size(); ++i)
                    {
                        const auto it =
                            std::ranges::find_if(layer_.selected_, [&](const Copy& copy)
                                                 { return available(copy.first_ + i); });
                        if (it == layer_.selected_.end())
                            return false;
                        sources_.push_back(&*it);
                    }
                    return true;
                }

                void blocks(const V2Payload& payload, bool strictSize)
                {
                    const auto& r = request_;
                    const auto width = 1U << layer_.base_;
                    const auto first = r.index_ >> layer_.base_;
                    // Aligned power-of-two ranges are either inside one piece or a
                    // sequence of whole pieces. Both shapes fit in at most 16 MiB.
                    const auto size = payload.pieceSize();
                    std::vector<V2Hash> nodes(2 * width);
                    if (sources_.empty())
                    {
                        // All requested pieces are implicit padding. No file may be read.
                        V2Payload::buildParents(std::span(nodes).subspan(width), 0,
                                                std::span(nodes).first(width));
                    }
                    else
                    {
                        const auto total = sources_.size() * size;
                        auto storage = std::make_unique_for_overwrite<std::byte[]>(total);
                        const std::span bytes(storage.get(), total);
                        for (std::size_t i = 0; i < sources_.size();)
                        {
                            const auto* copy = sources_[i];
                            auto end = i + 1;
                            while (end < sources_.size() && sources_[end] == copy)
                                ++end;
                            const auto offset = (std::uint64_t(first) + i) * size;
                            const auto count =
                                std::min<std::uint64_t>(layer_.length_ - offset, (end - i) * size);
                            readSeedRange(copy->path_, layer_.length_, offset,
                                          bytes.subspan(i * size, count), strictSize);
                            i = end;
                        }
                        for (std::uint32_t i = 0; i < sources_.size(); ++i)
                        {
                            const auto index = sources_[i]->first_ + first + i;
                            const auto piece = payload.piece(index);
                            const auto data =
                                bytes.subspan(std::size_t(i) * size, piece.wire_size_);
                            std::ranges::fill(data.subspan(piece.size_), std::byte{});
                            if (payload.checkPiece(index, data, nodes) != V2Payload::Check::valid)
                                throw ProtocolError("Changed v2 seed piece");
                            const auto start = i ? 0U : r.index_ % width;
                            std::copy_n(nodes.begin() + width + start, std::min(width, r.count_),
                                        hashes_.begin() + i * width);
                        }
                    }

                    // Below the piece layer all siblings are in the one piece just checked.
                    for (auto level = static_cast<unsigned>(std::countr_zero(r.count_));
                         level < layer_.base_ && level <= r.proof_layers_; ++level)
                    {
                        const auto sibling = ((r.index_ % width) >> level) ^ 1U;
                        hashes_.push_back(nodes[(width >> level) + sibling]);
                    }
                }

                void build(const V2Payload& payload, bool strictSize)
                {
                    const auto& r = request_;
                    hashes_.reserve(r.responseCount());
                    if (r.base_ == layer_.base_)
                    {
                        for (std::uint32_t i = 0; i < r.count_; ++i)
                            hashes_.push_back(layer_.node(r.base_, r.index_ + i));
                    }
                    else
                    {
                        hashes_.resize(r.count_);
                        blocks(payload, strictSize);
                    }
                    const auto covered = static_cast<unsigned>(std::countr_zero(r.count_));
                    for (auto step = std::max(covered, layer_.base_ - r.base_);
                         step <= r.proof_layers_; ++step)
                        hashes_.push_back(layer_.node(r.base_ + step, (r.index_ >> step) ^ 1U));
                }
        };
    } // namespace

    struct V2HashSource::Impl
    {
            const V2Payload& payload_;
            bool strict_;
            std::map<V2Hash, Layer> layers_;
    };

    V2HashSource::V2HashSource(const V2Payload& payload, const fs::path& root,
                               std::span<const File> files, bool strictSize)
        : impl_(std::make_unique<Impl>(payload, strictSize))
    {
        std::size_t member = 0;
        for (const auto& file : files)
        {
            if (!file.length_)
                continue;
            if (member >= payload.files().size())
                throw ProtocolError("Unexpected v2 seed member");
            const auto& f = payload.files()[member];
            if (file.slot_ < 0 || static_cast<std::uint32_t>(file.slot_) != f.slot_ ||
                file.length_ < 0 || static_cast<std::uint64_t>(file.length_) != f.length_)
                throw ProtocolError("Mismatched v2 seed member");
            auto& layer = impl_->layers_[f.root_];
            if (layer.pieces_.empty())
            {
                layer.length_ = f.length_;
                layer.pieces_ = payload.pieceLayer(member);
                layer.base_ = std::countr_zero(payload.piece(f.first_).tree_blocks_);
                layer.height_ =
                    layer.base_ +
                    std::bit_width(static_cast<std::uint32_t>(layer.pieces_.size() - 1));
            }
            else if (layer.length_ != f.length_)
                throw ProtocolError("Ambiguous v2 file root");
            if (file.selected_)
                layer.selected_.push_back({f.first_, root / fs::u8path(file.path_)});
            ++member;
        }
        if (member != payload.files().size())
            throw ProtocolError("Missing v2 seed member");
    }

    V2HashSource::~V2HashSource() = default;

    V2HashResponder::V2HashResponder(const V2HashSource& source, core::BlockingPool& pool,
                                     Available available)
        : source_(source), pool_(pool), available_(std::move(available))
    {
    }

    auto V2HashResponder::answer(PeerWire& wire, HashRequest request, const bool& stopping)
        -> boost::cobalt::promise<void>
    {
        if (!wire.isV2() || std::exchange(busy_, true))
            throw std::logic_error("Unexpected v2 hash reply");
        struct Reset
        {
                bool& busy_;
                ~Reset() { busy_ = false; }
        } reset{busy_};
        if (stopping)
            co_return;
        const auto& source = *source_.impl_;
        const auto it = source.layers_.find(request.root_);
        std::exception_ptr failure;
        if (it != source.layers_.end())
        {
            Proof proof{it->second, request, {}, {}};
            if (proof.plan(available_))
            {
                try
                {
                    co_await pool_.asyncRun([&] { proof.build(source.payload_, source.strict_); });
                }
                catch (const ProtocolError&)
                {
                    failure = std::current_exception();
                }
                if (stopping)
                    co_return;
                if (!failure)
                {
                    co_await wire.writeHashes(request, std::as_bytes(std::span(proof.hashes_)));
                    co_return;
                }
            }
        }
        co_await wire.writeHashReject(request);
        if (failure)
            std::rethrow_exception(failure);
    }
} // namespace aria2_next::bt::native
