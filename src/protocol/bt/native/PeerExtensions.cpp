#include "protocol/bt/native/PeerExtensions.hpp"

#include "protocol/bt/native/MetadataProtocol.hpp"

#include <cstddef>
#include <optional>

#include <libtorrent/bdecode.hpp>

namespace aria2_next::bt::native
{
    auto PeerExtensions::receive(ExtensionView message) -> bool
    {
        if (message.id_ != 0)
            return message.id_ == local_metadata_;

        const auto body = message.body_;
        lt::error_code ec;
        const auto root =
            lt::bdecode(lt::span<const char>(reinterpret_cast<const char*>(body.data()),
                                             static_cast<std::ptrdiff_t>(body.size())),
                        ec, nullptr, 16, 1024);
        if (ec || root.type() != lt::bdecode_node::dict_t ||
            root.data_section().size() != static_cast<std::ptrdiff_t>(body.size()))
            throw ProtocolError("Invalid extension handshake");

        // BEP 10 updates are additive. A missing key leaves its old ID intact.
        std::optional<std::uint8_t> next;
        std::optional<std::uint32_t> size;
        bool mapped = false;
        for (const auto& [key, mapping] : root.dict_items())
        {
            if (local_metadata_ && key == "metadata_size")
            {
                const auto bytes = metadataInteger(mapping.data_section());
                if (size || !bytes || (remote_metadata_size_ && remote_metadata_size_ != bytes))
                    throw ProtocolError("Invalid metadata size");
                size = bytes;
            }
            if (key != "m")
                continue;
            if (mapped || mapping.type() != lt::bdecode_node::dict_t)
                throw ProtocolError("Invalid extension mapping");
            mapped = true;
            for (const auto& [name, value] : mapping.dict_items())
            {
                if (name != "ut_metadata")
                    continue;
                if (next)
                    throw ProtocolError("Duplicate metadata extension ID");
                const auto id = metadataInteger(value.data_section());
                if (id > 255)
                    throw ProtocolError("Invalid metadata extension ID");
                next = static_cast<std::uint8_t>(id);
            }
        }
        if (size)
            remote_metadata_size_ = *size;
        if (next)
            remote_metadata_ = *next;
        return true;
    }
} // namespace aria2_next::bt::native
