#include "protocol/bt/native/PeerExtensions.hpp"

#include <charconv>
#include <cstddef>
#include <optional>
#include <system_error>

#include <libtorrent/bdecode.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        auto metadataId(const lt::bdecode_node& node) -> std::uint8_t
        {
            if (node.type() != lt::bdecode_node::int_t)
                throw ProtocolError("Invalid metadata extension ID");
            // Parse directly into one byte. An overflowing integer must not
            // turn into zero (a valid request to disable this extension).
            const auto raw = node.data_section();
            const auto* end = raw.data() + raw.size() - 1;
            std::uint8_t id{};
            const auto parsed = std::from_chars(raw.data() + 1, end, id);
            if (parsed.ec != std::errc{} || parsed.ptr != end)
                throw ProtocolError("Invalid metadata extension ID");
            return id;
        }
    } // namespace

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
        bool mapped = false;
        for (const auto& [key, mapping] : root.dict_items())
        {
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
                next = metadataId(value);
            }
        }
        if (next)
            remote_metadata_ = *next;
        return true;
    }
} // namespace aria2_next::bt::native
