#include "protocol/bt/native/PeerExtensions.hpp"

#include "protocol/bt/native/Bencode.hpp"
#include "protocol/bt/native/MetadataProtocol.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <optional>

namespace aria2_next::bt::native
{
    auto PeerExtensions::receive(ExtensionView message) -> bool
    {
        if (message.id_ != 0)
            return message.id_ == local_metadata_ || message.id_ == local_pex_ ||
                   message.id_ == local_holepunch_ || message.id_ == local_donthave_;

        const auto body = message.body_;
        const std::string_view view(reinterpret_cast<const char*>(body.data()), body.size());
        const auto doc = bdecode(view, {16, 1024, false});
        if (!doc || doc->root().type() != BencodeView::Type::dict ||
            doc->root().raw().size() != view.size())
            throw ProtocolError("Invalid extension handshake");
        const auto root = doc->root();

        // BEP 10 updates are additive. A missing key leaves its old ID intact.
        std::optional<std::uint8_t> next, pex, holepunch, donthave;
        std::optional<std::uint16_t> port;
        std::optional<std::uint32_t> size;
        std::optional<std::uint32_t> reqq;
        std::optional<boost::asio::ip::address> observed_ip;
        bool mapped = false;
        for (std::size_t i = 0; i < root.dictSize(); ++i)
        {
            const auto [key, mapping] = root.dictAt(i);
            if (key == "yourip")
            {
                if (observed_ip || mapping.type() != BencodeView::Type::string)
                    throw ProtocolError("Invalid yourip field");
                const auto raw_ip = mapping.stringValue();
                if (raw_ip.size() == 4)
                {
                    boost::asio::ip::address_v4::bytes_type b{};
                    std::memcpy(b.data(), raw_ip.data(), 4);
                    observed_ip = boost::asio::ip::address_v4(b);
                }
                else if (raw_ip.size() == 16)
                {
                    boost::asio::ip::address_v6::bytes_type b{};
                    std::memcpy(b.data(), raw_ip.data(), 16);
                    observed_ip = boost::asio::ip::address_v6(b);
                }
                else
                    throw ProtocolError("Invalid yourip length");
                continue;
            }
            if (local_metadata_ && key == "metadata_size")
            {
                const auto bytes = metadataInteger(mapping.raw());
                if (size || !bytes || (remote_metadata_size_ && remote_metadata_size_ != bytes))
                    throw ProtocolError("Invalid metadata size");
                size = bytes;
            }
            if (key == "reqq")
            {
                if (reqq)
                    throw ProtocolError("Duplicate reqq field");
                const auto value = metadataInteger(mapping.raw());
                reqq = std::clamp<std::uint32_t>(value, 1U, 4096U);
                continue;
            }
            if (local_pex_ && key == "p")
            {
                const auto value = metadataInteger(mapping.raw());
                if (port || value > 65535)
                    throw ProtocolError("Invalid peer listen port");
                port = static_cast<std::uint16_t>(value);
            }
            if (key != "m")
                continue;
            if (mapped || mapping.type() != BencodeView::Type::dict)
                throw ProtocolError("Invalid extension mapping");
            mapped = true;
            for (std::size_t j = 0; j < mapping.dictSize(); ++j)
            {
                const auto [name, value] = mapping.dictAt(j);
                std::optional<std::uint8_t>* field = nullptr;
                if (name == "ut_metadata")
                    field = &next;
                else if (local_pex_ && name == "ut_pex")
                    field = &pex;
                else if (local_holepunch_ && name == "ut_holepunch")
                    field = &holepunch;
                else if (local_donthave_ && name == "lt_donthave")
                    field = &donthave;
                else
                    continue;
                if (*field)
                    throw ProtocolError("Duplicate extension ID");
                const auto id = metadataInteger(value.raw());
                if (id > 255)
                    throw ProtocolError("Invalid extension ID");
                *field = static_cast<std::uint8_t>(id);
            }
        }
        // Validate all replacements before committing any (an ID swap is legal).
        const auto new_meta = next.value_or(remote_metadata_);
        const auto new_pex = pex.value_or(remote_pex_);
        const auto new_hp = holepunch.value_or(remote_holepunch_);
        const auto new_dh = donthave.value_or(remote_donthave_);
        if ((new_pex && new_pex == new_meta) || (new_hp && new_hp == new_meta) ||
            (new_hp && new_hp == new_pex) || (new_dh && new_dh == new_meta) ||
            (new_dh && new_dh == new_pex) || (new_dh && new_dh == new_hp))
            throw ProtocolError("Conflicting extension IDs");
        remote_pex_ = new_pex;
        remote_holepunch_ = new_hp;
        remote_donthave_ = new_dh;
        if (port)
            listen_port_ = *port;
        if (size)
            remote_metadata_size_ = *size;
        if (reqq)
            remote_reqq_ = *reqq;
        if (next)
            remote_metadata_ = *next;
        if (observed_ip)
            your_ip_ = *observed_ip;
        return true;
    }
} // namespace aria2_next::bt::native
