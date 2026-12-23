#include "protocol/bt/native/DhtRoutingFile.hpp"

#include "protocol/bt/native/DhtRoutingTable.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <random>
#include <stdexcept>
#include <string>
#include <system_error>

#include <boost/endian/conversion.hpp>
#include <boost/scope/scope_exit.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace fs = std::filesystem;
        namespace ip = boost::asio::ip;
        namespace endian = boost::endian;
        using Udp = ip::udp;
        // aria2 v2 and v3 both use 56-byte records. Only the timestamp width changed.
        using Record = std::array<unsigned char, 56>;
        constexpr std::array<unsigned char, 7> magic{0xa1, 0xa2, 2, 0, 0, 0, 0};
        constexpr std::size_t maxNodes = 161 * DhtRoutingTable::k;
        void check(bool ok)
        {
            if (!ok)
                throw std::runtime_error("Invalid DHT routing file");
        }
    } // namespace

    auto DhtRoutingFile::read(const fs::path& path, Udp family) -> std::optional<DhtRoutingFile>
    {
        const auto status = fs::symlink_status(path);
        if (!fs::exists(status))
            return std::nullopt;
        check(fs::is_regular_file(status));
        std::ifstream in(path, std::ios::binary);
        Record row{};
        const auto next = [&]
        { check(bool(in.read(reinterpret_cast<char*>(row.data()), row.size()))); };
        next();
        check(std::equal(magic.begin(), magic.end(), row.begin()) && (row[7] == 2 || row[7] == 3));
        const auto count = endian::load_big_u32(row.data() + 48);
        check(count <= maxNodes);
        DhtRoutingFile data;
        std::memcpy(data.id_.data(), row.data() + 24, data.id_.size());
        data.nodes_.reserve(count);
        for (std::uint32_t i = 0; i < count; ++i)
        {
            next();
            const auto size = row.front();
            check(size == (family == Udp::v4() ? 6 : 18));
            ip::address address;
            if (size == 6)
                address = ip::address_v4(endian::load_big_u32(row.data() + 8));
            else
            {
                ip::address_v6::bytes_type bytes;
                std::memcpy(bytes.data(), row.data() + 8, bytes.size());
                address = ip::address_v6(bytes);
            }
            const auto port = endian::load_big_u16(row.data() + 8 + size - 2);
            check(port && validDhtAddress(address));
            DhtNode node{
                {},
                {address, port}
            };
            std::memcpy(node.id_.data(), row.data() + 32, node.id_.size());
            data.nodes_.push_back(node);
        }
        check(in.peek() == std::char_traits<char>::eof() && in.eof() && !in.bad());
        return data;
    }

    void DhtRoutingFile::save(const fs::path& path, Udp family) const
    {
        check(nodes_.size() <= maxNodes);
        auto temp = path;
        temp += ".tmp." + std::to_string(std::random_device{}());
        std::ofstream out(temp, std::ios::binary | std::ios::noreplace);
        if (!out)
            throw std::runtime_error("Could not create temporary DHT routing file");
        boost::scope::scope_exit cleanup(
            [&]
            {
                if (out.is_open())
                    out.close();
                std::error_code ignored;
                fs::remove(temp, ignored);
            });
        Record row{};
        const auto write = [&]
        { out.write(reinterpret_cast<const char*>(row.data()), row.size()); };
        std::copy(magic.begin(), magic.end(), row.begin());
        row[7] = 3;
        const auto now = std::chrono::system_clock::now().time_since_epoch();
        endian::store_big_u64(row.data() + 8,
                              static_cast<std::uint64_t>(
                                  std::chrono::duration_cast<std::chrono::seconds>(now).count()));
        std::memcpy(row.data() + 24, id_.data(), id_.size());
        endian::store_big_u32(row.data() + 48, static_cast<std::uint32_t>(nodes_.size()));
        write();
        for (const auto& node : nodes_)
        {
            const auto& ep = node.endpoint_;
            const auto address = ep.address();
            check(ep.protocol() == family && ep.port() && validDhtAddress(address));
            row.fill(0);
            row[0] = address.is_v4() ? 6 : 18;
            if (address.is_v4())
                std::memcpy(row.data() + 8, address.to_v4().to_bytes().data(), 4);
            else
                std::memcpy(row.data() + 8, address.to_v6().to_bytes().data(), 16);
            endian::store_big_u16(row.data() + 8 + row[0] - 2, ep.port());
            std::memcpy(row.data() + 32, node.id_.data(), node.id_.size());
            write();
        }
        out.close();
        if (!out)
            throw std::runtime_error("Failed writing DHT routing file");
        // Refuse to clobber a file with a different identity, family or format.
        if (auto current = read(path, family))
            check(current->id_ == id_);
        fs::rename(temp, path);
        cleanup.set_active(false);
    }
} // namespace aria2_next::bt::native
