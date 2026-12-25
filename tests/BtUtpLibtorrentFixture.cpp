#include "BtUtpLibtorrentFixture.hpp"

#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <stdexcept>
#include <utility>

#include <libtorrent/add_torrent_params.hpp>
#include <libtorrent/bencode.hpp>
#include <libtorrent/create_torrent.hpp>
#include <libtorrent/session.hpp>
#include <libtorrent/settings_pack.hpp>
#include <libtorrent/span.hpp>
#include <libtorrent/torrent_flags.hpp>
#include <libtorrent/torrent_handle.hpp>
#include <libtorrent/torrent_info.hpp>

namespace aria2_next::test_utp
{
    namespace fs = std::filesystem;

    namespace
    {
        auto makeSettings(bool enable_tcp, bool enable_utp) -> lt::settings_pack
        {
            lt::settings_pack sp;
            sp.set_str(lt::settings_pack::listen_interfaces, "127.0.0.1:0");
            sp.set_bool(lt::settings_pack::enable_dht, false);
            sp.set_bool(lt::settings_pack::enable_lsd, false);
            sp.set_bool(lt::settings_pack::enable_upnp, false);
            sp.set_bool(lt::settings_pack::enable_natpmp, false);
            sp.set_bool(lt::settings_pack::enable_incoming_tcp, enable_tcp);
            sp.set_bool(lt::settings_pack::enable_outgoing_tcp, enable_tcp);
            sp.set_bool(lt::settings_pack::enable_incoming_utp, enable_utp);
            sp.set_bool(lt::settings_pack::enable_outgoing_utp, enable_utp);
            sp.set_bool(lt::settings_pack::allow_multiple_connections_per_ip, true);
            sp.set_int(lt::settings_pack::in_enc_policy, lt::settings_pack::pe_disabled);
            sp.set_int(lt::settings_pack::out_enc_policy, lt::settings_pack::pe_disabled);
            sp.set_int(lt::settings_pack::mixed_mode_algorithm, lt::settings_pack::prefer_tcp);
            sp.set_int(lt::settings_pack::alert_mask, 0);
            return sp;
        }

        auto parseTorrentInfo(const TorrentFixtureData& fixture)
            -> std::shared_ptr<lt::torrent_info>
        {
            return std::make_shared<lt::torrent_info>(
                lt::span<const char>(
                    reinterpret_cast<const char*>(fixture.bencoded_torrent_.data()),
                    static_cast<std::ptrdiff_t>(fixture.bencoded_torrent_.size())),
                lt::from_span);
        }
    } // namespace

    struct LtPeerNode::Impl
    {
            lt::session session_;
            lt::torrent_handle handle_;

            Impl(bool enable_tcp, bool enable_utp) : session_(makeSettings(enable_tcp, enable_utp))
            {
            }
    };

    LtPeerNode::LtPeerNode(bool enable_tcp, bool enable_utp)
        : impl_(std::make_unique<Impl>(enable_tcp, enable_utp))
    {
    }

    LtPeerNode::~LtPeerNode() = default;

    auto LtPeerNode::listenPort() const noexcept -> std::uint16_t
    {
        return static_cast<std::uint16_t>(impl_->session_.listen_port());
    }

    auto LtPeerNode::addSeed(const TorrentFixtureData& fixture, const std::string& save_dir) -> void
    {
        lt::add_torrent_params atp;
        atp.ti = parseTorrentInfo(fixture);
        atp.save_path = save_dir;
        atp.flags |= lt::torrent_flags::seed_mode;
        atp.flags &= ~lt::torrent_flags::paused;
        atp.flags &= ~lt::torrent_flags::auto_managed;
        impl_->handle_ = impl_->session_.add_torrent(std::move(atp));
    }

    auto LtPeerNode::addDownloader(const TorrentFixtureData& fixture, const std::string& save_dir)
        -> void
    {
        lt::add_torrent_params atp;
        atp.ti = parseTorrentInfo(fixture);
        atp.save_path = save_dir;
        atp.flags &= ~lt::torrent_flags::paused;
        atp.flags &= ~lt::torrent_flags::auto_managed;
        impl_->handle_ = impl_->session_.add_torrent(std::move(atp));
    }

    auto LtPeerNode::connectPeer(std::uint16_t port) -> void
    {
        if (impl_->handle_.is_valid())
        {
            impl_->handle_.connect_peer(lt::tcp::endpoint(lt::address_v4::loopback(), port));
        }
    }

    auto LtPeerNode::isSeed() const -> bool
    {
        return impl_->handle_.is_valid() && impl_->handle_.status().is_seeding;
    }

    auto createTorrentFixture(const std::string& seed_dir, std::size_t size, std::uint32_t seed)
        -> TorrentFixtureData
    {
        TorrentFixtureData fixture;
        std::mt19937 rng(seed);
        fixture.payload_.resize(size);
        for (std::size_t i = 0U; i < size; ++i)
        {
            fixture.payload_[i] = static_cast<std::byte>((rng() ^ (i * 97U)) & 0xFFU);
        }

        const fs::path root(seed_dir);
        fs::create_directories(root);
        const fs::path file_path = root / fixture.file_name_;
        {
            std::ofstream out(file_path, std::ios::binary | std::ios::trunc);
            if (!out.is_open())
            {
                throw std::runtime_error("Failed to create seed fixture file");
            }
            out.write(reinterpret_cast<const char*>(fixture.payload_.data()),
                      static_cast<std::streamsize>(fixture.payload_.size()));
        }

        lt::file_storage files;
        lt::add_files(files, file_path.string());
        lt::create_torrent creator(files, 16384);
        lt::error_code ec;
        lt::set_piece_hashes(creator, seed_dir, ec);
        if (ec)
        {
            throw std::runtime_error("set_piece_hashes failed: " + ec.message());
        }

        std::vector<char> encoded;
        lt::bencode(std::back_inserter(encoded), creator.generate());
        fixture.bencoded_torrent_.resize(encoded.size());
        std::memcpy(fixture.bencoded_torrent_.data(), encoded.data(), encoded.size());

        lt::torrent_info ti(
            lt::span<const char>(encoded.data(), static_cast<std::ptrdiff_t>(encoded.size())),
            lt::from_span);

        const auto v1_hash = ti.info_hashes().v1;
        std::memcpy(fixture.info_hash_.data(), v1_hash.data(), fixture.info_hash_.size());
        fixture.length_ = static_cast<std::uint64_t>(ti.total_size());
        fixture.piece_size_ = static_cast<std::uint32_t>(ti.piece_length());
        fixture.piece_hashes_.reserve(static_cast<std::size_t>(ti.num_pieces()));
        for (int i = 0; i < ti.num_pieces(); ++i)
        {
            std::array<std::byte, 20> h{};
            const auto digest = ti.hash_for_piece(lt::piece_index_t{i});
            std::memcpy(h.data(), digest.data(), h.size());
            fixture.piece_hashes_.push_back(h);
        }
        return fixture;
    }
} // namespace aria2_next::test_utp
