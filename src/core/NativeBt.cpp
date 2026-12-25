#include "core/NativeBt.hpp"
#include "core/BtCheckpoint.hpp"
#include "net/ProxyTunnel.hpp"
#include "net/SamClient.hpp"
#include "net/TlsContextFactory.hpp"
#include "net/UtpContext.hpp"
#include "protocol/bt/native/G2Scheduler.hpp"
#include "protocol/bt/native/MetadataSession.hpp"
#include "protocol/bt/native/MultiFileDisk.hpp"
#include "protocol/bt/native/PieceWindow.hpp"
#include "protocol/bt/native/SeedSession.hpp"
#include "protocol/bt/native/SeedSource.hpp"
#include "protocol/bt/native/TrackerSession.hpp"
#include "protocol/bt/native/VerifiedPieces.hpp"
#include "protocol/bt/native/WebSeed.hpp"
#include "storage/SingleFileDiskAdaptor.hpp"
#include "util/Log.hpp"
#include "util/PathUtil.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <chrono>
#include <exception>
#include <filesystem>
#include <limits>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/scope/scope_exit.hpp>

namespace aria2_next::core
{
    namespace co = boost::cobalt;
    namespace native = bt::native;
    namespace fs = std::filesystem;
    using option::OptionStore;
    using option::PrefId;
    using Clock = std::chrono::steady_clock;
    using Saved = storage::PersistedTaskState;

    namespace
    {
        auto parseNetworkOptions(const OptionStore& opts)
            -> std::optional<std::shared_ptr<const native::BtNetworkOptions>>
        {
            const bool disable_ipv6 = opts.getBool(PrefId::disable_ipv6);
            const bool anonymous_mode = opts.getBool(PrefId::bt_anonymous_mode);
            const auto external_ip = opts.getView(PrefId::bt_external_ip);
            const auto iface = opts.getView(PrefId::interface_addr);
            const auto multi_iface = opts.getView(PrefId::multiple_interface);
            const auto all_proxy = opts.getView(PrefId::all_proxy);
            const auto http_proxy = opts.getView(PrefId::http_proxy);
            const auto https_proxy = opts.getView(PrefId::https_proxy);
            const auto udp_proxy = opts.getView(PrefId::bt_udp_socks_proxy);
            const auto i2p_sam = opts.getView(PrefId::i2p_sam_proxy);
            const auto no_proxy = opts.getView(PrefId::no_proxy);
            const auto socket_recv_buffer_size = static_cast<std::size_t>(
                std::max<std::int64_t>(0, opts.getInt64(PrefId::socket_recv_buffer_size)));
            if (!disable_ipv6 && !anonymous_mode && external_ip.empty() && iface.empty() &&
                multi_iface.empty() && all_proxy.empty() && http_proxy.empty() &&
                https_proxy.empty() && udp_proxy.empty() && i2p_sam.empty() &&
                socket_recv_buffer_size == 0U)
                return std::shared_ptr<const native::BtNetworkOptions>{};

            auto net = std::make_shared<native::BtNetworkOptions>();
            net->disable_ipv6_ = disable_ipv6;
            net->anonymous_mode_ = anonymous_mode;
            net->async_dns_ = opts.getBool(PrefId::async_dns);
            net->async_dns_server_ = std::string(opts.getView(PrefId::async_dns_server));
            net->no_proxy_ = std::string(no_proxy);
            net->socket_recv_buffer_size_ = socket_recv_buffer_size;
            if (!i2p_sam.empty())
            {
                try
                {
                    static_cast<void>(net::parseSamEndpoint(i2p_sam));
                }
                catch (const std::exception&)
                {
                    return std::nullopt;
                }
                net->i2p_sam_proxy_ = std::string(i2p_sam);
            }

            if (!external_ip.empty())
            {
                boost::system::error_code ec;
                const auto parsed = boost::asio::ip::make_address(util::trim(external_ip), ec);
                if (ec || (disable_ipv6 && parsed.is_v6()))
                    return std::nullopt;
                net->external_ip_ = parsed.to_string();
            }

            auto addBind = [&](std::string_view entry) -> bool
            {
                const auto trimmed = util::trim(entry);
                if (trimmed.empty())
                    return true;
                boost::system::error_code ec;
                const auto addr = boost::asio::ip::make_address(trimmed, ec);
                if (ec)
                    return false;
                if (addr.is_v6())
                {
                    if (!disable_ipv6)
                        net->bind_v6_.push_back(addr);
                }
                else
                    net->bind_v4_.push_back(addr);
                return true;
            };
            if (!multi_iface.empty())
            {
                std::size_t pos = 0;
                while (pos <= multi_iface.size())
                {
                    const auto comma = multi_iface.find(',', pos);
                    const auto part = multi_iface.substr(pos, comma == std::string_view::npos
                                                                  ? multi_iface.size() - pos
                                                                  : comma - pos);
                    if (!addBind(part))
                        return std::nullopt;
                    if (comma == std::string_view::npos)
                        break;
                    pos = comma + 1;
                }
            }
            else if (!iface.empty() && !addBind(iface))
                return std::nullopt;

            if ((!iface.empty() || !multi_iface.empty()) && net->bind_v4_.empty() &&
                net->bind_v6_.empty())
                return std::nullopt;

            try
            {
                auto resolveProxy = [&](PrefId url_pref, PrefId user_pref,
                                        PrefId pass_pref) -> net::ProxyConfig
                {
                    if (const auto url = opts.getView(url_pref); !url.empty())
                        return net::parseProxyUrl(url, opts.getView(user_pref),
                                                  opts.getView(pass_pref));
                    if (!all_proxy.empty())
                        return net::parseProxyUrl(all_proxy, opts.getView(PrefId::all_proxy_user),
                                                  opts.getView(PrefId::all_proxy_passwd));
                    return {};
                };
                net->http_proxy_ = resolveProxy(PrefId::http_proxy, PrefId::http_proxy_user,
                                                PrefId::http_proxy_passwd);
                net->https_proxy_ = resolveProxy(PrefId::https_proxy, PrefId::https_proxy_user,
                                                 PrefId::https_proxy_passwd);
                if (!all_proxy.empty())
                {
                    net->peer_proxy_ =
                        net::parseProxyUrl(all_proxy, opts.getView(PrefId::all_proxy_user),
                                           opts.getView(PrefId::all_proxy_passwd));
                }
                if (!udp_proxy.empty())
                {
                    net->udp_socks_proxy_ =
                        net::parseProxyUrl(udp_proxy, opts.getView(PrefId::bt_udp_socks_proxy_user),
                                           opts.getView(PrefId::bt_udp_socks_proxy_passwd));
                    if (net->udp_socks_proxy_.kind_ != net::ProxyKind::socks5 &&
                        net->udp_socks_proxy_.kind_ != net::ProxyKind::socks5h)
                        return std::nullopt;
                }
            }
            catch (const std::exception&)
            {
                return std::nullopt;
            }
            return net;
        }
    } // namespace

    SeedPolicy::SeedPolicy(const OptionStore& opts)
        : limit_(opts.isBlank(PrefId::seed_time) ? -1.0 : opts.getDouble(PrefId::seed_time) * 60),
          ratio_(opts.getDouble(PrefId::seed_ratio)),
          seed_local_(opts.getBool(PrefId::bt_hash_check_seed) &&
                      !opts.getBool(PrefId::hash_check_only))
    {
    }

    auto SeedPolicy::reached(const bt::Task& task) const -> bool
    {
        const auto& st = task.status_;
        return (task.local_completion_ && !seed_local_) ||
               (limit_ >= 0 &&
                std::chrono::duration<double>(task.seedDuration()).count() >= limit_) ||
               (ratio_ > 0 && st.uploaded_ >= ratio_ * st.completed_);
    }

    auto SeedPolicy::deadline(const bt::Task& task) const -> Clock::time_point
    {
        if (limit_ < 0)
            return Clock::time_point::max();
        const auto left = limit_ - std::chrono::duration<double>(task.seedDuration()).count();
        // Wake at least once per day for very large, user-supplied limits.
        return Clock::now() + std::chrono::ceil<std::chrono::milliseconds>(
                                  std::chrono::duration<double>(std::clamp(left, 0.0, 86400.0)));
    }

    auto openNativePort(const OptionStore& opts, NativeResources& shared, bool legacy) -> bool
    {
        const bool required = SeedPolicy(opts).limit_ != 0;
        const auto ports = util::parseIntSegments(opts.getView(PrefId::listen_port), {1, 65535});
        auto [first, last] = ports->front();
        if (legacy && ports->size() == 1 && first == last)
        {
            if (!required)
                return false;
            throw bt::Error(ExitCode::network_problem, "BT listen port reserved by libtorrent");
        }
        native::SeedOptions config;
        config.port_ranges_.reserve(ports->size());
        for (const auto& [lo, hi] : *ports)
            config.port_ranges_.emplace_back(static_cast<std::uint16_t>(lo),
                                             static_cast<std::uint16_t>(hi));
        config.port_ = config.port_ranges_.front().first;
        config.last_port_ = config.port_ranges_.front().second;
        config.address_ = boost::asio::ip::address_v4::any();
        config.address6_ = boost::asio::ip::address_v6::any();
        config.ipv6_ = !opts.getBool(PrefId::disable_ipv6);
        if (const auto net = parseNetworkOptions(opts); net && *net)
        {
            if (!(*net)->bind_v4_.empty())
                config.address_ = (*net)->bind_v4_.front().to_v4();
            if (!(*net)->bind_v6_.empty())
                config.address6_ = (*net)->bind_v6_.front().to_v6();
        }
        config.peer_timeout_ =
            std::chrono::seconds(std::min<std::int64_t>(10, opts.getInt64(PrefId::bt_timeout)));
        try
        {
            shared.listener_.open(config, required);
        }
        catch (const std::exception& e)
        {
            if (!required)
                return false;
            throw bt::Error(ExitCode::network_problem,
                            std::string("Native BT listen: ") + e.what());
        }
        return true;
    }

    void checkDiscoveryPolicy(const OptionStore& opts, const OptionStore& global)
    {
        if (opts.getView(PrefId::bt_lpd_interface) != global.getView(PrefId::bt_lpd_interface))
            throw bt::Error(ExitCode::option_error, "LPD interface must match the shared session");
        for (auto key : {PrefId::enable_dht, PrefId::enable_dht6, PrefId::dht_entry_point,
                         PrefId::dht_entry_point6, PrefId::dht_file_path, PrefId::dht_file_path6,
                         PrefId::dht_listen_addr, PrefId::dht_listen_addr6, PrefId::dht_listen_port,
                         PrefId::dht_message_timeout})
            if (opts.getView(key) != global.getView(key))
                throw bt::Error(ExitCode::option_error,
                                "DHT settings must match the shared session");
    }

    void checkDiscoveryBinding(const bt::Task& task, const OptionStore& opts)
    {
        if (!task.native_ && !opts.isBlank(PrefId::bt_lpd_interface))
            throw bt::Error(ExitCode::option_error, "LPD interface requires the native backend");
        if (!task.native_ && !opts.isBlank(PrefId::dht_listen_addr6))
            throw bt::Error(ExitCode::option_error, "DHT bind address requires the native backend");
    }

    static auto useNativeDht(const bt::Status& st, const OptionStore& opts) -> bool
    {
        if (opts.getBool(PrefId::bt_anonymous_mode))
            return false;
        return !st.private_ &&
               (opts.getBool(PrefId::enable_dht) ||
                (!opts.getBool(PrefId::disable_ipv6) && opts.getBool(PrefId::enable_dht6)));
    }

    static auto useNativeLpd(const bt::Status& st, const OptionStore& opts) -> bool
    {
        if (opts.getBool(PrefId::bt_anonymous_mode))
            return false;
        return !st.metadata_ && !st.private_ && opts.getBool(PrefId::bt_enable_lpd);
    }

    auto nativePolicy(const OptionStore& opts, const bt::Task& task) -> bool
    {
        const auto& st = task.status_;
        if (task.pending_content_layers_ &&
            (st.total_ <= 0 ||
             st.piece_length_ > static_cast<int>(native::V1Payload::max_piece_size) ||
             st.pieces_ > static_cast<int>(native::V1Payload::max_pieces) ||
             task.torrent_.size() > native::V1Payload::max_torrent_bytes ||
             (st.trackers_.empty() && !useNativeDht(st, opts))))
            return false;
        const bool discovery = !st.trackers_.empty() || !task.explicit_peers_.empty() ||
                               useNativeDht(st, opts) || useNativeLpd(st, opts);
        const bool v2Parent = task.repair_layers_ || (st.metadata_ && !st.hash_v2_.empty());
        const bool check_only = opts.getBool(PrefId::hash_check_only);
        // ws= is a content source, never a source of info or hash proofs.
        // Content tasks without any discovery source can still accept incoming peers
        // once listen_port is validated below.
        if (!check_only && (v2Parent ? (st.trackers_.empty() && task.explicit_peers_.empty() &&
                                        !useNativeDht(st, opts))
                                     : (task.has_web_seeds_ && task.native_web_seeds_.empty() &&
                                        task.native_http_seeds_.empty())))
            return false;
        if (opts.getView(PrefId::bt_backend) != "native" ||
            (!st.metadata_ && !v2Parent && opts.getBool(PrefId::bt_metadata_only)))
            return false;
        if (!discovery && !task.has_web_seeds_ && !check_only && st.metadata_)
            return false;
        if (!parseNetworkOptions(opts))
            return false;
        auto ports = util::parseIntSegments(opts.getView(PrefId::listen_port), {1, 65535});
        return ports && !ports->empty();
    }

    // The metadata parent may have left the shared libtorrent session
    // listening on the only configured port. Downloads alone need no listener.
    auto magnetPortConflict(const bt::Task& task, const OptionStore& opts, bool legacy) -> bool
    {
        if (!legacy || task.status_.metadata_ || !task.location_.starts_with("magnet:") ||
            SeedPolicy(opts).limit_ == 0 || opts.getBool(PrefId::hash_check_only))
            return false;
        const auto ports = util::parseIntSegments(opts.getView(PrefId::listen_port), {1, 65535});
        return ports && ports->size() == 1 && ports->front().first == ports->front().second;
    }

    void prepareNative(bt::Task& task, const OptionStore& opts)
    {
        const auto& st = task.status_;
        if (!nativePolicy(opts, task) || task.cached_metadata_ ||
            (!st.metadata_ && st.files_.empty()))
            return;
        try
        {
            // Use the transfer's URL parser and geometry limits before committing
            // to an output owner. Runtime failures never switch the writer.
            std::vector<std::size_t> skipped;
            for (const auto& url : task.native_web_seeds_)
            {
                const auto& paths = task.native_web_paths_;
                native::WebSeed web(url, st.multi_);
                static_cast<void>(web.target(paths.empty() ? st.name_ : paths.front()));
            }
            if (!st.trackers_.empty())
                skipped = native::TrackerSession::validate(st.trackers_);
            if (st.metadata_ || task.repair_layers_ || task.pending_content_layers_)
                bt::prepareMetadata(task);
            else
                task.native_file_ =
                    std::make_shared<const native::V1Payload>(bt::nativePayload(task));
            task.skipped_trackers_ = std::move(skipped);
            task.native_ = true;
        }
        catch (const native::ProtocolError&)
        {
            // Supported by libtorrent, outside the native subset.
        }
    }

    namespace
    {
        // Certificate stores load on demand on the blocking pool. The context
        // must outlive every registration, including a potential seed handoff.
        auto trackerTlsOptions(const OptionStore& opts) -> net::TlsContextOptions
        {
            net::TlsContextOptions tls_opts;
            tls_opts.check_certificate_ = opts.getBool(PrefId::check_certificate);
            tls_opts.min_tls_version_ = std::string(opts.getView(PrefId::min_tls_version));
            tls_opts.ca_certificate_path_ = std::string(opts.getView(PrefId::ca_certificate));
            return tls_opts;
        }

        auto priorityPieces(const bt::Task& task, const OptionStore& opts)
            -> std::vector<std::uint32_t>
        {
            const auto spec = opts.getView(PrefId::bt_prioritize_piece);
            if (spec.empty() || !task.native_file_ || !task.native_file_->piece_size_)
                return {};
            constexpr std::uint64_t default_size = 1024ULL * 1024ULL;
            std::uint64_t head = 0, tail = 0;
            std::size_t cursor = 0;
            while (cursor <= spec.size())
            {
                const auto comma = spec.find(',', cursor);
                const auto part = util::trim(spec.substr(cursor, comma == std::string_view::npos
                                                                     ? spec.size() - cursor
                                                                     : comma - cursor));
                if (!part.empty())
                {
                    const auto eq = part.find('=');
                    const auto key = eq == std::string_view::npos ? part : part.substr(0, eq);
                    std::uint64_t size = default_size;
                    if (eq != std::string_view::npos)
                    {
                        if (auto parsed = util::parseUnitNumber(part.substr(eq + 1));
                            parsed && *parsed >= 0)
                            size = static_cast<std::uint64_t>(*parsed);
                    }
                    if (key == "head")
                        head = size;
                    else if (key == "tail")
                        tail = size;
                }
                if (comma == std::string_view::npos)
                    break;
                cursor = comma + 1;
            }
            if (!head && !tail)
                return {};
            const auto& st = task.status_;
            const auto pl = static_cast<std::uint64_t>(task.native_file_->piece_size_);
            const auto offsets = task.native_file_->offsets();
            const auto piece_count = static_cast<std::uint32_t>(task.native_file_->pieceCount());
            std::vector<std::uint32_t> result;
            std::uint64_t running = 0;
            const auto addRange = [&](std::uint64_t begin, std::uint64_t end)
            {
                if (begin >= end)
                    return;
                const auto first = static_cast<std::uint32_t>(begin / pl);
                const auto last =
                    std::min(piece_count - 1, static_cast<std::uint32_t>((end - 1) / pl));
                for (auto p = first; p <= last; ++p)
                    result.push_back(p);
            };
            for (std::size_t i = 0; i < st.files_.size(); ++i)
            {
                const auto& file = st.files_[i];
                const auto length = static_cast<std::uint64_t>(file.length_);
                const auto begin = offsets.empty() ? running : offsets[i];
                running = begin + length;
                if (!file.selected_ || !length)
                    continue;
                const auto end = begin + length;
                if (head)
                    addRange(begin, std::min(end, begin + std::min(head, length)));
                if (tail && !opts.getBool(PrefId::bt_sequential_download))
                    addRange(end - std::min(tail, length), end);
            }
            std::ranges::sort(result);
            const auto unique = std::ranges::unique(result);
            result.erase(unique.begin(), unique.end());
            return result;
        }

        auto swarmOptions(const bt::Task& task, const OptionStore& opts, net::ClientTlsContext& tls)
            -> native::SwarmOptions
        {
            native::SwarmOptions swarm;
            swarm.tracker_tls_ = {&tls, opts.getBool(PrefId::check_certificate),
                                  static_cast<std::size_t>(std::max<std::int64_t>(
                                      0, opts.getInt64(PrefId::tls_split_client_hello))),
                                  util::iequalsAscii(opts.getView(PrefId::tls_split_mode), "tcp")
                                      ? net::TlsSplitMode::tcp
                                      : net::TlsSplitMode::record,
                                  *parseNetworkOptions(opts)};
            swarm.crypto_ = {
                opts.getBool(PrefId::bt_require_crypto),
                opts.getBool(PrefId::bt_force_encryption),
                opts.getView(PrefId::bt_min_crypto_level) == "arc4",
            };
            swarm.enable_peer_priority_ = opts.getBool(PrefId::bt_enable_peer_priority);
            swarm.enable_smart_ban_ = opts.getBool(PrefId::bt_enable_smart_ban);
            swarm.enable_fast_ext_ = opts.getBool(PrefId::bt_enable_fast_ext);
            swarm.enable_tit_for_tat_ = opts.getBool(PrefId::bt_enable_tit_for_tat);
            swarm.sequential_ = opts.getBool(PrefId::bt_sequential_download);
            swarm.enable_endgame_ = opts.getBool(PrefId::bt_enable_endgame);
            swarm.enable_donthave_ = !task.status_.metadata_;
            swarm.rarest_first_ = !swarm.sequential_ && !task.status_.metadata_;
            if (!task.status_.metadata_ && task.native_file_ && !task.status_.files_.empty())
            {
                const auto prio_spec = opts.getView(PrefId::bt_file_priority);
                if (!prio_spec.empty())
                {
                    try
                    {
                        const auto file_prios =
                            native::parseFilePriorities(prio_spec, task.status_.files_.size());
                        const auto piece_count = task.native_file_->pieceCount();
                        const auto piece_size = static_cast<std::uint64_t>(
                            std::max<std::uint32_t>(1U, task.native_file_->piece_size_));
                        swarm.piece_priorities_.assign(piece_count, 0U);
                        std::uint64_t offset = 0;
                        for (std::size_t i = 0; i < task.status_.files_.size(); ++i)
                        {
                            const auto len = static_cast<std::uint64_t>(
                                std::max<std::int64_t>(0, task.status_.files_[i].length_));
                            if (len > 0)
                            {
                                const auto first = static_cast<std::size_t>(offset / piece_size);
                                const auto last = std::min(
                                    piece_count - 1,
                                    static_cast<std::size_t>((offset + len - 1) / piece_size));
                                for (std::size_t p = first; p <= last; ++p)
                                    swarm.piece_priorities_[p] =
                                        std::max(swarm.piece_priorities_[p], file_prios[i]);
                            }
                            offset += len;
                        }
                    }
                    catch (const std::exception& ex)
                    {
                        A2_LOG_WARN("Ignoring invalid bt-file-priority: {}", ex.what());
                        swarm.piece_priorities_.clear();
                    }
                }
            }
            swarm.anonymous_mode_ = opts.getBool(PrefId::bt_anonymous_mode);
            const bool peer_proxied =
                swarm.tracker_tls_.network_ &&
                swarm.tracker_tls_.network_->peer_proxy_.kind_ != net::ProxyKind::none;
            swarm.enable_holepunch_ = opts.getBool(PrefId::bt_enable_holepunch) &&
                                      !task.status_.private_ && !swarm.anonymous_mode_ &&
                                      !peer_proxied;
            if (!task.native_web_seeds_.empty())
            {
                swarm.web_seeds_ = task.native_web_seeds_;
                // An aligned v2 single file can have a second, virtual slot.
                // Its tree leaf, not the display name or --index-out, names the URL.
                const auto& paths = task.native_web_paths_;
                swarm.web_name_ = paths.empty() ? task.status_.name_ : paths.front();
                if (task.status_.multi_)
                    swarm.web_paths_ = paths;
            }
            if (!task.native_http_seeds_.empty())
                swarm.http_seeds_ = task.native_http_seeds_;
            const auto& skipped = task.skipped_trackers_;
            if (!skipped.empty())
                A2_LOG_WARN("Native BT skipped {} WebSocket tracker(s)", skipped.size());
            swarm.trackers_.reserve(task.status_.trackers_.size() - skipped.size());
            auto next = skipped.begin();
            for (std::size_t i = 0; i < task.status_.trackers_.size(); ++i)
            {
                if (next != skipped.end() && *next == i)
                {
                    ++next;
                    continue;
                }
                swarm.trackers_.push_back({task.status_.trackers_[i], task.tracker_tiers_[i]});
            }
            const auto prefix = opts.getView(PrefId::peer_id_prefix);
            if (prefix.size() > swarm.peer_id_.size())
                A2_LOG_WARN("peer-id-prefix exceeds 20 bytes; truncating to BEP 20 limit");
            auto id = std::string(prefix) + generateGid() + generateGid();
            std::ranges::copy(std::as_bytes(std::span(id)).first(swarm.peer_id_.size()),
                              swarm.peer_id_.begin());
            auto ports = util::parseIntSegments(opts.getView(PrefId::listen_port), {1, 65535});
            swarm.announce_port_ =
                swarm.anonymous_mode_ ? 0U : static_cast<std::uint16_t>(ports->front().first);
            swarm.tracker_timeout_ =
                std::chrono::seconds(std::min(opts.getInt64(PrefId::bt_tracker_timeout),
                                              opts.getInt64(PrefId::bt_tracker_connect_timeout)));
            swarm.tracker_interval_ = std::chrono::seconds(
                std::max<std::int64_t>(0, opts.getInt64(PrefId::bt_tracker_interval)));
            swarm.keep_alive_interval_ = std::chrono::seconds(
                std::max<std::int64_t>(1, opts.getInt64(PrefId::bt_keep_alive_interval)));
            swarm.request_peer_speed_limit_ = static_cast<std::uint64_t>(
                std::max<std::int64_t>(0, opts.getInt64(PrefId::bt_request_peer_speed_limit)));
            swarm.peer_agent_ = swarm.anonymous_mode_
                                    ? std::string{}
                                    : std::string(opts.getView(PrefId::peer_agent));
            swarm.peer_timeout_ = std::chrono::seconds(std::min(
                opts.getInt64(PrefId::bt_timeout), opts.getInt64(PrefId::bt_request_timeout)));
            const auto peers = opts.getInt64(PrefId::bt_max_peers);
            swarm.max_peers_ = static_cast<std::uint32_t>(
                peers ? std::min<std::int64_t>(native::G2Scheduler::max_peers, peers)
                      : native::G2Scheduler::max_peers);
            swarm.task_rate_ = opts.getInt64(PrefId::max_download_limit);
            const auto i2p_sam = opts.getView(PrefId::i2p_sam_proxy);
            for (const auto& [host, port] : task.explicit_peers_)
            {
                if (!i2p_sam.empty() && (net::isI2pHost(host) || host.size() >= 512U))
                {
                    swarm.i2p_peers_.push_back(host);
                    continue;
                }
                if (!port)
                    continue;
                boost::system::error_code ec;
                const auto addr = boost::asio::ip::make_address(host, ec);
                if (ec || (addr.is_v6() && swarm.tracker_tls_.network_->disable_ipv6_))
                    continue;
                swarm.initial_peers_.emplace_back(addr, port);
            }
            return swarm;
        }

        auto ensureSharedSam(NativeResources& shared, const option::OptionStore& opts)
            -> net::SamClient*
        {
            const auto spec = opts.getView(PrefId::i2p_sam_proxy);
            if (spec.empty())
                return nullptr;
            if (!shared.sam_ || shared.sam_endpoint_ != spec)
            {
                if (shared.sam_)
                    shared.sam_->close();
                shared.sam_ = std::make_unique<net::SamClient>(net::parseSamEndpoint(spec));
                shared.sam_endpoint_.assign(spec);
            }
            return shared.sam_.get();
        }

        auto ensureIpFilter(NativeResources& shared, const option::OptionStore& opts)
            -> const native::IpFilter*
        {
            const auto spec = opts.getView(PrefId::bt_ip_filter);
            if (shared.ip_filter_spec_ != spec)
            {
                shared.ip_filter_.clear();
                shared.ip_filter_spec_.assign(spec);
                if (!spec.empty())
                {
                    try
                    {
                        shared.ip_filter_.addSpec(spec);
                    }
                    catch (const std::exception& ex)
                    {
                        A2_LOG_WARN("Ignoring invalid bt-ip-filter: {}", ex.what());
                        shared.ip_filter_.clear();
                    }
                }
            }
            const auto* ptr = shared.ip_filter_.empty() ? nullptr : &shared.ip_filter_;
            shared.listener_.setIpFilter(ptr);
            return ptr;
        }

        auto peerId(const native::PeerId& id) -> std::string
        {
            constexpr char hex[] = "0123456789abcdef";
            std::string text;
            text.reserve(40);
            for (auto byte : id)
            {
                const auto value = std::to_integer<unsigned>(byte);
                text.push_back(hex[value >> 4]);
                text.push_back(hex[value & 15]);
            }
            return text;
        }
    } // namespace

    NativePeerStats::NativePeerStats(bt::Status& status, std::size_t max_peers)
        : slots_(max_peers), status_(status), since_(Clock::now()), uploaded_(status.uploaded_)
    {
        status_.peers_.clear();
        status_.connections_ = status_.seeds_ = 0;
    }

    void NativePeerStats::change(std::uint8_t index, const native::SwarmPeer* peer, Time now)
    {
        auto& slot = slots_.at(index);
        auto& peers = status_.peers_;
        // Only connected slots appear in the snapshot, in slot order. A detach
        // must not rebuild strings or reset a surviving neighbour's last rate.
        auto entry = peers.begin();
        for (std::size_t i = 0; i < index; ++i)
            if (slots_[i].peer_)
                ++entry;

        if (!peer)
        {
            if (!slot.peer_)
                return;
            peers.erase(entry);
            slot = {};
        }
        else if (slot.peer_ == peer)
        {
            entry->seeder_ = peer->seed_;
            entry->peer_choking_ = peer->choked_;
            entry->am_choking_ = peer->am_choking_;
        }
        else
        {
            bt::Peer snapshot{
                peer->address_,    peerId(peer->id_), peer->port_,    0, 0, peer->seed_,
                peer->am_choking_, peer->choked_,     peer->incoming_};
            if (slot.peer_)
                *entry = std::move(snapshot);
            else
                peers.insert(entry, std::move(snapshot));
            slot = {peer, now, peer->received_, peer->uploaded_};
        }
        status_.connections_ = static_cast<int>(peers.size());
        status_.seeds_ = static_cast<int>(std::ranges::count(peers, true, &bt::Peer::seeder_));
    }

    void NativePeerStats::sample(Time now)
    {
        if (now > since_)
        {
            const auto bytes = status_.uploaded_ - uploaded_;
            const auto seconds = std::chrono::duration<double>(now - since_).count();
            status_.upload_speed_ = static_cast<int>(std::min<double>(
                std::numeric_limits<int>::max(), static_cast<double>(bytes) / seconds));
            uploaded_ = status_.uploaded_;
            since_ = now;
        }
        auto entry = status_.peers_.begin();
        for (auto& slot : slots_)
        {
            if (!slot.peer_)
                continue;
            if (now > slot.since_)
            {
                const auto bytes = slot.peer_->received_;
                const auto seconds = std::chrono::duration<double>(now - slot.since_).count();
                const auto rate = static_cast<double>(bytes - slot.previous_) / seconds;
                constexpr auto maximum = std::numeric_limits<std::int64_t>::max();
                entry->down_ = rate >= static_cast<double>(maximum)
                                   ? maximum
                                   : static_cast<std::int64_t>(rate);
                const auto sent = slot.peer_->uploaded_;
                const auto up = static_cast<double>(sent - slot.uploaded_) / seconds;
                entry->up_ =
                    static_cast<int>(std::min<double>(std::numeric_limits<int>::max(), up));
                slot.uploaded_ = sent;
                slot.previous_ = bytes;
                slot.since_ = now;
            }
            ++entry;
        }
    }

    void NativeProgress::set(std::uint64_t bytes)
    {
        const auto next = static_cast<std::int64_t>(bytes);
        if (next == status_.completed_)
            return;
        if (next < status_.completed_)
        {
            // Rechecking a saved or interrupted download may move the prefix back.
            for (auto& file : status_.files_)
                file.completed_ = 0;
            index_ = 0;
            begin_ = 0;
        }
        status_.completed_ = next;
        while (index_ < status_.files_.size())
        {
            auto& file = status_.files_[index_];
            file.completed_ = std::min(next - begin_, file.length_);
            if (file.completed_ < file.length_)
                break;
            begin_ += file.length_;
            ++index_;
        }
    }

    void NativeProgress::addPiece(std::uint32_t index)
    {
        const auto offset = std::int64_t(index) * status_.piece_length_;
        // Torrent offsets include unselected members, status_.total_ does not.
        const auto end = offset + status_.piece_length_;
        // After scanning the old bytes, the first repair may be in an earlier file.
        if (offset < begin_)
        {
            index_ = 0;
            begin_ = 0;
        }
        while (begin_ < end && index_ < status_.files_.size())
        {
            auto& file = status_.files_[index_];
            const auto start =
                offsets_.empty() ? begin_ : static_cast<std::int64_t>(offsets_[index_]);
            if (start >= end)
                break;
            const auto next = start + file.length_;
            if (file.selected_ && next > offset)
            {
                const auto n = std::min(next, end) - std::max(start, offset);
                file.completed_ += n;
                status_.completed_ += n;
            }
            if (next > end)
                break;
            begin_ = next;
            ++index_;
        }
    }

    void NativeProgress::restore(const native::VerifiedPieces& verified)
    {
        set(0);
        // A wire prefix may include gaps absent from the visible file list.
        const auto prefix = offsets_.empty() ? verified.prefixBytes() : 0;
        set(prefix);
        if (prefix == verified.completedBytes())
            return;
        for (auto i = static_cast<std::uint32_t>(prefix / status_.piece_length_);
             i < verified.count(); ++i)
            if (verified.completed(i))
                addPiece(i);
    }

    auto runNativeMetadata(DownloadItem& item, const OptionStore& opts, NativeResources& shared,
                           BlockingPool& pool, storage::ResumeDatabase& db,
                           const std::atomic<bool>& stop) -> co::task<void>
    {
        auto& task = *item.request_.torrent_;
        auto cancelled = [&] { return item.pending_.has_value() || stop.load(); };
        const bool content = task.pending_content_layers_;
        if (content || task.planned_ || task.status_.restored_)
            co_await db.asyncMarkActive(task.db_id_);
        else
        {
            task.planned_ = true;
            co_await saveBt(task, opts, Saved::active, pool, db);
        }
        if (cancelled())
        {
            item.result_.exit_code_ = ExitCode::in_progress;
            co_return;
        }
        A2_LOG_INFO("[{}] BT backend native ({})", item.gid_,
                    content ? "piece layers" : "magnet metadata");
        net::ClientTlsContext tls(pool, trackerTlsOptions(opts));
        shared.listener_.uploads_.max_global_unchoked_ = static_cast<std::size_t>(
            std::max<std::int64_t>(0, opts.getInt64(PrefId::bt_max_global_unchoked)));
        auto swarm = swarmOptions(task, opts, tls);
        swarm.sam_ = ensureSharedSam(shared, opts);
        swarm.ip_filter_ = ensureIpFilter(shared, opts);
        swarm.shared_rate_ = &shared.shared_rate_;
        std::optional<net::UtpContext> local_utp;
        if (!swarm.anonymous_mode_)
        {
            if (auto* shared_utp = shared.listener_.utpContext())
            {
                swarm.utp_ = shared_utp;
            }
            else if (swarm.tracker_tls_.network_ &&
                     swarm.tracker_tls_.network_->peer_proxy_.kind_ == net::ProxyKind::none)
            {
                net::UtpOptions utp_opts;
                utp_opts.enable_ipv6_ = !swarm.tracker_tls_.network_->disable_ipv6_;
                if (!swarm.tracker_tls_.network_->bind_v4_.empty())
                    utp_opts.bind_address_v4_ =
                        swarm.tracker_tls_.network_->bind_v4_.front().to_v4();
                if (!swarm.tracker_tls_.network_->bind_v6_.empty())
                    utp_opts.bind_address_v6_ =
                        swarm.tracker_tls_.network_->bind_v6_.front().to_v6();
                utp_opts.recv_buffer_size_ = swarm.tracker_tls_.network_->socket_recv_buffer_size_;
                utp_opts.max_retransmissions_ = 4U;
                try
                {
                    local_utp.emplace(std::move(utp_opts));
                    local_utp->open();
                    swarm.utp_ = &*local_utp;
                }
                catch (const boost::system::system_error&)
                {
                    local_utp.reset();
                }
            }
        }
        const auto baseline = item.runtime_.received_.load();
        swarm.progress_ = [&](std::uint64_t, std::uint64_t received)
        {
            // Only the verified, exported torrent contributes to completedLength.
            item.runtime_.received_ = baseline + received;
        };
        // A magnet has no private flag until its info dictionary has been verified.
        // The parent only looks up peers. The child applies the actual privacy policy.
        auto* dht = useNativeDht(task.status_, opts) ? &shared.dht_ : nullptr;
        if (dht)
            dht->start(pool, opts);
        native::V2Transfer transfer;
        if (!task.status_.hash_v2_.empty())
        {
            native::V2Identity identity{task.native_v2_hash_, {}};
            if (task.hybrid_metadata_)
                identity.v1_ = task.native_hash_;
            transfer.metadata_.emplace(identity, task.torrent_, content);
        }
        native::MetadataSession session(shared.budget_, pool, task.native_hash_, swarm, transfer);
        std::exception_ptr failure;
        {
            task.wake_ = [&] { session.cancel(); };
            const boost::scope::scope_exit reset([&] { task.wake_ = {}; });
            try
            {
                auto raw = co_await session.run(
                    std::chrono::seconds(opts.getInt64(PrefId::bt_stop_timeout)), dht,
                    task.dht_nodes_);
                if (content)
                {
                    std::shared_ptr<const native::V1Payload> payload;
                    co_await pool.asyncRun(
                        [&]
                        {
                            payload = std::make_shared<const native::V1Payload>(
                                bt::nativePayload(task, raw));
                        });
                    if (!cancelled())
                    {
                        task.torrent_ = std::move(raw);
                        task.native_file_ = std::move(payload);
                        task.pending_content_layers_ = false;
                    }
                }
                else
                    task.metadata_ = std::move(raw);
            }
            catch (...)
            {
                failure = std::current_exception();
            }
        }
        if (local_utp)
            co_await local_utp->shutdown();
        if (item.pending_ != TaskAction::remove &&
            (cancelled() || failure || (!content && opts.getBool(PrefId::force_save))))
            co_await saveBt(task, opts, Saved::paused, pool, db);
        if (cancelled())
            item.result_.exit_code_ = ExitCode::in_progress;
        else if (session.timedOut())
            throw bt::Error(ExitCode::time_out, content ? "Torrent piece layer download stalled"
                                                        : "Magnet metadata download stalled");
        else if (failure)
            std::rethrow_exception(failure);
    }

    auto runNative(DownloadItem& item, const OptionStore& opts, NativeResources& shared,
                   BlockingPool& pool, storage::ResumeDatabase& db, const std::atomic<bool>& stop,
                   bool resume, const NativeEvents& events) -> co::task<void>
    {
        auto& task = *item.request_.torrent_;
        auto& st = task.status_;
        auto& rt = item.runtime_;
        NativeProgress progress(st, task.native_file_->offsets());
        auto cancelled = [&] { return item.pending_.has_value() || stop.load(); };
        const auto dir = opts.getView(PrefId::dir);
        const auto root = util::pathFromUtf8(dir.empty() ? "." : dir);
        net::ClientTlsContext tls(pool, trackerTlsOptions(opts));
        shared.listener_.uploads_.max_global_unchoked_ = static_cast<std::size_t>(
            std::max<std::int64_t>(0, opts.getInt64(PrefId::bt_max_global_unchoked)));
        auto swarm = swarmOptions(task, opts, tls);
        swarm.sam_ = ensureSharedSam(shared, opts);
        swarm.ip_filter_ = ensureIpFilter(shared, opts);
        if (swarm.sam_ && events.listening_ && !shared.listener_.hasSamAcceptor())
            shared.listener_.attachSamAcceptor(*swarm.sam_);
        const SeedPolicy policy(opts);
        const bool check_only = opts.getBool(PrefId::hash_check_only);
        const bool continuing = !check_only && policy.limit_ != 0;
        native::TrackerHandoff handoff;
        native::SeedSource source(root, st.files_, *task.native_file_, pool);
        source.setCacheBudget(static_cast<std::size_t>(
            std::max<std::int64_t>(0, opts.getInt64(PrefId::bt_seed_cache_size))));
        native::SeedOptions seed;
        seed.tracker_interval_ = swarm.tracker_interval_;
        seed.keep_alive_interval_ = swarm.keep_alive_interval_;
        seed.peer_agent_ = swarm.peer_agent_;
        seed.tracker_tls_ = swarm.tracker_tls_;
        seed.crypto_ = swarm.crypto_;
        TokenBucket upload_rate(opts.getInt64(PrefId::max_upload_limit));
        seed.task_upload_ = &upload_rate;
        seed.status_ = &st;
        // The magnet parent has no authenticated privacy flag. Only a parsed
        // public content task can enable exchange, including during seeding.
        seed.pex_ = !check_only && opts.getBool(PrefId::enable_peer_exchange) && !st.metadata_ &&
                    !st.private_ && !swarm.anonymous_mode_;
        seed.holepunch_ = swarm.enable_holepunch_ && !check_only;
        seed.fast_ext_ = swarm.enable_fast_ext_ && !check_only;
        seed.tit_for_tat_ = swarm.enable_tit_for_tat_ && !check_only;
        seed.choking_algorithm_ =
            native::parseSeedChokingAlgorithm(opts.getView(PrefId::bt_seed_choking_algorithm));
        seed.anonymous_mode_ = swarm.anonymous_mode_;
        seed.super_seeding_ = !check_only && opts.getBool(PrefId::bt_super_seeding);
        if (!check_only && useNativeLpd(st, opts))
        {
            const auto device = opts.getView(PrefId::bt_lpd_interface);
            try
            {
                seed.lpd_ = co_await shared.lpd_.start(pool, device);
            }
            catch (const std::exception& e)
            {
                if (!device.empty() ||
                    (swarm.web_seeds_.empty() && st.trackers_.empty() && !useNativeDht(st, opts)))
                    throw bt::Error(ExitCode::network_problem,
                                    std::string("Native LPD: ") + e.what());
                A2_LOG_WARN("Native LPD unavailable: {}", e.what());
            }
        }
        std::optional<native::DhtAnnounce> announce;
        if (!check_only && useNativeDht(st, opts))
        {
            shared.dht_.start(pool, opts);
            announce.emplace(shared.dht_, task.dht_nodes_, *task.native_file_);
            announce->setScrapeCallback(
                [&](std::uint32_t seeders, std::uint32_t leechers)
                {
                    if (!st.scrape_seeders_.has_value())
                    {
                        st.scrape_seeders_ = seeders;
                        st.scrape_leechers_ = leechers;
                    }
                });
            seed.dht_ = &*announce;
        }
        seed.incoming_only_ = events.listening_ && swarm.trackers_.empty() &&
                              swarm.initial_peers_.empty() && !seed.dht_ && !seed.lpd_;
        // An exchanging downloader serves proofs even with zero seed time.
        if (!check_only && task.native_file_->v2_ &&
            (continuing || !swarm.trackers_.empty() || seed.dht_ || seed.lpd_))
            co_await source.prepareHashes(root, st.files_);
        native::SwarmUpload upload{source, shared.listener_, seed, events.listening_};
        swarm.upload_ = &upload;
        const bool seed_unverified = !check_only && opts.getBool(PrefId::bt_seed_unverified);
        swarm.check_only_ = check_only;
        swarm.skip_verify_ = seed_unverified;
        if (!check_only)
            swarm.priority_pieces_ = priorityPieces(task, opts);
        if (check_only || resume || seed_unverified || opts.getBool(PrefId::check_integrity))
            swarm.existing_ = &source;
        if (events.listening_ && shared.listener_.port())
        {
            swarm.announce_port_ = swarm.anonymous_mode_ ? 0U : shared.listener_.port();
            swarm.utp_ = swarm.anonymous_mode_ ? nullptr : shared.listener_.utpContext();
        }
        if (continuing)
        {
            swarm.handoff_ = &handoff;
            seed.peer_id_ = swarm.peer_id_;
            seed.max_peers_ = swarm.max_peers_;
            seed.peer_timeout_ = swarm.peer_timeout_;
            seed.tracker_timeout_ = swarm.tracker_timeout_;
            seed.goal_reached_ = [&] { return policy.reached(task); };
        }
        if (cancelled())
        {
            item.result_.exit_code_ = ExitCode::in_progress;
            co_return;
        }
        const auto baseline = rt.received_.load();
        auto last = Clock::now();
        // A queued or interrupted scan must not shorten the previous checkpoint.
        bool checking = resume;
        st.received_ = 0;
        NativePeerStats peers(st, swarm.max_peers_);
        const bool was_download = task.notified_ && !task.local_completion_;
        swarm.shared_rate_ = &shared.shared_rate_;
        swarm.ready_ =
            [&](std::shared_ptr<const native::VerifiedPieces> verified) -> co::promise<void>
        {
            if (checking)
                co_await db.asyncMarkActive(task.db_id_);
            task.verified_ = std::move(verified);
            progress.restore(*task.verified_);
            rt.bytes_ = task.verified_->completedBytes();
            checking = false;
            last = Clock::now();
        };
        swarm.piece_written_ = [&](std::uint32_t index) { progress.addPiece(index); };
        swarm.progress_ = [&](std::uint64_t written, std::uint64_t received)
        {
            rt.received_ = baseline + received;
            st.received_ = static_cast<std::int64_t>(received);
            rt.bytes_ = written;
            last = Clock::now();
        };
        swarm.peer_changed_ = [&](std::uint8_t index, const native::SwarmPeer* peer)
        { peers.change(index, peer, Clock::now()); };
        auto on_scrape = [&](const native::ScrapeResult& res)
        {
            if (!res.valid_)
                return;
            st.scrape_seeders_ = res.complete_;
            st.scrape_leechers_ = res.incomplete_;
            st.scrape_downloaded_ = res.downloaded_;
        };
        swarm.scrape_updated_ = on_scrape;
        seed.scrape_updated_ = on_scrape;
        native::SwarmDownload op(shared.budget_, pool);
        boost::asio::steady_timer event(co::this_thread::get_executor());
        struct ResetCallbacks
        {
                bt::Task& task;
                ~ResetCallbacks()
                {
                    task.sample_peers_ = {};
                    task.add_tracker_ = {};
                    task.remove_tracker_ = {};
                    task.wake_ = {};
                }
        } reset{task};
        task.sample_peers_ = [&](Clock::time_point now) { peers.sample(now); };
        task.add_tracker_ = [&](std::string_view url, int tier)
        { return op.addTracker(url, tier); };
        task.remove_tracker_ = [&](std::string_view url) { return op.removeTracker(url); };
        task.wake_ = [&]
        {
            op.cancel();
            event.cancel();
        };

        bool done = false, timed_out = false;
        std::exception_ptr failure;
        auto transfer = [&]() -> co::promise<void>
        {
            try
            {
                auto disk =
                    st.files_.size() == 1 && task.native_file_->offsets().empty()
                        ? storage::SingleFileDiskAdaptor::makeProxy(
                              root / util::pathFromUtf8(st.files_.front().path_), pool)
                        : pro::make_proxy<storage::DiskAdaptorFacade, native::MultiFileDisk>(
                              root, st.files_, pool, cancelled, task.native_file_->offsets());
                const auto result =
                    co_await op.runShared(task.native_file_, std::move(swarm), std::move(disk));
                if (check_only)
                {
                    task.local_completion_ = true;
                    done = true;
                    event.cancel();
                    co_return;
                }
                if (continuing &&
                    (!task.verified_ ||
                     task.verified_->completedBytes() != task.native_file_->targetLength() ||
                     (!task.native_file_->partial() &&
                      task.verified_->bytes() != task.native_file_->length_)))
                    throw native::ProtocolError("Incomplete native seed");
                task.local_completion_ = result.received_ == 0 && !was_download;
            }
            catch (...)
            {
                failure = std::current_exception();
            }
            done = true;
            event.cancel();
        };
        auto job = transfer();
        const auto interval = std::chrono::seconds(opts.getInt64(PrefId::auto_save_interval));
        const auto timeout = std::chrono::seconds(opts.getInt64(PrefId::bt_stop_timeout));
        auto next = interval.count() ? last + interval : Clock::time_point::max();
        while (!done)
        {
            if (cancelled() || (timeout.count() && Clock::now() - last >= timeout))
            {
                timed_out = !cancelled();
                op.cancel();
                break;
            }
            if (Clock::now() >= next)
            {
                try
                {
                    if (!checking)
                        co_await saveBt(task, opts, Saved::active, pool, db);
                }
                catch (const std::exception& ex)
                {
                    A2_LOG_ERROR("[{}] BT checkpoint: {}", item.gid_, ex.what());
                }
                next = Clock::now() + interval;
                continue;
            }
            event.expires_at(timeout.count() ? std::min(next, last + timeout) : next);
            static_cast<void>(co_await co::as_tuple(event.async_wait(co::use_op)));
        }
        // Drain readers, pacing timers and the last disk operation before saving
        // or returning ownership of the reserved path to the engine.
        co_await job;
        task.sample_peers_ = {};
        task.add_tracker_ = {};
        task.remove_tracker_ = {};
        task.wake_ = {};
        st.upload_speed_ = 0;
        auto& result = item.result_;
        result.total_bytes_ = st.total_;
        result.downloaded_bytes_ = st.completed_;
        result.output_path_ = rt.output_path_;
        if (!failure && !timed_out && !cancelled() && !check_only)
        {
            if (continuing && st.multi_ && opts.getBool(PrefId::bt_remove_unselected_file))
            {
                std::vector<fs::path> to_remove;
                for (const auto& f : st.files_)
                {
                    if (!f.selected_ && !f.path_.empty())
                    {
                        to_remove.push_back(root / util::pathFromUtf8(f.path_));
                    }
                }
                if (!to_remove.empty())
                {
                    co_await pool.asyncRun(
                        [&]() -> void
                        {
                            std::error_code ec;
                            const auto base = fs::weakly_canonical(fs::absolute(root), ec);
                            if (ec)
                                return;
                            for (const auto& target : to_remove)
                            {
                                ec.clear();
                                const auto resolved =
                                    fs::weakly_canonical(fs::absolute(target), ec);
                                if (ec)
                                    continue;
                                const auto rel = resolved.lexically_relative(base);
                                if (rel.empty() || rel.is_absolute() || *rel.begin() == "..")
                                    continue;
                                fs::remove(resolved, ec);
                            }
                        });
                }
            }
            // A selection made entirely of discarded boundaries cannot serve any real data.
            if (continuing && task.verified_->hasUploadableData() && !policy.reached(task))
            {
                st.seeding_ = true;
                task.seed_start_ = Clock::now();
            }
            try
            {
                co_await events.complete_();
            }
            catch (...)
            {
                failure = std::current_exception();
            }
        }

        // runShared has destroyed the piece window and released its budget slot.
        // A committed tracker handoff must be retired even if a hook paused us.
        if (continuing && (st.seeding_ || (handoff.session_ && handoff.session_->started())))
        {
            native::SeedSession session(source, std::move(seed));
            bool settled = false;
            task.sample_peers_ = [&](Clock::time_point now) { session.sample(now); };
            task.wake_ = [&]
            {
                session.cancel();
                event.cancel();
            };
            if (failure || cancelled() || !st.seeding_ || policy.reached(task))
                session.cancel();
            else
                events.detach_();
            auto serve = [&]() -> co::promise<void>
            {
                try
                {
                    co_await session.runCommitted(shared.listener_, std::move(handoff),
                                                  *task.verified_);
                }
                catch (...)
                {
                    failure = std::current_exception();
                }
                settled = true;
                event.cancel();
            };
            auto job = serve();
            next = Clock::now();
            while (!settled)
            {
                if (cancelled() || policy.reached(task))
                {
                    session.cancel();
                    break;
                }
                if (Clock::now() >= next)
                {
                    try
                    {
                        co_await saveBt(task, opts, Saved::seeding, pool, db);
                    }
                    catch (const std::exception& ex)
                    {
                        A2_LOG_ERROR("[{}] BT seed checkpoint: {}", item.gid_, ex.what());
                    }
                    next = interval.count() ? Clock::now() + interval : Clock::time_point::max();
                    continue;
                }
                event.expires_at(std::min(next, policy.deadline(task)));
                co_await co::as_tuple(event.async_wait(co::use_op));
            }
            co_await job;
            task.sample_peers_ = {};
            task.wake_ = {};
            task.seeded_ = task.seedDuration();
            st.seeding_ = false;
            st.upload_speed_ = 0;
        }
        if (!checking && item.pending_ != TaskAction::remove &&
            (cancelled() || failure || timed_out || opts.getBool(PrefId::force_save)))
            co_await saveBt(task, opts, Saved::paused, pool, db);
        if (cancelled())
            result.exit_code_ = ExitCode::in_progress;
        else if (timed_out)
            throw bt::Error(ExitCode::time_out, "BitTorrent download stalled");
        else if (failure)
            std::rethrow_exception(failure);
    }
} // namespace aria2_next::core
