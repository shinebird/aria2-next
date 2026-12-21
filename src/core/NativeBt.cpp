#include "core/NativeBt.hpp"
#include "core/BtCheckpoint.hpp"
#include "protocol/bt/native/HttpTracker.hpp"
#include "storage/SingleFileDiskAdaptor.hpp"
#include "util/Log.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <filesystem>
#include <span>
#include <utility>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>

namespace aria2_next::core
{
    namespace co = boost::cobalt;
    namespace native = bt::native;
    namespace fs = std::filesystem;
    using option::OptionStore;
    using option::PrefId;
    using Clock = std::chrono::steady_clock;
    using Saved = storage::PersistedTaskState;

    auto nativePolicy(const OptionStore& opts) -> bool
    {
        if (opts.getView(PrefId::bt_backend) != "native" || opts.isBlank(PrefId::seed_time) ||
            opts.getDouble(PrefId::seed_time) != 0 ||
            opts.getView(PrefId::bt_min_crypto_level) != "plain" ||
            opts.getInt64(PrefId::bt_tracker_interval) ||
            opts.getInt64(PrefId::bt_tracker_timeout) > 3600 ||
            opts.getInt64(PrefId::bt_request_timeout) > 3600 ||
            opts.getView(PrefId::peer_id_prefix).size() > 20)
            return false;
        for (auto key : {PrefId::enable_dht, PrefId::enable_dht6, PrefId::enable_peer_exchange,
                         PrefId::bt_enable_lpd, PrefId::disable_ipv6, PrefId::bt_metadata_only,
                         PrefId::bt_force_encryption, PrefId::bt_require_crypto,
                         PrefId::bt_seed_unverified, PrefId::hash_check_only})
            if (opts.getBool(key))
                return false;
        for (auto key : {PrefId::interface_addr, PrefId::multiple_interface, PrefId::bt_external_ip,
                         PrefId::bt_prioritize_piece, PrefId::all_proxy, PrefId::http_proxy,
                         PrefId::https_proxy, PrefId::bt_udp_socks_proxy})
            if (!opts.isBlank(key))
                return false;
        auto ports = util::parseIntSegments(opts.getView(PrefId::listen_port), {1, 65535});
        return ports && ports->size() == 1;
    }

    void prepareNative(bt::Task& task, const OptionStore& opts)
    {
        const auto& st = task.status_;
        if (!nativePolicy(opts) || st.metadata_ || st.multi_ || !st.hash_v2_.empty() ||
            st.files_.size() != 1 || !st.files_.front().selected_ || task.has_web_seeds_ ||
            st.trackers_.size() != 1 || task.location_.starts_with("magnet:"))
            return;
        try
        {
            // Use the transfer's URL parser and geometry limits before committing
            // to an output owner. Runtime failures never switch the writer.
            native::HttpTracker check(st.trackers_.front(), {}, {}, 1);
            auto file = native::parseSingleFileV1(std::as_bytes(std::span(task.torrent_)));
            task.native_file_ = std::make_shared<const native::SingleFileV1>(std::move(file));
            task.native_ = true;
        }
        catch (const native::ProtocolError&)
        {
            // Supported by libtorrent, outside the native subset.
        }
    }

    namespace
    {
        auto swarmOptions(const bt::Task& task, const OptionStore& opts) -> native::SwarmOptions
        {
            native::SwarmOptions swarm;
            swarm.tracker_ = task.status_.trackers_.front();
            auto id =
                std::string(opts.getView(PrefId::peer_id_prefix)) + generateGid() + generateGid();
            std::ranges::copy(std::as_bytes(std::span(id)).first(swarm.peer_id_.size()),
                              swarm.peer_id_.begin());
            auto ports = util::parseIntSegments(opts.getView(PrefId::listen_port), {1, 65535});
            swarm.announce_port_ = static_cast<std::uint16_t>(ports->front().first);
            swarm.tracker_timeout_ =
                std::chrono::seconds(std::min(opts.getInt64(PrefId::bt_tracker_timeout),
                                              opts.getInt64(PrefId::bt_tracker_connect_timeout)));
            swarm.peer_timeout_ = std::chrono::seconds(std::min(
                opts.getInt64(PrefId::bt_timeout), opts.getInt64(PrefId::bt_request_timeout)));
            if (auto peers = opts.getInt64(PrefId::bt_max_peers))
                swarm.max_peers_ = static_cast<std::uint32_t>(std::min<std::int64_t>(4, peers));
            swarm.task_rate_ = opts.getInt64(PrefId::max_download_limit);
            return swarm;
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

    auto runNative(DownloadItem& item, const OptionStore& opts, NativeResources& shared,
                   BlockingPool& pool, storage::ResumeDatabase& db, const std::atomic<bool>& stop,
                   bool resume) -> co::task<void>
    {
        auto& task = *item.request_.torrent_;
        auto& st = task.status_;
        auto& rt = item.runtime_;
        auto& file = st.files_.front();
        auto cancelled = [&] { return item.pending_.has_value() || stop.load(); };
        const auto dir = opts.getView(PrefId::dir);
        const auto path = fs::u8path(dir.empty() ? "." : dir) / fs::u8path(file.path_);
        auto swarm = swarmOptions(task, opts);
        if (resume || opts.getBool(PrefId::check_integrity))
        {
            std::uint64_t length = 0;
            co_await pool.asyncRun(
                [&]
                {
                    if (fs::exists(path))
                        length = fs::file_size(path);
                });
            if (length > task.native_file_->length_)
                throw bt::Error(ExitCode::cannot_resume,
                                "Native torrent output exceeds expected length");
            swarm.recheck_bytes_ = opts.getBool(PrefId::check_integrity)
                                       ? length
                                       : std::min(length, task.recheck_bytes_);
        }
        if (cancelled())
        {
            item.result_.exit_code_ = ExitCode::in_progress;
            co_return;
        }
        const auto baseline = rt.received_.load();
        auto last = Clock::now();
        rt.bytes_ = 0;
        st.received_ = st.completed_ = file.completed_ = 0;
        st.connections_ = st.seeds_ = 0;
        task.local_completion_ = false;
        swarm.shared_rate_ = &shared.shared_rate_;
        swarm.progress_ = [&](std::uint64_t written, std::uint64_t received)
        {
            rt.received_ = baseline + received;
            st.received_ = static_cast<std::int64_t>(received);
            rt.bytes_ = written;
            st.completed_ = file.completed_ = static_cast<std::int64_t>(written);
            last = Clock::now();
        };
        std::array<const native::SwarmPeer*, 4> peers{};
        swarm.peer_changed_ = [&](std::uint8_t index, const native::SwarmPeer* peer)
        {
            peers[index] = peer;
            st.peers_.clear();
            st.seeds_ = 0;
            for (auto* p : peers)
                if (p)
                {
                    st.peers_.push_back({p->address_, peerId(p->id_), p->port_, 0, 0, p->seed_,
                                         true, p->choked_, false});
                    st.seeds_ += p->seed_;
                }
            st.connections_ = static_cast<int>(st.peers_.size());
        };
        native::SwarmDownload op(shared.budget_, pool);
        boost::asio::steady_timer event(co::this_thread::get_executor());
        task.wake_ = [&]
        {
            op.cancel();
            event.cancel();
        };
        struct ResetWake
        {
                bt::Task& task;
                ~ResetWake() { task.wake_ = {}; }
        } reset{task};

        bool done = false, timed_out = false;
        std::exception_ptr failure;
        auto transfer = [&]() -> co::promise<void>
        {
            try
            {
                const auto result =
                    co_await op.runShared(task.native_file_, std::move(swarm),
                                          storage::SingleFileDiskAdaptor::makeProxy(path, pool));
                task.local_completion_ = result.received_ == 0;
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
        task.wake_ = {};
        task.recheck_bytes_ = static_cast<std::uint64_t>(st.completed_);
        auto& result = item.result_;
        result.total_bytes_ = st.total_;
        result.downloaded_bytes_ = st.completed_;
        result.output_path_ = rt.output_path_;
        if (item.pending_ != TaskAction::remove && (cancelled() || failure || timed_out))
            co_await saveBt(task, opts, Saved::paused, pool, db);
        if (cancelled())
            result.exit_code_ = ExitCode::in_progress;
        else if (timed_out)
            throw bt::Error(ExitCode::time_out, "BitTorrent download stalled");
        else if (failure)
            std::rethrow_exception(failure);
    }
} // namespace aria2_next::core
