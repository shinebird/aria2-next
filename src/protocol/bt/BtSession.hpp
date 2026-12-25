#pragma once

#include "core/ExitCode.hpp"
#include "option/OptionStore.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aria2_next::bt
{
    struct Error : std::runtime_error
    {
            core::ExitCode code_;
            Error(core::ExitCode code, const std::string& message)
                : std::runtime_error(message), code_(code)
            {
            }
    };
    struct File
    {
            int slot_;
            std::string path_;
            std::int64_t length_;
            std::int64_t completed_{};
            bool selected_{};
    };
    struct Peer
    {
            std::string address_, id_;
            int port_;
            std::int64_t down_;
            int up_;
            bool seeder_, am_choking_, peer_choking_, incoming_;
    };
    struct Status
    {
            std::string hash_, hash_v2_, name_;
            int piece_length_{}, pieces_{}, connections_{}, seeds_{}, upload_speed_{};
            std::int64_t uploaded_{}, completed_{}, total_{}, received_{};
            std::vector<File> files_;
            std::vector<Peer> peers_;
            std::vector<std::string> trackers_;
            std::optional<std::uint32_t> scrape_seeders_, scrape_leechers_, scrape_downloaded_;
            bool metadata_{}, multi_{}, private_{}, restored_{}, seeding_{};
    };
    struct Source;
    namespace native
    {
        struct V1Payload;
        class VerifiedPieces;
    } // namespace native
    struct Resume;
    struct Task
    {
            std::shared_ptr<Source> source_;
            std::shared_ptr<const native::V1Payload> native_file_;
            bool native_{}, has_web_seeds_{}, repair_layers_{}, hybrid_metadata_{};
            // Direct content keeps its GID and file layout while obtaining proofs.
            bool pending_content_layers_{};
            std::array<std::byte, 32> native_v2_hash_{};
            std::array<std::byte, 20> native_hash_{};
            std::shared_ptr<const native::VerifiedPieces> verified_;
            Status status_;
            std::shared_ptr<Resume> checkpoint_;
            std::string torrent_, checkpoint_error_;
            // Only RPC-supplied URLs are stored as extra checkpoint sources.
            std::vector<std::string> web_seeds_;
            std::vector<std::string> native_web_seeds_;
            std::vector<std::string> native_http_seeds_;
            // Original BEP 19 names in visible file order, independent of local renames.
            std::vector<std::string> native_web_paths_;
            std::vector<int> tracker_tiers_;
            std::vector<std::pair<std::string, std::uint16_t>> dht_nodes_;
            std::vector<std::pair<std::string, std::uint16_t>> explicit_peers_;
            // Indices in status_.trackers_, used only while the native backend owns the task.
            std::vector<std::size_t> skipped_trackers_;
            std::int64_t db_id_{};
            std::chrono::milliseconds seeded_{};
            std::chrono::steady_clock::time_point seed_start_{};
            bool notified_{}, detached_{}, checkpoint_paused_{}, local_completion_{};
            auto seedDuration() const -> std::chrono::milliseconds
            {
                return status_.seeding_
                           ? seeded_ + std::chrono::duration_cast<std::chrono::milliseconds>(
                                           std::chrono::steady_clock::now() - seed_start_)
                           : seeded_;
            }
            std::string location_, metadata_, error_;
            core::ExitCode result_{};
            bool finished_{}, planned_{}, draining_{}, cached_metadata_{};
            std::function<void()> wake_;
            std::function<void(std::chrono::steady_clock::time_point)> sample_peers_;
            std::function<bool(std::string_view, int)> add_tracker_;
            std::function<bool(std::string_view)> remove_tracker_;
            std::function<void()> release_;
            ~Task()
            {
                if (release_)
                    release_();
            }
    };

    // Worker operations. Native libtorrent types never cross this boundary.
    auto load(const option::OptionStore& opts, std::string location, const std::string& bytes,
              const std::vector<std::string>& web_seeds = {}, bool restoreLayers = false)
        -> std::shared_ptr<Task>;
    void prepareMetadata(Task& task);
    auto nativePayload(const Task& task, std::string_view torrent = {}) -> native::V1Payload;
    auto encodeResume(const Resume&) -> std::vector<std::byte>;
    auto restoreResume(Task&, const std::vector<std::byte>&) -> bool;
    void exportMetadata(Task& task);
    auto saveMetadata(const option::OptionStore& opts, const std::string& name,
                      const std::string& bytes) -> std::string;
    class Session
    {
            struct Impl;
            std::unique_ptr<Impl> impl_;

        public:
            explicit Session(const option::OptionStore& opts);
            ~Session();
            void observeListen(std::function<void(bool, std::uint16_t, std::string)> callback);
            void notify(std::function<void()> wake);
            void start(const std::shared_ptr<Task>& task, const option::OptionStore& opts);
            void stop(Task& task, bool finished = false);
            void checkpoint(Task& task);
            void setLimits(std::int64_t down, std::int64_t up);
            void poll();
            void update();
            void query(const Task& task, bool peers);
    };
} // namespace aria2_next::bt
