#include "core/StreamDownloadTask.hpp"
#include "option/HelpTags.hpp"
#include "option/OptionValidator.hpp"
#include "protocol/bt/BtSession.hpp"
#include "rpc/Rpc.hpp"
#include "util/PathUtil.hpp"
#include "util/StringUtil.hpp"

#if defined(ARIA2_NEXT_ENABLE_BT)
    #include "protocol/bt/upnp/Service.hpp"
#endif

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <stdexcept>

#include <boost/url.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>

namespace aria2_next::rpc
{
    using core::DownloadState;
    using option::PrefId;
    namespace
    {
        constexpr std::string_view names[] = {"system.listMethods",
                                              "system.listNotifications",
                                              "system.multicall",
                                              "aria2.getVersion",
                                              "aria2.getSessionInfo",
                                              "aria2.addUri",
                                              "aria2.addMetalink",
#if defined(ARIA2_NEXT_ENABLE_BT)
                                              "aria2.addTorrent",
                                              "aria2.getUpnpStatus",
                                              "aria2.getPeers",
#endif
                                              "aria2.tellStatus",
                                              "aria2.tellActive",
                                              "aria2.tellWaiting",
                                              "aria2.tellStopped",
                                              "aria2.getFiles",
                                              "aria2.getUris",
                                              "aria2.getServers",
                                              "aria2.getGlobalStat",
                                              "aria2.getOption",
                                              "aria2.getGlobalOption",
                                              "aria2.changeOption",
                                              "aria2.changeGlobalOption",
                                              "aria2.changePosition",
                                              "aria2.changeUri",
                                              "aria2.pause",
                                              "aria2.forcePause",
                                              "aria2.unpause",
                                              "aria2.pauseAll",
                                              "aria2.forcePauseAll",
                                              "aria2.unpauseAll",
                                              "aria2.remove",
                                              "aria2.forceRemove",
                                              "aria2.removeDownloadResult",
                                              "aria2.purgeDownloadResult",
                                              "aria2.saveSession",
                                              "aria2.shutdown",
                                              "aria2.forceShutdown",
                                              "aria2next.checkReplacement",
                                              "aria2next.replaceUri",
                                              "aria2next.cancelReplacement",
                                              "aria2next.relocate",
                                              "aria2next.getSeedPressure",
                                              "aria2next.listOptions"
#if defined(ARIA2_NEXT_ENABLE_BT)
                                              ,
                                              "aria2next.addTracker",
                                              "aria2next.removeTracker",
                                              "aria2next.createTorrent"
#endif
        };
        json::value error(json::value id, int code, std::string_view why)
        {
            return json::object{
                {     "id",                      std::move(id)},
                {"jsonrpc",                              "2.0"},
                {  "error", {{"code", code}, {"message", why}}}
            };
        }
        std::string stringAt(const json::array& p, std::size_t i)
        {
            return std::string(p.at(i).as_string());
        }
        const char* downloadUriError(std::string_view value)
        {
            auto uri = boost::urls::parse_uri(value);
            if (!uri || uri->host().empty())
                return "Invalid download URI";
            auto scheme = util::toLowerAscii(uri->scheme());
            if (scheme != "http" && scheme != "https" && scheme != "ftp" && scheme != "ftps" &&
                scheme != "sftp")
                return "Unsupported download protocol";
            return nullptr;
        }
        json::array uris(core::DownloadSources sources)
        {
            json::array out;
            for (const auto& uri : sources.uris_)
                out.push_back({
                    {   "uri",                                   uri},
                    {"status", sources.waiting_ ? "waiting" : "used"}
                });
            return out;
        }
        json::object options(const option::OptionStore& opts)
        {
            json::object out;
            for (auto& s : option::allOptionSpecs())
                if (!s.isHidden() && !(s.flags_ & option::perm::erase_argv) &&
                    opts.isDefined(s.id_))
                    out[s.name_] = opts.getView(s.id_);
            return out;
        }
        std::string_view validatorName(option::ValidatorKind kind) noexcept
        {
            using V = option::ValidatorKind;
            switch (kind)
            {
            case V::string_any:
                return "string";
            case V::string_non_empty:
                return "string_non_empty";
            case V::boolean:
                return "boolean";
            case V::integer:
                return "integer";
            case V::unit_number:
                return "unit_number";
            case V::float_number:
                return "float_number";
            case V::enumeration:
                return "enumeration";
            case V::int_range_segments:
                return "int_range_segments";
            case V::local_file_path:
                return "local_file_path";
            case V::host_port:
                return "host_port";
            case V::http_or_socks_proxy:
                return "http_or_socks_proxy";
            case V::socks_proxy:
                return "socks_proxy";
            case V::checksum:
                return "checksum";
            case V::index_out:
                return "index_out";
            case V::prioritize_piece:
                return "prioritize_piece";
            case V::optimize_concurrent:
                return "optimize_concurrent";
            }
            return "string";
        }
        void apply(option::OptionStore& opts, const json::object& values, unsigned permissions)
        {
            for (auto& [key, val] : values)
            {
                auto s = option::findSpecByName(key);
                if (!s || !(s->flags_ & permissions))
                    throw std::invalid_argument("Option cannot be changed here");
                if (auto err =
                        option::validateAndStoreOption(*s, std::string_view(val.as_string()), opts))
                    throw std::invalid_argument(*err);
            }
        }
        bool requested(const json::array* keys, std::string_view field)
        {
            return !keys || keys->empty() ||
                   std::ranges::any_of(*keys, [&](auto& key) { return key.as_string() == field; });
        }
        auto fileList(const bt::Task& task, const option::OptionStore& opts) -> json::array
        {
            json::array files;
            for (auto& f : task.status_.files_)
            {
                auto path =
                    (util::pathFromUtf8(opts.getView(PrefId::dir)) / util::pathFromUtf8(f.path_))
                        .generic_u8string();
                files.emplace_back(json::object{
                    {"index", std::to_string(files.size() + 1)},
                    {"path", std::string(path.begin(), path.end())},
                    {"length", std::to_string(f.length_)},
                    {"completedLength", std::to_string(f.completed_)},
                    {"selected", f.selected_ ? "true" : "false"},
                    {"uris", json::array{}}
                });
            }
            return files;
        }
#if defined(ARIA2_NEXT_ENABLE_BT)
        auto decodeTorrent(std::string encoded) -> std::string
        {
            std::erase_if(encoded,
                          [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; });
            const auto padding =
                static_cast<std::size_t>(encoded.ends_with("=") + encoded.ends_with("=="));
            if (encoded.empty() || encoded.size() % 4 || encoded.size() > 13333336 ||
                encoded.find('=') < encoded.size() - padding)
                throw std::invalid_argument("Invalid torrent base64");
            std::string data(encoded.size() / 4 * 3, '\0');
            auto n = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(data.data()),
                                     reinterpret_cast<const unsigned char*>(encoded.data()),
                                     static_cast<int>(encoded.size()));
            if (n < 0 || static_cast<std::size_t>(n) <= padding)
                throw std::invalid_argument("Invalid torrent base64");
            data.resize(static_cast<std::size_t>(n) - padding);
            return data;
        }
#endif
        json::object status(const core::DownloadSnapshot& s, const core::DownloadEngine& e,
                            const json::array* keys)
        {
            const auto state = s.state_ == DownloadState::waiting         ? "waiting"
                               : s.state_ == DownloadState::active        ? "active"
                               : s.state_ == DownloadState::paused        ? "paused"
                               : s.exit_code_ == core::ExitCode::finished ? "complete"
                               : s.exit_code_ == core::ExitCode::removed  ? "removed"
                                                                          : "error";
            const auto size = std::to_string(s.total_.value_or(0)),
                       done = std::to_string(s.downloaded_);
            json::object o{
                {            "gid",                                                     s.gid_},
                {         "status",                                                      state},
                {    "totalLength",                                                       size},
                {"completedLength",                                                       done},
                {   "uploadLength",                                                        "0"},
                {    "uploadSpeed",                                                        "0"},
                {  "downloadSpeed", std::to_string(static_cast<uint64_t>(s.bytes_per_second_))},
                {            "dir",                     e.options(s.gid_).getView(PrefId::dir)},
                {      "errorCode",             std::to_string(static_cast<int>(s.exit_code_))}
            };
            if (!s.followed_by_.empty())
            {
                json::array ids;
                for (const auto& id : s.followed_by_)
                    ids.emplace_back(id);
                o["followedBy"] = std::move(ids);
            }
            if (!s.error_.empty())
                o["errorMessage"] = s.error_;
            if (!s.following_.empty())
                o["following"] = s.following_;
            if (s.torrent_)
            {
                auto& st = s.torrent_->status_;
                o["infoHash"] = st.hash_;
                o["btBackend"] = s.torrent_->native_ ? "native" : "libtorrent";
                o["uploadLength"] = std::to_string(st.uploaded_);
                o["uploadSpeed"] = std::to_string(st.upload_speed_);
                o["connections"] = std::to_string(st.connections_);
                o["numSeeders"] = std::to_string(st.seeds_);
                if (st.scrape_seeders_)
                    o["scrapeSeeders"] = std::to_string(*st.scrape_seeders_);
                if (st.scrape_leechers_)
                    o["scrapeLeechers"] = std::to_string(*st.scrape_leechers_);
                if (st.scrape_downloaded_)
                    o["scrapeDownloaded"] = std::to_string(*st.scrape_downloaded_);
                o["pieceLength"] = std::to_string(st.piece_length_);
                o["numPieces"] = std::to_string(st.pieces_);
                o["seeder"] = st.seeding_ ? "true" : "false";
                if (requested(keys, "bittorrent"))
                {
                    json::array trackers;
                    const auto& tiers = s.torrent_->tracker_tiers_;
                    for (std::size_t i = 0; i < st.trackers_.size(); ++i)
                    {
                        if (i == 0 || tiers[i] != tiers[i - 1])
                            trackers.emplace_back(json::array{});
                        trackers.back().as_array().emplace_back(st.trackers_[i]);
                    }
                    json::object bt{
                        {"announceList", std::move(trackers)}
                    };
                    if (s.torrent_->native_ && !s.torrent_->skipped_trackers_.empty())
                    {
                        json::array skipped;
                        for (const auto i : s.torrent_->skipped_trackers_)
                            skipped.emplace_back(st.trackers_[i]);
                        bt["skippedTrackers"] = std::move(skipped);
                    }
                    if (!st.metadata_)
                    {
                        bt["mode"] = st.multi_ ? "multi" : "single";
                        bt["info"] = json::object{
                            {"name", st.name_}
                        };
                    }
                    o["bittorrent"] = std::move(bt);
                }
                if (requested(keys, "files"))
                {
                    e.queryTorrent(s.gid_, false);
                    o["files"] = fileList(*s.torrent_, e.options(s.gid_));
                }
            }
            else if (requested(keys, "files"))
            {
                auto path = s.output_path_;
                auto& opts = e.options(s.gid_);
                if (path.empty() && !opts.isBlank(PrefId::metalink_integrity))
                {
                    auto joined = util::pathFromUtf8(opts.getView(PrefId::dir)) /
                                  util::pathFromUtf8(opts.getView(PrefId::out));
                    auto utf8 = joined.generic_u8string();
                    path.assign(utf8.begin(), utf8.end());
                }
                json::object file{
                    {          "index",                     "1"},
                    {           "path",                    path},
                    {         "length",                    size},
                    {"completedLength",                    done},
                    {       "selected",                  "true"},
                    {           "uris", uris(e.sources(s.gid_))}
                };
                o["files"] = json::array{std::move(file)};
            }
            if (!keys || keys->empty())
                return o;
            json::object selected;
            for (auto& key : *keys)
                if (auto v = o.if_contains(key.as_string()))
                    selected[key.as_string()] = *v;
            return selected;
        }
    } // namespace
    Dispatcher::Dispatcher(core::DownloadEngine& engine)
        : engine_(engine), session_(core::generateGid() + core::generateGid())
    {
    }
    boost::cobalt::promise<json::value> Dispatcher::invoke(std::string method, json::array p,
                                                           bool& shutdown, bool nested)
    {
        json::array out;
        if (method == "system.listMethods")
        {
            for (auto s : names)
                out.emplace_back(s);
            co_return out;
        }
        if (method == "system.listNotifications")
        {
            for (auto s : {"aria2.onDownloadStart", "aria2.onDownloadPause", "aria2.onDownloadStop",
                           "aria2.onDownloadComplete", "aria2.onDownloadError"})
                out.emplace_back(s);
#if defined(ARIA2_NEXT_ENABLE_BT)
            out.emplace_back("aria2.onBtDownloadComplete");
#endif
            co_return out;
        }
        if (method == "system.multicall")
        {
            if (nested)
                throw std::invalid_argument("Nested multicall");
            for (auto& call : p.at(0).as_array())
            {
                try
                {
                    auto& obj = call.as_object();
                    auto value = co_await invoke(std::string(obj.at("methodName").as_string()),
                                                 obj.at("params").as_array(), shutdown, true);
                    out.push_back(json::array{std::move(value)});
                }
                catch (const std::exception& ex)
                {
                    out.push_back({
                        {   "code",         1},
                        {"message", ex.what()}
                    });
                }
            }
            co_return out;
        }
        auto secret = engine_.options().getView(PrefId::rpc_secret);
        if (!secret.empty())
        {
            if (p.empty() || !p.front().is_string())
                throw std::invalid_argument("Unauthorized");
            std::string_view tok = p.front().as_string();
            if (!tok.starts_with("token:") || tok.size() - 6 != secret.size() ||
                CRYPTO_memcmp(secret.data(), tok.data() + 6, secret.size()))
                throw std::invalid_argument("Unauthorized");
            p.erase(p.begin());
        }
        if (method == "aria2next.getSeedPressure")
        {
            const auto sp = engine_.seedPressureStatus();
            co_return json::object{
                {           "enabled",                              sp.enabled_},
                {           "sampled",                              sp.sampled_},
                {             "level",                                sp.level_},
                {            "reason",                               sp.reason_},
                {     "timeWaitCount",      std::to_string(sp.time_wait_count_)},
                { "nonpagedUsedBytes",  std::to_string(sp.nonpaged_used_bytes_)},
                {"nonpagedLimitBytes", std::to_string(sp.nonpaged_limit_bytes_)},
                {    "availPhysBytes",     std::to_string(sp.avail_phys_bytes_)},
                {    "totalPhysBytes",     std::to_string(sp.total_phys_bytes_)},
            };
        }
        if (method == "aria2next.listOptions")
        {
            constexpr std::uint16_t mutable_mask =
                option::perm::initial | option::perm::change_global |
                option::perm::change_reserved | option::perm::change_active;
            for (const auto& s : option::allOptionSpecs())
            {
                if (s.isHidden() ||
                    (s.flags_ & (option::perm::deprecated | option::perm::deprecated_noop)) != 0U ||
                    s.name_ == "version" || s.name_ == "help")
                    continue;
                const bool erase_argv = (s.flags_ & option::perm::erase_argv) != 0U;
                if (erase_argv && (s.flags_ & mutable_mask) == 0U)
                    continue;

                json::array allowed;
                for (auto v : s.allowed_values_)
                    allowed.emplace_back(v);

                json::array tags;
                for (const auto& t : option::all_help_tags)
                    if ((s.help_tags_ & t.bit_) != 0U)
                        tags.emplace_back(t.name_);

                const bool sensitive =
                    erase_argv && (s.name_.ends_with("-passwd") || s.name_.ends_with("-password") ||
                                   s.name_.ends_with("-secret"));

                out.emplace_back(json::object{
                    {"name", s.name_},
                    {"shortName", s.short_name_ ? std::string(1, s.short_name_) : std::string{}},
                    {"validator", validatorName(s.validator_)},
                    {"defaultValue", option::resolveDefaultValue(s)},
                    {"allowedValues", std::move(allowed)},
                    {"minInt", s.min_int_},
                    {"maxInt", s.max_int_},
                    {"minFloat", s.min_float_},
                    {"maxFloat", s.max_float_},
                    {"tags", std::move(tags)},
                    {"valueHint", s.value_hint_},
                    {"description", s.description_},
                    {"initial", (s.flags_ & option::perm::initial) != 0U},
                    {"mutableGlobal", (s.flags_ & option::perm::change_global) != 0U},
                    {"mutableActive", (s.flags_ & option::perm::change_active) != 0U},
                    {"mutableReserved", (s.flags_ & option::perm::change_reserved) != 0U},
                    {"cumulative", s.isCumulative()},
                    {"writeOnly", erase_argv},
                    {"sensitive", sensitive},
                });
            }
            co_return out;
        }
        if (method == "aria2next.checkReplacement")
        {
            auto gid = stringAt(p, 0);
            const auto& obj = p.at(1).as_object();
            core::ReplacementRequest request;
            if (const auto* id = obj.if_contains("requestId"))
                request.request_id_ = id->as_string();
            core::ReplacementReport report;
            if (auto* progress = obj.if_contains("progress"); progress && progress->as_bool())
            {
                report = engine_.replacementProgress(gid, request.request_id_);
            }
            else
            {
                if (auto* mode = obj.if_contains("verification"))
                {
                    if (mode->as_string() != "sample" && mode->as_string() != "full")
                        throw std::invalid_argument("Expected sample or full verification");
                    request.full_ = mode->as_string() == "full";
                }
                if (auto* uris = obj.if_contains("uris"))
                {
                    if (obj.contains("uri"))
                        throw std::invalid_argument("Specify either uri or uris");
                    for (const auto& uri : uris->as_array())
                        request.uris_.emplace_back(uri.as_string());
                }
                else
                    request.uris_.emplace_back(obj.at("uri").as_string());
                report = co_await engine_.asyncCheckReplacement(gid, std::move(request));
            }
            co_return json::object{
                {              "ticket",                    report.ticket_},
                {              "status",                    report.status_},
                {         "totalLength",     std::to_string(report.total_)},
                {     "completedLength", std::to_string(report.completed_)},
                {        "checkedBytes",   std::to_string(report.checked_)},
                {      "rangeSupported",                     report.range_},
                {         "etagMatched",                   report.matched_},
                {"requiresConfirmation",                   report.confirm_},
                {           "downgrade",                 report.downgrade_},
                {           "expiresIn",                               120}
            };
        }
        if (method == "aria2next.cancelReplacement")
        {
            engine_.cancelReplacement(stringAt(p, 0),
                                      p.size() > 1 ? stringAt(p, 1) : std::string{});
            co_return "OK";
        }
        if (method == "aria2next.replaceUri")
        {
            auto gid = stringAt(p, 0);
            const auto& obj = p.at(1).as_object();
            auto flag = [&](std::string_view k)
            {
                const auto* value = obj.if_contains(k);
                return value && value->as_bool();
            };
            const bool resume = flag("resume");
            core::ReplacementCommit commit{std::string(obj.at("ticket").as_string()), resume,
                                           flag("confirmSampled"), flag("confirmDowngrade")};
            auto completed = co_await engine_.asyncReplaceUri(gid, std::move(commit));
            co_return json::object{
                {            "gid",                       gid},
                {        "updated",                      true},
                {         "queued",                    resume},
                {"completedLength", std::to_string(completed)}
            };
        }
        if (method == "aria2next.relocate")
        {
            auto gid = util::toLowerAscii(stringAt(p, 0));
            if (gid.empty())
                throw std::invalid_argument("Expected GID");
            const auto& obj = p.at(1).as_object();
            std::optional<std::string> new_dir, new_out;
            if (const auto* d = obj.if_contains("dir"); d != nullptr && d->is_string())
                new_dir = std::string(d->as_string());
            if (const auto* o = obj.if_contains("out"); o != nullptr && o->is_string())
                new_out = std::string(o->as_string());
            co_await engine_.asyncRelocate(gid, std::move(new_dir), std::move(new_out));
            co_return "OK";
        }
#if defined(ARIA2_NEXT_ENABLE_BT)
        if (method == "aria2next.addTracker")
        {
            auto gid = util::toLowerAscii(stringAt(p, 0));
            auto url = stringAt(p, 1);
            int tier = 0;
            if (p.size() > 2 && p[2].is_int64())
                tier = static_cast<int>(p[2].as_int64());
            co_return engine_.addTracker(gid, url, tier) ? "OK" : "EXISTS";
        }
        if (method == "aria2next.removeTracker")
        {
            auto gid = util::toLowerAscii(stringAt(p, 0));
            auto url = stringAt(p, 1);
            co_return engine_.removeTracker(gid, url) ? "OK" : "NOT_FOUND";
        }
        if (method == "aria2next.createTorrent")
        {
            const auto& obj = p.at(0).as_object();
            const auto* src = obj.if_contains("path");
            const auto* out = obj.if_contains("output");
            if (!src || !src->is_string() || !out || !out->is_string())
                throw std::invalid_argument("createTorrent requires 'path' and 'output'");
            bt::native::CreateTorrentOptions opts;
            opts.source_ = util::pathFromUtf8(std::string_view(src->as_string()));
            opts.output_ = util::pathFromUtf8(std::string_view(out->as_string()));
            if (const auto* pl = obj.if_contains("pieceLength");
                pl && pl->is_int64() && pl->as_int64() > 0)
                opts.piece_length_ = static_cast<std::uint32_t>(pl->as_int64());
            if (const auto* c = obj.if_contains("comment"); c && c->is_string())
                opts.comment_ = std::string(c->as_string());
            if (const auto* priv = obj.if_contains("private"); priv && priv->is_bool())
                opts.is_private_ = priv->as_bool();
            if (const auto* trs = obj.if_contains("trackers"); trs && trs->is_array())
                for (const auto& item : trs->as_array())
                    if (item.is_string())
                        opts.trackers_.emplace_back(item.as_string());
            if (const auto* wss = obj.if_contains("webSeeds"); wss && wss->is_array())
                for (const auto& item : wss->as_array())
                    if (item.is_string())
                        opts.web_seeds_.emplace_back(item.as_string());
            const auto res = co_await engine_.asyncCreateTorrent(std::move(opts));
            const auto out_u8 = res.output_.u8string();
            co_return json::object{
                {"output",
                 std::string(reinterpret_cast<const char*>(out_u8.data()), out_u8.size())},
                {"infoHash", res.info_hash_hex_},
                {"pieceLength", std::to_string(res.piece_length_)},
                {"pieces", std::to_string(res.pieces_)},
                {"totalLength", std::to_string(res.total_length_)},
            };
        }
#endif
        if (!method.starts_with("aria2."))
            throw std::invalid_argument("Unknown method");
        auto m = method.substr(6);
        if (m == "getVersion")
        {
            json::array features{"HTTPS", "Metalink", "SFTP", "XML-RPC"};
#if defined(ARIA2_NEXT_ENABLE_BT)
            features.emplace_back("BitTorrent");
#endif
            co_return json::object{
                {        "version",             "0.1.0"},
                {        "product",        "aria2-next"},
                {"enabledFeatures", std::move(features)}
            };
        }
        if (m == "getSessionInfo")
            co_return json::object{
                {"sessionId", session_}
            };
        if (m == "getGlobalOption")
            co_return options(engine_.options());
        if (m == "getOption")
            co_return options(engine_.options(stringAt(p, 0)));
#if defined(ARIA2_NEXT_ENABLE_BT)
        if (m == "getUpnpStatus")
        {
            if (!p.empty())
                throw std::invalid_argument("getUpnpStatus takes no arguments");
            auto* service = engine_.upnp();
            json::array mappings;
            if (service)
                for (const auto& entry : service->status())
                    mappings.emplace_back(json::object{
                        {      "protocol",entry.udp_ ? "UDP" : "TCP"                                          },
                        {  "internalPort",                             std::to_string(entry.port_)},
                        {  "externalPort",
                         std::to_string(entry.external_port_ ? entry.external_port_ : entry.port_)},
                        {"leaseRemaining",                        std::to_string(entry.remaining_)},
                        {        "method",                                           entry.method_},
                        {         "state",                                            entry.state_},
                        {         "error",                                            entry.error_}
                    });
            co_return json::object{
                { "enabled",  service != nullptr},
                {"mappings", std::move(mappings)}
            };
        }
        if (m == "addTorrent")
        {
            auto data = decodeTorrent(stringAt(p, 0));
            std::vector<std::string> seeds;
            if (p.size() > 1)
                for (auto& v : p[1].as_array())
                {
                    auto url = boost::urls::parse_uri(v.as_string());
                    if (!url || url->host().empty() ||
                        (url->scheme() != "http" && url->scheme() != "https"))
                        throw std::invalid_argument("Invalid web seed");
                    seeds.emplace_back(v.as_string());
                }
            option::OptionStore opts(engine_.rpcDefaults());
            if (p.size() > 2)
                apply(opts, p[2].as_object(), option::perm::initial);
            if (p.size() > 3 && p[3].as_int64() < 0)
                throw std::invalid_argument("Negative position");
            auto gid =
                co_await engine_.addTorrent(std::move(data), std::move(opts), std::move(seeds));
            if (p.size() > 3)
                engine_.move(gid, p[3].as_int64(), "POS_SET");
            co_return json::value(gid);
        }
#endif
        if (m == "addUri" || m == "addMetalink")
        {
            option::OptionStore opts(engine_.rpcDefaults());
            if (p.size() > 1)
                apply(opts, p[1].as_object(), option::perm::initial);
            opts.put(PrefId::force_sequential, "false");
            if (m == "addMetalink")
            {
                auto encoded = stringAt(p, 0);
                std::erase_if(encoded, [](char c)
                              { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; });
                if (encoded.empty() || encoded.size() % 4 || encoded.size() > 128 * 1024 * 1024)
                    throw std::invalid_argument("Invalid Metalink base64");
                std::string data(encoded.size(), '\0');
                int length = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(data.data()),
                                             reinterpret_cast<const unsigned char*>(encoded.data()),
                                             static_cast<int>(encoded.size()));
                if (length < 0)
                    throw std::invalid_argument("Invalid Metalink base64");
                data.resize(length - encoded.ends_with("=") - encoded.ends_with("=="));
                auto pos = p.size() > 2 ? p[2].as_int64() : 0;
                if (pos < 0)
                    throw std::invalid_argument("Negative position");
                auto ids = co_await engine_.addMetalink(std::move(data), std::move(opts));
                json::array result;
                for (auto& id : ids)
                {
                    if (p.size() > 2)
                        engine_.move(id, pos, "POS_SET");
                    if (pos < INT64_MAX)
                        ++pos;
                    result.emplace_back(id);
                }
                co_return result;
            }
#if defined(ARIA2_NEXT_ENABLE_BT)
            auto& group = p.at(0).as_array();
            if (group.size() == 1 &&
                std::string_view(group.front().as_string()).starts_with("magnet:"))
            {
                if (p.size() > 2 && p[2].as_int64() < 0)
                    throw std::invalid_argument("Negative position");
                auto gid = co_await engine_.addTorrent({}, std::move(opts), {},
                                                       std::string(group.front().as_string()));
                if (p.size() > 2)
                    engine_.move(gid, p[2].as_int64(), "POS_SET");
                co_return json::value(gid);
            }
#endif
            std::vector<std::string> urls;
            for (auto& u : p.at(0).as_array())
            {
                if (auto why = downloadUriError(u.as_string()))
                    throw std::invalid_argument(why);
                urls.emplace_back(u.as_string());
            }
            if (p.size() > 2 && p[2].as_int64() < 0)
                throw std::invalid_argument("Negative position");
            auto gid = engine_.enqueue({std::move(urls), std::move(opts), {}});
            if (p.size() > 2)
                engine_.move(gid, p[2].as_int64(), "POS_SET");
            co_return json::value(gid);
        }
        if (m == "changeGlobalOption" || m == "changeOption")
        {
            auto global = m == "changeGlobalOption";
            auto gid = global ? std::string{} : util::toLowerAscii(stringAt(p, 0));
            if (!global && gid.empty())
                throw std::invalid_argument("Expected GID");
            auto opts = global ? engine_.options() : engine_.options(gid);
            auto& obj = p.at(global ? 0 : 1).as_object();
            apply(opts, obj,
                  global
                      ? option::perm::change_global
                      : ([&]
                         {
                             for (const auto& s : engine_.snapshot())
                                 if (s.gid_.starts_with(gid) && s.state_ == DownloadState::active)
                                     return option::perm::change_active;
                             return option::perm::change_reserved;
                         })());
            std::vector<std::pair<std::string, std::string>> updates;
            if (global)
            {
                updates.reserve(obj.size());
                for (const auto& [key, val] : obj)
                    updates.emplace_back(std::string(key), std::string(val.as_string()));
            }
            engine_.setOptions(gid, std::move(opts));
            if (global)
                co_await engine_.asyncPersistGlobalOptions(std::move(updates));
            co_return "OK";
        }
        if (m == "changePosition")
            co_return engine_.move(stringAt(p, 0), p.at(1).as_int64(), stringAt(p, 2));
        if (m == "changeUri")
        {
            auto gid = stringAt(p, 0);
            if (p.at(1).as_int64() != 1)
                throw std::invalid_argument("fileIndex is out of range");
            const auto pos = p.size() > 4 ? p[4].as_int64() : INT64_MAX;
            std::vector<std::string_view> drop;
            for (const auto& u : p.at(2).as_array())
                if (u.is_string())
                    drop.emplace_back(u.as_string());
            std::vector<std::string> add;
            for (const auto& u : p.at(3).as_array())
                if (u.is_string() && !downloadUriError(u.as_string()))
                    add.emplace_back(u.as_string());
            // An explicit empty list still means remove-only. Invalid input must
            // not silently turn a replacement request into a removal.
            if (!drop.empty() && add.empty() && !p.at(3).as_array().empty())
                throw std::invalid_argument("No usable replacement URI");
            auto [removed, added] =
                co_await engine_.asyncChangeUris(gid, drop, std::move(add), pos);
            co_return json::array{removed, added};
        }
        if (m == "saveSession")
        {
            co_await engine_.persist();
            co_return "OK";
        }
        if (m == "shutdown" || m == "forceShutdown")
        {
            shutdown = true;
            co_return "OK";
        }
        if (m == "removeDownloadResult" || m == "purgeDownloadResult")
        {
            if (m == "removeDownloadResult" && stringAt(p, 0).empty())
                throw std::invalid_argument("Expected GID");
            engine_.clearResults(m == "purgeDownloadResult" ? "" : stringAt(p, 0));
            co_return "OK";
        }
        if (m == "getUris")
            co_return uris(engine_.sources(stringAt(p, 0)));
        if (m == "getServers")
        {
            auto active = engine_.servers(stringAt(p, 0));
            if (active.empty())
                co_return json::array{};
            json::array servers_json;
            for (const auto& srv : active)
            {
                servers_json.emplace_back(json::object{
                    {          "uri",                            srv.uri_},
                    {   "currentUri",                    srv.current_uri_},
                    {"downloadSpeed", std::to_string(srv.download_speed_)}
                });
            }
            co_return json::array{
                json::object{{"index", "1"}, {"servers", std::move(servers_json)}}
            };
        }
        if (m == "pause" || m == "forcePause" || m == "unpause" || m == "remove" ||
            m == "forceRemove")
            co_return json::value(engine_.control(
                stringAt(p, 0), m == "unpause"                          ? core::TaskAction::resume
                                : (m == "remove" || m == "forceRemove") ? core::TaskAction::remove
                                                                        : core::TaskAction::pause));
        auto list = engine_.snapshot();
        if (m == "pauseAll" || m == "forcePauseAll" || m == "unpauseAll")
        {
            for (auto& s : list)
                if (m == "unpauseAll"
                        ? s.state_ == DownloadState::paused
                        : s.state_ == DownloadState::active || s.state_ == DownloadState::waiting)
                {
                    try
                    {
                        engine_.control(s.gid_, m == "unpauseAll" ? core::TaskAction::resume
                                                                  : core::TaskAction::pause);
                    }
                    catch (const std::invalid_argument&)
                    {
                    }
                }
            co_return "OK";
        }
        if (m == "getGlobalStat")
        {
            std::size_t a = 0, w = 0, t = 0;
            uint64_t speed = 0, up = 0;
            for (auto& s : list)
            {
                if (s.state_ == DownloadState::active)
                {
                    ++a;
                    speed += static_cast<uint64_t>(s.bytes_per_second_);
                    if (s.torrent_)
                        up += s.torrent_->status_.upload_speed_;
                }
                else if (s.state_ == DownloadState::finished)
                    ++t;
                else
                    ++w;
            }
            co_return json::object{
                {      "numActive",                       std::to_string(a)},
                {     "numWaiting",                       std::to_string(w)},
                {     "numStopped",                       std::to_string(t)},
                {"numStoppedTotal", std::to_string(engine_.finishedCount())},
                {  "downloadSpeed",                   std::to_string(speed)},
                {    "uploadSpeed",                      std::to_string(up)}
            };
        }
#if defined(ARIA2_NEXT_ENABLE_BT)
        if (m == "getPeers")
        {
            auto gid = util::toLowerAscii(stringAt(p, 0));
            engine_.queryTorrent(gid, true);
            for (auto& s : list)
                if (s.gid_.starts_with(gid) && s.torrent_)
                {
                    for (const auto& peer : s.torrent_->status_.peers_)
                    {
                        out.emplace_back(json::object{
                            {       "peerId",                              peer.id_},
                            {           "ip",                         peer.address_},
                            {         "port",            std::to_string(peer.port_)},
                            {"downloadSpeed",            std::to_string(peer.down_)},
                            {  "uploadSpeed",              std::to_string(peer.up_)},
                            {       "seeder",       peer.seeder_ ? "true" : "false"},
                            {    "amChoking",   peer.am_choking_ ? "true" : "false"},
                            {  "peerChoking", peer.peer_choking_ ? "true" : "false"}
                        });
                    }
                    co_return out;
                }
            throw std::invalid_argument("Not a torrent task");
        }
#endif
        if (m == "tellStatus" || m == "getFiles")
        {
            auto gid = util::toLowerAscii(stringAt(p, 0));
            engine_.options(gid);
            for (auto& s : list)
                if (s.gid_.starts_with(gid))
                {
                    auto obj = status(s, engine_, p.size() > 1 ? &p[1].as_array() : nullptr);
                    if (m == "getFiles")
                        co_return obj.at("files");
                    co_return obj;
                }
            throw std::invalid_argument("GID not found");
        }
        if (m != "tellActive" && m != "tellWaiting" && m != "tellStopped")
            throw std::invalid_argument("Unknown method");
        bool active = m == "tellActive";
        auto k = active ? 0U : 2U;
        std::erase_if(list,
                      [&](auto& s)
                      {
                          if (active)
                              return s.state_ != DownloadState::active;
                          if (m == "tellStopped")
                              return s.state_ != DownloadState::finished;
                          return s.state_ != DownloadState::waiting &&
                                 s.state_ != DownloadState::paused;
                      });
        auto offset = active ? 0 : p.at(0).as_int64();
        auto count = active ? static_cast<int64_t>(list.size()) : p.at(1).as_int64();
        if (count < 0)
            throw std::invalid_argument("Negative count");
        if (offset < 0)
        {
            std::ranges::reverse(list);
            offset = -(offset + 1);
        }
        for (auto i = offset; i < static_cast<int64_t>(list.size()) && count > 0; ++i, --count)
            out.emplace_back(status(list[i], engine_, p.size() > k ? &p[k].as_array() : nullptr));
        co_return out;
    }
    boost::cobalt::promise<json::value> Dispatcher::one(json::value request, bool& shutdown)
    {
        json::value id;
        try
        {
            auto& obj = request.as_object();
            if (auto v = obj.if_contains("id"))
                id = *v;
            if (obj.at("jsonrpc") != "2.0")
                throw std::invalid_argument("Expected JSON-RPC 2.0");
            auto params = obj.if_contains("params");
            auto result = co_await invoke(std::string(obj.at("method").as_string()),
                                          params ? params->as_array() : json::array{}, shutdown);
            co_return json::object{
                {"jsonrpc",             "2.0"},
                {     "id",                id},
                { "result", std::move(result)}
            };
        }
        catch (const std::exception& ex)
        {
            co_return error(id, 1, ex.what());
        }
    }
    boost::cobalt::promise<Reply> Dispatcher::handle(json::value request)
    {
        Reply r;
        if (request.is_array())
        {
            if (request.as_array().empty())
                co_return Reply{error(nullptr, -32600, "Invalid request")};
            json::array batch;
            for (auto& call : request.as_array())
                batch.push_back(co_await one(std::move(call), r.shutdown));
            r.body = std::move(batch);
        }
        else
            r.body = co_await one(std::move(request), r.shutdown);
        co_return r;
    }
} // namespace aria2_next::rpc
