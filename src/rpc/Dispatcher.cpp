#include "option/OptionValidator.hpp"
#include "rpc/Rpc.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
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
                                              "aria2.tellStatus",
                                              "aria2.tellActive",
                                              "aria2.tellWaiting",
                                              "aria2.tellStopped",
                                              "aria2.getFiles",
                                              "aria2.getUris",
                                              "aria2.getGlobalStat",
                                              "aria2.getOption",
                                              "aria2.getGlobalOption",
                                              "aria2.changeOption",
                                              "aria2.changeGlobalOption",
                                              "aria2.changePosition",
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
                                              "aria2.forceShutdown"};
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
        json::array uris(const std::vector<std::string>& list)
        {
            json::array out;
            for (const auto& uri : list)
                out.push_back({
                    {   "uri",    uri},
                    {"status", "used"}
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
            auto path = s.output_path_;
            auto& opts = e.options(s.gid_);
            if (path.empty() && !opts.isBlank(PrefId::metalink_integrity))
            {
                auto joined = std::filesystem::u8path(opts.getView(PrefId::dir)) /
                              std::filesystem::u8path(opts.getView(PrefId::out));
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
        if (!method.starts_with("aria2."))
            throw std::invalid_argument("Unknown method");
        auto m = method.substr(6);
        if (m == "getVersion")
            co_return json::object{
                {        "version",                                             "0.1.0"},
                {        "product",                                        "aria2-next"},
                {"enabledFeatures", json::array{"HTTPS", "Metalink", "SFTP", "XML-RPC"}}
            };
        if (m == "getSessionInfo")
            co_return json::object{
                {"sessionId", session_}
            };
        if (m == "getGlobalOption")
            co_return options(engine_.options());
        if (m == "getOption")
            co_return options(engine_.options(stringAt(p, 0)));
        if (m == "addUri" || m == "addMetalink")
        {
            auto global = std::make_shared<option::OptionStore>(engine_.options());
            global->remove(PrefId::gid);
            global->remove(PrefId::out);
            option::OptionStore opts(global);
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
                    if (p.size() > 2 && !engine_.options(id).getBool(PrefId::pause))
                        engine_.move(id, pos, "POS_SET");
                    if (pos < INT64_MAX)
                        ++pos;
                    result.emplace_back(id);
                }
                co_return result;
            }
            std::vector<std::string> urls;
            for (auto& u : p.at(0).as_array())
            {
                auto uri = boost::urls::parse_uri(u.as_string());
                if (!uri || uri->host().empty())
                    throw std::invalid_argument("Invalid download URI");
                auto scheme = util::toLowerAscii(uri->scheme());
                if (scheme != "http" && scheme != "https" && scheme != "ftp" && scheme != "ftps" &&
                    scheme != "sftp")
                    throw std::invalid_argument("Unsupported download protocol");
                urls.emplace_back(u.as_string());
            }
            if (p.size() > 2 && p[2].as_int64() < 0)
                throw std::invalid_argument("Negative position");
            auto gid = engine_.enqueue({std::move(urls), std::move(opts)});
            if (p.size() > 2 && !engine_.options(gid).getBool(PrefId::pause))
                engine_.move(gid, p[2].as_int64(), "POS_SET");
            co_return json::value(gid);
        }
        if (m == "changeGlobalOption" || m == "changeOption")
        {
            auto global = m == "changeGlobalOption";
            auto gid = global ? std::string{} : util::toLowerAscii(stringAt(p, 0));
            if (!global && gid.empty())
                throw std::invalid_argument("Expected GID");
            auto opts = engine_.options(gid);
            apply(opts, p.at(global ? 0 : 1).as_object(),
                  global
                      ? option::perm::change_global
                      : ([&]
                         {
                             for (const auto& s : engine_.snapshot())
                                 if (s.gid_.starts_with(gid) && s.state_ == DownloadState::active)
                                     return option::perm::change_active;
                             return option::perm::change_reserved;
                         })());
            engine_.setOptions(gid, std::move(opts));
            co_return "OK";
        }
        if (m == "changePosition")
            co_return engine_.move(stringAt(p, 0), p.at(1).as_int64(), stringAt(p, 2));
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
            uint64_t speed = 0;
            for (auto& s : list)
            {
                if (s.state_ == DownloadState::active)
                {
                    ++a;
                    speed += static_cast<uint64_t>(s.bytes_per_second_);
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
                {    "uploadSpeed",                                     "0"}
            };
        }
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
