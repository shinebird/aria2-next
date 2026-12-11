#pragma once
#include "core/DownloadEngine.hpp"

#include <boost/json.hpp>

namespace aria2_next::rpc
{
    namespace json = boost::json;
    struct Reply
    {
            json::value body;
            bool shutdown = false;
    };
    class Dispatcher
    {
        public:
            explicit Dispatcher(core::DownloadEngine& engine);
            boost::cobalt::promise<Reply> handle(json::value request);

        private:
            core::DownloadEngine& engine_;
            std::string session_;
            boost::cobalt::promise<json::value> invoke(std::string method, json::array params,
                                                       bool& shutdown, bool nested = false);
            boost::cobalt::promise<json::value> one(json::value request, bool& shutdown);
    };
    json::value parseXml(std::string_view body);
    std::string encodeXml(const json::value& response, bool multicall);
    class Server
    {
        public:
            explicit Server(core::DownloadEngine& engine);
            ~Server();
            void start();
            boost::cobalt::promise<void> asyncClose();
            struct State;

        private:
            void stop();
            std::shared_ptr<State> state_;
    };
} // namespace aria2_next::rpc
