#include "rpc/Rpc.hpp"

#include <charconv>
#include <memory>
#include <stdexcept>

#include <libxml/parser.h>
#include <libxml/tree.h>

namespace aria2_next::rpc
{
    namespace
    {
        using Node = xmlNode*;
        Node first(Node n) { return n ? xmlFirstElementChild(n) : nullptr; }
        Node next(Node n) { return n ? xmlNextElementSibling(n) : nullptr; }
        bool named(Node n, const char* name) { return n && xmlStrEqual(n->name, BAD_CAST name); }
        std::string content(Node n)
        {
            if (!n)
                throw std::invalid_argument("Missing XML element");
            std::unique_ptr<xmlChar, xmlFreeFunc> val(xmlNodeGetContent(n), xmlFree);
            return val ? reinterpret_cast<const char*>(val.get()) : "";
        }
        json::value readValue(Node v)
        {
            if (!named(v, "value"))
                throw std::invalid_argument("Expected value");
            auto t = first(v);
            if (!t || named(t, "string") || named(t, "base64"))
                return json::value(content(t ? t : v));
            if (named(t, "array"))
            {
                auto data = first(t);
                if (!named(data, "data"))
                    throw std::invalid_argument("Expected data");
                json::array a;
                for (auto n = first(data); n; n = next(n))
                    a.push_back(readValue(n));
                return a;
            }
            if (named(t, "struct"))
            {
                json::object o;
                for (auto n = first(t); n; n = next(n))
                {
                    auto key = first(n);
                    if (!named(n, "member") || !named(key, "name"))
                        throw std::invalid_argument("Invalid struct");
                    o[content(key)] = readValue(next(key));
                }
                return o;
            }
            auto s = content(t);
            if (named(t, "boolean") && (s == "0" || s == "1"))
                return s == "1";
            if (named(t, "int") || named(t, "i4") || named(t, "i8"))
            {
                int64_t x{};
                auto [end, err] = std::from_chars(s.data(), s.data() + s.size(), x);
                if (err == std::errc{} && end == s.data() + s.size())
                    return x;
            }
            throw std::invalid_argument("Unsupported XML-RPC value");
        }
        std::string escape(std::string_view s)
        {
            std::string out;
            for (char c : s)
            {
                if (c == '&')
                    out += "&amp;";
                else if (c == '<')
                    out += "&lt;";
                else if (c == '>')
                    out += "&gt;";
                else
                    out += c;
            }
            return out;
        }
        std::string encode(const json::value& v)
        {
            std::string data;
            if (v.is_object())
            {
                data = "<struct>";
                for (auto& [k, x] : v.as_object())
                    data += "<member><name>" + escape(k) + "</name>" + encode(x) + "</member>";
                data += "</struct>";
            }
            else if (v.is_array())
            {
                data = "<array><data>";
                for (auto& x : v.as_array())
                    data += encode(x);
                data += "</data></array>";
            }
            else if (v.is_string())
                data = "<string>" + escape(v.as_string()) + "</string>";
            else if (v.is_bool())
                data = v.as_bool() ? "<boolean>1</boolean>" : "<boolean>0</boolean>";
            else
                data = "<int>" + json::serialize(v) + "</int>";
            return "<value>" + data + "</value>";
        }
        json::value fault(const json::object& err)
        {
            return json::object{
                {  "faultCode",    err.at("code")},
                {"faultString", err.at("message")}
            };
        }
    } // namespace
    json::value parseXml(std::string_view body)
    {
        std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
            xmlReadMemory(body.data(), static_cast<int>(body.size()), nullptr, nullptr,
                          XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING),
            xmlFreeDoc);
        if (!doc || doc->intSubset || doc->extSubset)
            throw std::invalid_argument("Invalid XML-RPC document");
        auto root = xmlDocGetRootElement(doc.get()), name = first(root), params = next(name);
        if (!named(root, "methodCall") || !named(name, "methodName") ||
            (params && !named(params, "params")))
            throw std::invalid_argument("Invalid methodCall");
        json::array a;
        for (auto n = first(params); n; n = next(n))
        {
            if (!named(n, "param"))
                throw std::invalid_argument("Invalid param");
            a.push_back(readValue(first(n)));
        }
        return json::object{
            {"jsonrpc",         "2.0"},
            {     "id",             0},
            { "method", content(name)},
            { "params",  std::move(a)}
        };
    }
    std::string encodeXml(const json::value& response, bool multicall)
    {
        auto& o = response.as_object();
        std::string data;
        if (auto err = o.if_contains("error"))
            data = "<fault>" + encode(fault(err->as_object())) + "</fault>";
        else
        {
            auto result = o.at("result");
            if (multicall && result.is_array())
                for (auto& v : result.as_array())
                    if (v.is_object() && v.as_object().contains("code"))
                        v = fault(v.as_object());
            data = "<params><param>" + encode(result) + "</param></params>";
        }
        return "<?xml version=\"1.0\"?><methodResponse>" + data + "</methodResponse>";
    }
} // namespace aria2_next::rpc
