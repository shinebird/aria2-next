#include "protocol/bt/upnp/Protocol.hpp"

#include <array>
#include <charconv>
#include <format>
#include <memory>
#include <stdexcept>
#include <utility>

#include <boost/beast/core/string.hpp>
#include <boost/url.hpp>

#include <libxml/parser.h>

namespace aria2_next::bt::upnp
{
    namespace
    {
        constexpr std::string_view soap = "http://schemas.xmlsoap.org/soap/envelope/";
        constexpr std::string_view devices = "urn:schemas-upnp-org:device:";
        constexpr std::array services{
            std::string_view{"urn:schemas-upnp-org:service:WANIPConnection:2"},
            std::string_view{"urn:schemas-upnp-org:service:WANIPConnection:1"},
            std::string_view{"urn:schemas-upnp-org:service:WANPPPConnection:1"}};

        void require(bool valid)
        {
            if (!valid)
                throw std::runtime_error("Invalid gateway response");
        }

        auto trim(std::string_view value) -> std::string_view
        {
            auto first = value.find_first_not_of(" \t\r\n");
            return first == value.npos
                       ? std::string_view{}
                       : value.substr(first, value.find_last_not_of(" \t\r\n") - first + 1);
        }

        auto number(std::string_view value) -> unsigned
        {
            unsigned n{};
            const auto end = value.data() + value.size();
            const auto [ptr, ec] = std::from_chars(value.data(), end, n);
            require(ec == std::errc{} && ptr == end);
            return n;
        }

        auto text(const xmlChar* s) -> std::string_view
        {
            return s ? reinterpret_cast<const char*>(s) : "";
        }

        auto named(xmlNode* node, std::string_view name, std::string_view ns = {}) -> bool
        {
            return node && node->type == XML_ELEMENT_NODE && text(node->name) == name &&
                   (ns.empty() || (node->ns && text(node->ns->href) == ns));
        }

        using Document = std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)>;
        auto parse(std::string_view xml) -> Document
        {
            require(!xml.empty() && xml.size() <= 65536 && xml.find('\0') == xml.npos &&
                    xml.find("<!DOCTYPE") == xml.npos && xml.find("<!ENTITY") == xml.npos);
            int flags = XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;
#if LIBXML_VERSION >= 21300
            flags |= XML_PARSE_NO_XXE;
#endif
            Document doc(
                xmlReadMemory(xml.data(), static_cast<int>(xml.size()), nullptr, "UTF-8", flags),
                xmlFreeDoc);
            require(doc && !doc->intSubset && !doc->extSubset && xmlDocGetRootElement(doc.get()));
            return doc;
        }

        auto child(xmlNode* parent, std::string_view name, bool optional = false) -> xmlNode*
        {
            xmlNode* result{};
            for (auto* node = xmlFirstElementChild(parent); node;
                 node = xmlNextElementSibling(node))
                if (named(node, name))
                {
                    require(!result);
                    result = node;
                }
            require(optional || result);
            return result;
        }

        auto field(xmlNode* parent, std::string_view name, bool optional = false) -> std::string
        {
            auto* node = child(parent, name, optional);
            if (!node)
                return {};
            std::string value;
            for (auto* it = node->children; it; it = it->next)
            {
                require(it->type == XML_TEXT_NODE || it->type == XML_CDATA_SECTION_NODE);
                value += text(it->content);
            }
            if (name == "NewPortMappingDescription")
                return value;
            return std::string(trim(value));
        }

        auto device(xmlNode* node, std::string_view kind) -> bool
        {
            if (!named(node, "device"))
                return false;
            const auto name = field(node, "deviceType", true);
            std::string_view suffix = name;
            if (!suffix.starts_with(devices))
                return false;
            suffix.remove_prefix(devices.size());
            return suffix.starts_with(kind) && suffix.size() == kind.size() + 1 &&
                   (suffix.back() == '1' || suffix.back() == '2');
        }

        auto resolve(std::string_view base, std::string_view ref) -> std::string
        {
            require(!ref.empty() && ref.size() <= 2048);
            auto parsed = boost::urls::parse_uri_reference(ref);
            require(parsed.has_value());
            boost::urls::url result(base);
            require(result.resolve(*parsed).has_value());
            return std::string(result.buffer());
        }
    } // namespace

    auto location(std::string_view packet) -> std::string
    {
        require(packet.size() <= 4096 && packet.starts_with("HTTP/1.1 200 ") &&
                packet.ends_with("\r\n\r\n") && packet.find('\0') == packet.npos);
        std::string result;
        packet.remove_prefix(packet.find("\r\n") + 2);
        while (packet != "\r\n")
        {
            auto end = packet.find("\r\n");
            auto line = packet.substr(0, end);
            auto sep = line.find(':');
            require(sep != line.npos && sep != 0 && line.front() != ' ' && line.front() != '\t');
            if (boost::beast::iequals(trim(line.substr(0, sep)), "Location"))
            {
                require(result.empty());
                result = trim(line.substr(sep + 1));
                require(!result.empty() && result.size() <= 2048);
            }
            packet.remove_prefix(end + 2);
        }
        require(!result.empty());
        return result;
    }

    auto target(std::string_view url, std::string_view gateway) -> Target
    {
        auto parsed = boost::urls::parse_uri(url);
        require(url.size() <= 2048 && parsed && parsed->scheme_id() == boost::urls::scheme::http &&
                !parsed->has_userinfo() && !parsed->has_fragment() &&
                parsed->host_type() == boost::urls::host_type::ipv4 &&
                parsed->encoded_host() == gateway);
        const auto port = parsed->has_port() ? parsed->port_number() : std::uint16_t{80};
        require(port != 0);
        auto path = std::string(parsed->encoded_target());
        if (path.empty() || path.front() == '?')
            path.insert(path.begin(), '/');
        require(!path.starts_with("//"));
        return {std::string(parsed->encoded_authority()), std::move(path), port};
    }

    auto control(std::string_view xml, std::string_view url, std::string_view gateway) -> Control
    {
        auto doc = parse(xml);
        auto* root = xmlDocGetRootElement(doc.get());
        require(named(root, "root", "urn:schemas-upnp-org:device-1-0"));
        auto base = field(root, "URLBase", true);
        if (base.empty())
            base = url;
        (void)target(base, gateway);
        auto* igd = child(root, "device");
        require(device(igd, "InternetGatewayDevice:"));
        std::size_t rank = services.size();
        std::string path;
        for (auto* wan = xmlFirstElementChild(child(igd, "deviceList")); wan;
             wan = xmlNextElementSibling(wan))
        {
            if (!device(wan, "WANDevice:"))
                continue;
            for (auto* connection = xmlFirstElementChild(child(wan, "deviceList", true));
                 connection; connection = xmlNextElementSibling(connection))
            {
                if (!device(connection, "WANConnectionDevice:"))
                    continue;
                for (auto* item = xmlFirstElementChild(child(connection, "serviceList", true));
                     item; item = xmlNextElementSibling(item))
                {
                    if (!named(item, "service"))
                        continue;
                    auto type = field(item, "serviceType");
                    for (std::size_t i = 0; i < rank; ++i)
                        if (type == services[i])
                        {
                            rank = i;
                            path = field(item, "controlURL");
                        }
                }
            }
        }
        require(rank < services.size());
        return {target(resolve(base, path), gateway), std::string(services[rank])};
    }

    auto envelope(std::string_view service, std::string_view action, Key key,
                  std::string_view client, std::string_view owner) -> std::string
    {
        // All interpolated values are fixed protocol tokens, numeric addresses or hex digits.
        auto args = std::format("<NewRemoteHost/><NewExternalPort>{}</NewExternalPort>"
                                "<NewProtocol>{}</NewProtocol>",
                                key.port_, key.udp_ ? "UDP" : "TCP");
        if (action == add)
            args +=
                std::format("<NewInternalPort>{}</NewInternalPort>"
                            "<NewInternalClient>{}</NewInternalClient><NewEnabled>1</NewEnabled>"
                            "<NewPortMappingDescription>{}</NewPortMappingDescription>"
                            "<NewLeaseDuration>3600</NewLeaseDuration>",
                            key.port_, client, owner);
        return std::format("<?xml version=\"1.0\"?>"
                           "<s:Envelope xmlns:s=\"{0}\" "
                           "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
                           "<s:Body><u:{1} xmlns:u=\"{2}\">{3}</u:{1}></s:Body></s:Envelope>",
                           soap, action, service, args);
    }

    auto parseReply(unsigned status, std::string_view xml, std::string_view service,
                    std::string_view action) -> Reply
    {
        auto doc = parse(xml);
        auto* root = xmlDocGetRootElement(doc.get());
        require(named(root, "Envelope", soap));
        auto* body = child(root, "Body");
        require(named(body, "Body", soap));
        auto* response = xmlFirstElementChild(body);
        require(response && !xmlNextElementSibling(response));
        Reply out;
        if (status == 500)
        {
            require(named(response, "Fault", soap));
            auto* error = child(child(response, "detail"), "UPnPError");
            require(named(error, "UPnPError", "urn:schemas-upnp-org:control-1-0"));
            out.fault_ = number(field(error, "errorCode"));
            require(out.fault_ >= 400 && out.fault_ <= 899);
            return out;
        }
        require(status == 200 && named(response, std::string(action) + "Response", service));
        if (action == lookup)
        {
            out.client_ = field(response, "NewInternalClient");
            out.port_ = number(field(response, "NewInternalPort"));
            out.description_ = field(response, "NewPortMappingDescription");
            out.lease_ = number(field(response, "NewLeaseDuration"));
            auto enabled = field(response, "NewEnabled");
            out.enabled_ = enabled == "1" || enabled == "true" || enabled == "yes";
        }
        return out;
    }
} // namespace aria2_next::bt::upnp
