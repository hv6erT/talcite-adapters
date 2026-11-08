#include "tal/testing.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include "talcite/address.hpp"
#include "talcite/listener.hpp"
#include "talcite/router.hpp"
#include "talcite/stream.hpp"
#include "talcite/udp.hpp"

#include "xml.hpp"

using namespace talcite;

// UPnP IGD on real XML: the description and the SOAP responses as miniupnpd writes them (a default
// namespace in the description, prefixes in the SOAP envelope, error 718 in UPnPError), read by
// pugixml. The talcite core tests this path on a stand-in for XML; here we see that the real parser
// gives a tree in which the router finds the service, the control URL, the external address and
// the error number.
namespace {

const net::Patience soon{8000};

const std::string description = R"(<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0" configId="1337">
  <specVersion><major>1</major><minor>1</minor></specVersion>
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Router</friendlyName>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
        <serviceId>urn:upnp-org:serviceId:L3Forwarding1</serviceId>
        <SCPDURL>/L3F.xml</SCPDURL>
        <controlURL>/ctl/L3F</controlURL>
        <eventSubURL>/evt/L3F</eventSubURL>
      </service>
    </serviceList>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <serviceList>
          <service>
            <serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
            <controlURL>/ctl/CmnIfCfg</controlURL>
          </service>
        </serviceList>
        <deviceList>
          <device>
            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
            <serviceList>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                <serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
                <SCPDURL>/WANIPCn.xml</SCPDURL>
                <controlURL>/ctl/IPConn</controlURL>
                <eventSubURL>/evt/IPConn</eventSubURL>
              </service>
            </serviceList>
          </device>
        </deviceList>
      </device>
    </deviceList>
  </device>
</root>
)";

const std::string conflict = R"(<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>
)";

const std::string added = R"(<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:AddPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/></s:Body></s:Envelope>
)";

const std::string address = R"(<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewExternalIPAddress>198.51.100.23</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>
)";

struct Desk {
    net::Stream plain;
    std::string kept;

    // Reads one HTTP request from the connection: the head up to the blank line, then a body of
    // Content-Length bytes; whatever came after it stays in `kept` for the next request. Each read
    // waits at most `soon`. Returns an empty string when the connection ends before a whole head
    // has arrived.
    std::string asked() {
        std::string head;

        for (;;) {
            if (const std::size_t at = kept.find("\r\n\r\n"); at != std::string::npos) {
                head = kept.substr(0, at + 4);
                kept.erase(0, at + 4);

                break;
            }

            const Bytes got = plain.read(4096, soon).get();

            if (got.empty()) return {};

            kept += text(got);
        }

        std::size_t much = 0;

        if (const std::size_t at = head.find("Content-Length: "); at != std::string::npos)
            much = std::stoul(head.substr(at + 16, head.find('\r', at) - at - 16));

        while (kept.size() < much) {
            const Bytes got = plain.read(4096, soon).get();

            if (got.empty()) break;

            kept += text(got);
        }

        std::string made = head + kept.substr(0, much);

        kept.erase(0, much);

        return made;
    }

    // Sends an HTTP response with the given status and an XML body, then closes the connection.
    void answered(int status, const std::string& body) {
        plain.write(bytes("HTTP/1.1 " + std::to_string(status) + " X\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nContent-Length: " +
                          std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body),
                    soon)
            .get();
        plain.close();
    }
};

// The next connection to the stand-in router, accepted within `soon`.
Desk accepted(const net::Listener& gate) { return Desk{gate.accept(soon).get(), {}}; }

}

TRIAL("Router: UPnP on real XML — the service, error 718, the external address") {
    const net::Udp pcp{net::Address::loopback(net::Family::four, 0)};
    const net::Udp ssdp{net::Address::loopback(net::Family::four, 0)};
    const net::Listener gate{net::Address::loopback(net::Family::four, 0)};

    net::Routing routing;

    routing.gateway = pcp.mine();
    routing.mine = net::Address{"127.0.0.1", 0};
    routing.discovery = ssdp.mine();
    routing.xml = Seam<Codec<xml::Document>>{adapters::pugixml::codec()};
    routing.patience = net::Patience{12000};

    const net::Router router{routing};

    auto opening = router.open(net::Carrier::tcp, 4000, std::chrono::seconds{3600});

    const net::Datagram search = ssdp.receive(1500, soon).get();

    ssdp.send(search.from,
              bytes("HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://127.0.0.1:" +
                    std::to_string(gate.mine().port()) + "/rootDesc.xml\r\nSERVER: miniupnpd/2.3\r\n\r\n"),
              soon)
        .get();

    Desk describing = accepted(gate);

    (void)describing.asked();
    describing.answered(200, description);

    Desk first = accepted(gate);

    OUGHT(first.asked().rfind("POST /ctl/IPConn HTTP/1.1\r\n", 0) == 0);
    first.answered(500, conflict);

    Desk second = accepted(gate);

    OUGHT(second.asked().find("<NewExternalPort>4000</NewExternalPort>") == std::string::npos);
    second.answered(200, added);

    Desk asking = accepted(gate);

    (void)asking.asked();
    asking.answered(200, address);

    const net::Opening one = std::move(opening).get();

    OUGHT(one.by == net::Opener::upnp);
    SAME(one.outside.text(), std::string{"198.51.100.23"});
    OUGHT(one.outside.port() != 4000);
}

// The description from a router is a stranger's text: a document nested deeper than the limit is
// refused with a message instead of overflowing the stack while it is converted to our tree.
TRIAL("XML: nesting from a stranger has a limit") {
    const Seam<Codec<xml::Document>> codec{adapters::pugixml::codec({8, 4096})};

    const auto nested = [](std::size_t much) {
        std::string made;

        for (std::size_t at = 0; at < much; ++at) made += "<a>";
        for (std::size_t at = 0; at < much; ++at) made += "</a>";

        return made;
    };

    (void)codec.decoded(bytes(nested(8)));

    for (const std::string& one : {nested(9), "<a>" + std::string(5000, 'x') + "</a>"}) {
        bool refused = false;

        try {
            (void)codec.decoded(bytes(one));
        } catch (const Refused&) {
            refused = true;
        }

        OUGHT(refused);
    }

    bool deep = false;

    try {
        (void)Seam<Codec<xml::Document>>{adapters::pugixml::codec()}.decoded(bytes(nested(100000)));
    } catch (const Refused&) {
        deep = true;
    }

    OUGHT(deep);
}
