#pragma once

#include <QHostAddress>
#include <QList>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <optional>

// One router that answered a discovery probe.
struct Node {
    QString vendor;
    QString product;
    QString ssid;
    QString ip;
    QString mask;
    QString mac;
    QString firmware;
    // The name the device gives itself: an AiMesh location, a hostname, a UPnP friendly name.
    QString printer;
    // A web page published on the LAN, when the device included one.
    QString url;
    // 1 router, 2 repeater, 3 access point, 4 hotspot. 0 when the protocol has no mode.
    int mode = 0;
    // "main" or "node" when this SSID has a controller and sw_mode 2 units.
    // A sw_mode 2 unit with no controller on its SSID stays unmarked: a repeater.
    QString meshRole;
};

// A get-info response, or nothing when the packet is not one.
std::optional<Node> parseDiscoveryReply(const QByteArray &packet, const QHostAddress &from);

// Ubiquiti's UDP discovery reply (UniFi, AmpliFi, EdgeRouter). Nothing for a probe or a short packet.
std::optional<Node> parseUbiquitiReply(const QByteArray &packet, const QHostAddress &from);

// A MikroTik neighbor-discovery reply. Nothing when the packet is not one.
std::optional<Node> parseMndpReply(const QByteArray &packet, const QHostAddress &from);

// The parts of an SSDP response the search keeps. Empty when the datagram is not an HTTP 200.
struct SsdpNotice {
    QString location;
    QString server;
    QString searchTarget;
};

std::optional<SsdpNotice> parseSsdpResponse(const QByteArray &datagram);

// A UPnP device description. location is the URL it was read from, so a relative
// presentation page can be resolved. The address is whoever answered the search.
std::optional<Node> parseDescription(const QByteArray &xml, const QString &location, const QHostAddress &from);

// A router we could not read a description for, named from the SSDP headers.
std::optional<Node> nodeFromSsdp(const SsdpNotice &notice, const QHostAddress &from);

// True for an http(s) page on a private address or a local name. Public hosts are not.
bool isLanPage(const QUrl &url);

// This computer's LAN addresses. An address on the default route wins, so a
// tunnel or a second interface does not crowd the footer.
QStringList localLanAddresses();

// Adds the device, or fills gaps on the one already found at this MAC or address.
// An ASUS discovery reply keeps the mesh fields and still takes a page the other found.
void absorbNode(QList<Node> &nodes, Node incoming);

// Marks the access point or router as "main", and the repeaters on the same
// SSID as "node". A device on its own keeps an empty role.
void assignMeshRoles(QList<Node> &nodes);

enum class ScanError { None, PortBusy };

struct ScanOutcome {
    QList<Node> nodes;
    ScanError error = ScanError::None;
    // Interfaces that could not be searched, by name. Empty when every LAN
    // interface was asked.
    QStringList skipped;
};

// Asks the LAN for routers and collects the replies. Blocks.
ScanOutcome scanLan();
