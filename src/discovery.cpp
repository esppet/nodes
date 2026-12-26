#include "discovery.h"

#include <QFile>
#include <QHash>
#include <QSet>
#include <QXmlStreamReader>

#include <QtEndian>

#include <functional>

#include <algorithm>
#include <chrono>
#include <cstring>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

constexpr int kHeader = 8;
constexpr int kPrinter = 0;
constexpr int kSsid = 128;
constexpr int kMask = 160;
constexpr int kProduct = 192;
constexpr int kFirmware = 224;
constexpr int kMac = 241;
constexpr int kMode = 247;
constexpr int kBody = kMode + 1;

QString field(const QByteArray &packet, int offset, int length) {
    const QByteArray slice = packet.mid(offset, length);
    const int end = slice.indexOf('\0');
    return QString::fromLatin1(end < 0 ? slice : slice.left(end)).trimmed();
}

QString formatMac(const QByteArray &bytes) {
    if (bytes.size() < 6)
        return {};
    QString mac;
    bool any = false;
    for (int i = 0; i < 6; ++i) {
        const auto byte = static_cast<quint8>(bytes.at(i));
        any = any || byte != 0;
        if (i)
            mac += QLatin1Char(':');
        mac += QStringLiteral("%1").arg(byte, 2, 16, QLatin1Char('0')).toUpper();
    }
    return any ? mac : QString();
}

QString clip(const QString &text) {
    const QString trimmed = text.trimmed();
    return trimmed.size() > 80 ? trimmed.left(80) : trimmed;
}

// Printable text only, so a binary TLV never becomes a name.
QString textField(const QByteArray &value) {
    const int end = value.indexOf('\0');
    const QByteArray slice = end < 0 ? value : value.left(end);
    if (slice.isEmpty())
        return {};
    for (int i = 0; i < slice.size(); ++i) {
        const auto byte = static_cast<quint8>(slice.at(i));
        if (byte < 32 || byte > 126)
            return {};
    }
    return clip(QString::fromLatin1(slice));
}

QString ipv4(const QByteArray &bytes, int offset) {
    if (bytes.size() < offset + 4)
        return {};
    const quint32 address = (quint32(static_cast<quint8>(bytes.at(offset))) << 24)
        | (quint32(static_cast<quint8>(bytes.at(offset + 1))) << 16)
        | (quint32(static_cast<quint8>(bytes.at(offset + 2))) << 8)
        | quint32(static_cast<quint8>(bytes.at(offset + 3)));
    if (address == 0)
        return {};
    return QHostAddress(address).toString();
}

bool isPrivateIpv4(const QHostAddress &address) {
    if (address.protocol() != QAbstractSocket::IPv4Protocol)
        return false;
    const quint32 ip = address.toIPv4Address();
    const quint8 a = static_cast<quint8>(ip >> 24);
    const quint8 b = static_cast<quint8>((ip >> 16) & 0xff);
    if (a == 10)
        return true;
    if (a == 172 && b >= 16 && b <= 31)
        return true;
    if (a == 192 && b == 168)
        return true;
    if (a == 169 && b == 254)
        return true;
    // Carrier-grade NAT, which some gateways use on the inside.
    if (a == 100 && b >= 64 && b <= 127)
        return true;
    return false;
}

// A short brand when the text names one, otherwise the text itself.
// knownOnly leaves an unrecognized server banner unnamed.
QString brand(const QString &text, bool knownOnly) {
    const QString trimmed = text.trimmed();
    if (trimmed.isEmpty())
        return {};
    static const struct {
        const char *needle;
        const char *name;
    } known[] = {
        {"tp-link", "TP-Link"},
        {"tplink", "TP-Link"},
        {"mercusys", "Mercusys"},
        {"d-link", "D-Link"},
        {"dlink", "D-Link"},
        {"gl.inet", "GL.iNet"},
        {"gl-inet", "GL.iNet"},
        {"glinet", "GL.iNet"},
        {"linksys", "Linksys"},
        {"netgear", "Netgear"},
        {"ubiquiti", "Ubiquiti"},
        {"ubnt", "Ubiquiti"},
        {"mikrotik", "MikroTik"},
        {"fritz", "AVM"},
        {"avm", "AVM"},
        {"asus", "ASUS"},
        {"huawei", "Huawei"},
        {"zyxel", "Zyxel"},
        {"xiaomi", "Xiaomi"},
        {"redmi", "Xiaomi"},
        {"keenetic", "Keenetic"},
        {"tenda", "Tenda"},
        {"belkin", "Belkin"},
        {"arris", "Arris"},
        {"synology", "Synology"},
        {"pfsense", "pfSense"},
        {"opnsense", "OPNsense"},
        {"openwrt", "OpenWrt"},
        {"draytek", "DrayTek"},
        {"peplink", "Peplink"},
        {"teltonika", "Teltonika"},
        {"sagemcom", "Sagemcom"},
        {"sagem", "Sagemcom"},
        {"sercomm", "Sercomm"},
        {"technicolor", "Technicolor"},
        {"arcadyan", "Arcadyan"},
        {"actiontec", "Actiontec"},
        {"hitron", "Hitron"},
        {"netcomm", "NetComm"},
        {"comtrend", "Comtrend"},
        {"fiberhome", "FiberHome"},
        {"totolink", "TOTOLINK"},
        {"wavlink", "Wavlink"},
        {"engenius", "EnGenius"},
        {"grandstream", "Grandstream"},
        {"cambium", "Cambium"},
        {"ruijie", "Ruijie"},
        {"reyee", "Reyee"},
        {"buffalo", "Buffalo"},
        {"sitecom", "Sitecom"},
        {"devolo", "devolo"},
        {"motorola", "Motorola"},
        {"cisco", "Cisco"},
        {"eero", "eero"},
        {"google", "Google"},
        {"nokia", "Nokia"},
        {"zte", "ZTE"},
        {"humax", "Humax"},
        {"compal", "Compal"},
        {"cudy", "Cudy"},
        {"apple", "Apple"},
    };
    for (const auto &item : known)
        if (trimmed.contains(QLatin1String(item.needle), Qt::CaseInsensitive))
            return QString::fromLatin1(item.name);
    if (knownOnly)
        return {};
    return clip(trimmed);
}

bool skipInterface(const QString &name) {
    const QString lower = name.toLower();
    return lower == QLatin1String("lo") || lower.startsWith(QLatin1String("tailscale"))
        || lower.startsWith(QLatin1String("docker")) || lower.startsWith(QLatin1String("br-"))
        || lower.startsWith(QLatin1String("veth")) || lower.startsWith(QLatin1String("virbr"))
        || lower.startsWith(QLatin1String("zt")) || lower.startsWith(QLatin1String("wg"))
        || lower.startsWith(QLatin1String("tun")) || lower.startsWith(QLatin1String("tap"))
        || lower.startsWith(QLatin1String("vmnet")) || lower.startsWith(QLatin1String("vbox"));
}

struct Destination {
    QByteArray device;
    in_addr_t address = 0;
    in_addr_t netmask = 0;
    in_addr_t directed = 0;
};

QList<Destination> lanDestinations() {
    QList<Destination> destinations;
    ifaddrs *interfaces = nullptr;
    if (getifaddrs(&interfaces) != 0)
        return destinations;
    for (ifaddrs *iface = interfaces; iface; iface = iface->ifa_next) {
        if (!iface->ifa_addr || iface->ifa_addr->sa_family != AF_INET)
            continue;
        if (!iface->ifa_name || skipInterface(QString::fromLatin1(iface->ifa_name)))
            continue;
        if ((iface->ifa_flags & IFF_UP) == 0 || (iface->ifa_flags & IFF_BROADCAST) == 0)
            continue;
        Destination destination;
        destination.device = QByteArray(iface->ifa_name);
        destination.address = reinterpret_cast<sockaddr_in *>(iface->ifa_addr)->sin_addr.s_addr;
        if (iface->ifa_netmask && iface->ifa_netmask->sa_family == AF_INET)
            destination.netmask = reinterpret_cast<sockaddr_in *>(iface->ifa_netmask)->sin_addr.s_addr;
        if (iface->ifa_broadaddr && iface->ifa_broadaddr->sa_family == AF_INET)
            destination.directed = reinterpret_cast<sockaddr_in *>(iface->ifa_broadaddr)->sin_addr.s_addr;
        // Some interfaces, including a veth, report the address itself as the
        // broadcast. The subnet broadcast is what a discovery query needs.
        if ((destination.directed == 0 || destination.directed == destination.address)
            && destination.netmask != 0 && destination.netmask != htonl(0xffffffff))
            destination.directed = (destination.address & destination.netmask) | ~destination.netmask;
        destinations.append(destination);
    }
    freeifaddrs(interfaces);
    return destinations;
}

QByteArray deviceFor(const QList<Destination> &destinations, const QHostAddress &address) {
    if (address.protocol() != QAbstractSocket::IPv4Protocol)
        return {};
    const in_addr_t target = htonl(address.toIPv4Address());
    for (const Destination &destination : destinations) {
        if (destination.netmask == 0)
            continue;
        if ((target & destination.netmask) == (destination.address & destination.netmask))
            return destination.device;
    }
    return {};
}

sockaddr_in endpoint(in_addr_t address, quint16 port) {
    sockaddr_in destination = {};
    destination.sin_family = AF_INET;
    destination.sin_port = htons(port);
    destination.sin_addr.s_addr = address;
    return destination;
}

sockaddr_in toIp(const QHostAddress &address, quint16 port) {
    return endpoint(htonl(address.toIPv4Address()), port);
}

struct Opened {
    int fd = -1;
    bool busy = false;
};

struct Sockets {
    QList<int> fds;
    ~Sockets() {
        for (int fd : fds)
            ::close(fd);
    }
    void add(int fd) {
        if (fd >= 0)
            fds.append(fd);
    }
};

Opened openUdp(quint16 port, bool broadcast, bool multicast, in_addr_t address = 0) {
    Opened opened;
    opened.fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (opened.fd < 0)
        return opened;
    const int reuse = 1;
    ::setsockopt(opened.fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof reuse);
#ifdef SO_REUSEPORT
    ::setsockopt(opened.fd, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof reuse);
#endif
    if (broadcast) {
        const int enabled = 1;
        ::setsockopt(opened.fd, SOL_SOCKET, SO_BROADCAST, &enabled, sizeof enabled);
    }
    if (multicast) {
        const int ttl = 2;
        ::setsockopt(opened.fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
    }
    const int flags = ::fcntl(opened.fd, F_GETFL, 0);
    if (flags >= 0)
        ::fcntl(opened.fd, F_SETFL, flags | O_NONBLOCK);
    const sockaddr_in local = endpoint(address == 0 ? htonl(INADDR_ANY) : address, port);
    if (::bind(opened.fd, reinterpret_cast<const sockaddr *>(&local), sizeof local) < 0) {
        ::close(opened.fd);
        opened.fd = -1;
        opened.busy = port != 0;
    }
    return opened;
}

// SO_BINDTODEVICE needs CAP_NET_RAW. A normal user can still send from one
// interface by binding the socket to that interface's address.
bool bindDevice(int fd, const QByteArray &name) {
    if (fd < 0)
        return false;
    if (name.isEmpty())
        return ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "", 0) == 0;
    return ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, name.constData(), static_cast<socklen_t>(name.size() + 1)) == 0;
}

bool bindAddress(int fd, in_addr_t address) {
    if (fd < 0 || address == 0)
        return false;
    const sockaddr_in local = endpoint(address, 0);
    return ::bind(fd, reinterpret_cast<const sockaddr *>(&local), sizeof local) == 0;
}

in_addr_t addressFor(const QList<Destination> &destinations, const QByteArray &device) {
    for (const Destination &destination : destinations)
        if (destination.device == device)
            return destination.address;
    return 0;
}

void useInterface(int fd, in_addr_t address) {
    in_addr iface = {};
    iface.s_addr = address;
    ::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &iface, sizeof iface);
}

void sendTo(int fd, const sockaddr_in &destination, const QByteArray &payload) {
    if (fd < 0 || payload.isEmpty())
        return;
    ::sendto(fd, payload.constData(), static_cast<size_t>(payload.size()), MSG_NOSIGNAL,
             reinterpret_cast<const sockaddr *>(&destination), sizeof destination);
}

void joinGroup(int fd, in_addr_t group, in_addr_t iface) {
    ip_mreqn membership = {};
    membership.imr_multiaddr.s_addr = group;
    membership.imr_address.s_addr = iface;
    ::setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &membership, sizeof membership);
}

int rank(const Node &node) {
    if (node.meshRole == QLatin1String("main"))
        return 0;
    if (node.meshRole == QLatin1String("node"))
        return 1;
    return 2;
}

QString chooseIp(const QString &announced, const QHostAddress &from) {
    if (isLanPage(QUrl(QStringLiteral("http://") + announced)))
        return announced;
    if (from.protocol() == QAbstractSocket::IPv4Protocol)
        return from.toString();
    return announced;
}

// /proc/net/route prints addresses as little-endian hex. The result is ready for sin_addr.
in_addr_t routeWord(const QByteArray &hex) {
    bool ok = false;
    const quint32 word = hex.trimmed().toUInt(&ok, 16);
    if (!ok)
        return 0;
    unsigned char bytes[4];
    qToLittleEndian(word, bytes);
    in_addr_t address = 0;
    std::memcpy(&address, bytes, sizeof address);
    return address;
}

// One default gateway per interface. An EdgeRouter answers a probe sent to its
// own address and stays quiet when the same probe is only broadcast.
QList<in_addr_t> defaultGateways(const QByteArray &device) {
    QList<in_addr_t> found;
    QFile route(QStringLiteral("/proc/net/route"));
    if (!route.open(QIODevice::ReadOnly))
        return found;
    route.readLine();
    while (!route.atEnd()) {
        const QList<QByteArray> parts = route.readLine().trimmed().split('\t');
        if (parts.size() < 3 || parts.at(0) != device || routeWord(parts.at(1)) != 0)
            continue;
        const in_addr_t gateway = routeWord(parts.at(2));
        if (gateway != 0)
            found.append(gateway);
    }
    return found;
}

QString chooseUbiquitiIp(const QStringList &announced, const QHostAddress &from) {
    // The address that answered is the one the web page is on. A later TLV can
    // name another interface of the same router.
    if (from.protocol() == QAbstractSocket::IPv4Protocol) {
        const QString source = from.toString();
        if (isLanPage(QUrl(QStringLiteral("http://") + source)))
            return source;
    }
    for (const QString &ip : announced)
        if (isLanPage(QUrl(QStringLiteral("http://") + ip)))
            return ip;
    if (!announced.isEmpty())
        return announced.first();
    if (from.protocol() == QAbstractSocket::IPv4Protocol)
        return from.toString();
    return {};
}

// Reads one private http URL and returns the body of a 200, capped, or nothing.
// The device name keeps a policy route from sending the request out the wrong interface.
QByteArray httpGet(const QUrl &url, std::chrono::steady_clock::time_point deadline, const QByteArray &device,
                   in_addr_t localAddress) {
    if (url.scheme() != QLatin1String("http"))
        return {};
    const QHostAddress host(url.host());
    if (!isPrivateIpv4(host))
        return {};
    if (!url.userName().isEmpty() || !url.password().isEmpty())
        return {};

    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return {};
    struct Guard {
        int fd;
        ~Guard() { ::close(fd); }
    } guard{fd};

    if (!device.isEmpty() && !bindDevice(fd, device))
        bindAddress(fd, localAddress);
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    const auto remaining = [&] {
        return static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count());
    };
    const auto wait = [&](short events) {
        while (true) {
            const int left = remaining();
            if (left <= 0)
                return 0;
            pollfd ready = {fd, events, 0};
            const int result = ::poll(&ready, 1, left);
            if (result < 0 && errno == EINTR)
                continue;
            return result;
        }
    };

    const sockaddr_in remote = toIp(host, static_cast<quint16>(url.port(80)));
    if (::connect(fd, reinterpret_cast<const sockaddr *>(&remote), sizeof remote) < 0 && errno != EINPROGRESS)
        return {};
    if (wait(POLLOUT) <= 0)
        return {};
    int error = 0;
    socklen_t length = sizeof error;
    ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length);
    if (error != 0)
        return {};

    QByteArray path = url.toEncoded(QUrl::RemoveScheme | QUrl::RemoveAuthority | QUrl::RemoveFragment);
    if (path.isEmpty())
        path = "/";
    const QByteArray request = QByteArray("GET ") + path
        + " HTTP/1.0\r\nHost: " + host.toString().toLatin1() + "\r\nConnection: close\r\nAccept: text/xml, */*\r\n\r\n";
    int sent = 0;
    while (sent < request.size()) {
        if (wait(POLLOUT) <= 0)
            return {};
        const ssize_t wrote = ::send(fd, request.constData() + sent, static_cast<size_t>(request.size() - sent), MSG_NOSIGNAL);
        if (wrote < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                continue;
            return {};
        }
        sent += static_cast<int>(wrote);
    }

    QByteArray response;
    while (response.size() < 65536) {
        if (wait(POLLIN) <= 0)
            break;
        char buffer[4096];
        const ssize_t got = ::recv(fd, buffer, sizeof buffer, 0);
        if (got < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                continue;
            break;
        }
        if (got == 0)
            break;
        response.append(buffer, static_cast<int>(got));
    }

    const int split = response.indexOf("\r\n\r\n");
    if (split < 12)
        return {};
    const QByteArray head = response.left(split);
    // HTTP/1.0 and HTTP/1.1 both put the status code at the same place. Redirects are not followed.
    if (!head.startsWith("HTTP/1.") || head.mid(9, 3) != "200")
        return {};
    return response.mid(split + 4);
}

struct FoundDevice {
    QString type;
    QString friendly;
    QString manufacturer;
    QString model;
    QString presentation;
    int score = 0;
};

int deviceScore(const FoundDevice &device) {
    int score = 0;
    const QString type = device.type.toLower();
    if (type.contains(QLatin1String("internetgateway")) || type.contains(QLatin1String("wandevice"))
        || type.contains(QLatin1String("wlan")) || type.contains(QLatin1String("wfa"))
        || type.contains(QLatin1String("dslforum")))
        score += 2;
    if (!device.friendly.isEmpty() || !device.model.isEmpty())
        score += 1;
    return score;
}

} // namespace

QStringList localLanAddresses() {
    QStringList preferred;
    QStringList others;
    QStringList linkLocal;
    for (const Destination &destination : lanDestinations()) {
        const QHostAddress address(ntohl(destination.address));
        if (!isPrivateIpv4(address))
            continue;
        const QString text = address.toString();
        const quint32 ip = address.toIPv4Address();
        // 169.254/16 is a fallback when DHCP has not answered. Show it only then.
        QStringList *bucket = &others;
        if ((ip & 0xffff0000) == 0xa9fe0000)
            bucket = &linkLocal;
        else if (!defaultGateways(destination.device).isEmpty())
            bucket = &preferred;
        if (!bucket->contains(text))
            bucket->append(text);
    }
    if (!preferred.isEmpty())
        return preferred;
    if (!others.isEmpty())
        return others;
    return linkLocal;
}

bool isLanPage(const QUrl &url) {
    if (!url.isValid())
        return false;
    if (url.scheme() != QLatin1String("http") && url.scheme() != QLatin1String("https"))
        return false;
    if (!url.userName().isEmpty() || !url.password().isEmpty())
        return false;
    const QString host = url.host().toLower();
    if (host.isEmpty() || host.endsWith(QLatin1Char('.')))
        return false;
    const QHostAddress address(host);
    if (address.protocol() == QAbstractSocket::IPv4Protocol)
        return isPrivateIpv4(address);
    if (address.protocol() == QAbstractSocket::IPv6Protocol)
        return false;
    // A single label, or a name under a suffix that is not a public registry.
    if (!host.contains(QLatin1Char('.')))
        return true;
    static const char *suffixes[] = {".local", ".lan", ".home", ".internal", ".box", ".home.arpa", ".localdomain"};
    for (const char *suffix : suffixes) {
        const QString ending = QString::fromLatin1(suffix);
        if (host.endsWith(ending) && host.size() > ending.size())
            return true;
    }
    return false;
}

std::optional<Node> parseDiscoveryReply(const QByteArray &packet, const QHostAddress &from) {
    if (packet.size() < kHeader + kBody)
        return std::nullopt;
    // 0x0C is the discovery service. 0x16 is a response; a 0x15 is our own query
    // coming back off the broadcast.
    if (static_cast<quint8>(packet.at(0)) != 0x0C || static_cast<quint8>(packet.at(1)) != 0x16)
        return std::nullopt;
    if (from.protocol() != QAbstractSocket::IPv4Protocol)
        return std::nullopt;

    Node node;
    node.vendor = QStringLiteral("ASUS");
    node.printer = field(packet, kHeader + kPrinter, 128);
    node.ssid = field(packet, kHeader + kSsid, 32);
    node.mask = field(packet, kHeader + kMask, 32);
    node.product = field(packet, kHeader + kProduct, 32);
    node.firmware = field(packet, kHeader + kFirmware, 16);
    node.mac = formatMac(packet.mid(kHeader + kMac, 6));
    node.mode = static_cast<quint8>(packet.at(kHeader + kMode));
    node.ip = from.toString();
    if (node.mac.isEmpty() && node.product.isEmpty())
        return std::nullopt;
    return node;
}

std::optional<Node> parseUbiquitiReply(const QByteArray &packet, const QHostAddress &from) {
    // version, command, then a big-endian length. A probe is four bytes and has no TLVs.
    if (packet.size() < 6)
        return std::nullopt;
    const auto version = static_cast<quint8>(packet.at(0));
    if (version > 2)
        return std::nullopt;
    int length = (static_cast<quint8>(packet.at(2)) << 8) | static_cast<quint8>(packet.at(3));
    int end = 4 + length;
    if (length < 2 || end > packet.size())
        end = packet.size();

    QString mac;
    QStringList announced;
    QString firmware;
    QString hostname;
    QString platform;
    QString ssid;
    QString model;
    for (int offset = 4; offset + 3 <= end;) {
        const auto type = static_cast<quint8>(packet.at(offset));
        const int size = (static_cast<quint8>(packet.at(offset + 1)) << 8) | static_cast<quint8>(packet.at(offset + 2));
        offset += 3;
        if (size < 0 || offset + size > end)
            break;
        const QByteArray value = packet.mid(offset, size);
        offset += size;
        // 0x06 username, 0x07 salt, and 0x08 challenge are credentials. They are never stored.
        if (type == 0x06 || type == 0x07 || type == 0x08)
            continue;
        if (type == 0x01 && mac.isEmpty())
            mac = formatMac(value);
        else if (type == 0x02 && value.size() >= 10) {
            if (mac.isEmpty())
                mac = formatMac(value);
            const QString address = ipv4(value, 6);
            if (!address.isEmpty())
                announced.append(address);
        } else if (type == 0x03)
            firmware = textField(value);
        else if (type == 0x0b)
            hostname = textField(value);
        else if (type == 0x0c)
            platform = textField(value);
        else if (type == 0x0d)
            ssid = textField(value);
        else if ((type == 0x14 || type == 0x15) && model.isEmpty())
            model = textField(value);
    }

    if (mac.isEmpty() && announced.isEmpty() && platform.isEmpty() && hostname.isEmpty())
        return std::nullopt;
    Node node;
    node.vendor = QStringLiteral("Ubiquiti");
    node.product = !platform.isEmpty() ? platform : model;
    node.printer = hostname;
    node.firmware = firmware;
    node.ssid = ssid;
    node.mac = mac;
    node.ip = chooseUbiquitiIp(announced, from);
    if (node.ip.isEmpty())
        return std::nullopt;
    return node;
}

std::optional<Node> parseMndpReply(const QByteArray &packet, const QHostAddress &from) {
    // Four-byte little-endian sequence, then big-endian type and length.
    // The first TLV of a real reply is the MAC. Our own four zero bytes are not one.
    if (packet.size() < 14)
        return std::nullopt;
    const int macType = (static_cast<quint8>(packet.at(4)) << 8) | static_cast<quint8>(packet.at(5));
    const int macLength = (static_cast<quint8>(packet.at(6)) << 8) | static_cast<quint8>(packet.at(7));
    if (macType != 1 || macLength != 6)
        return std::nullopt;

    QString mac;
    QString identity;
    QString version;
    QString platform;
    QString board;
    QString announced;
    for (int offset = 4; offset + 4 <= packet.size();) {
        const int type = (static_cast<quint8>(packet.at(offset)) << 8) | static_cast<quint8>(packet.at(offset + 1));
        const int size = (static_cast<quint8>(packet.at(offset + 2)) << 8) | static_cast<quint8>(packet.at(offset + 3));
        offset += 4;
        if (size < 0 || offset + size > packet.size())
            break;
        const QByteArray value = packet.mid(offset, size);
        offset += size;
        if (type == 1)
            mac = formatMac(value);
        else if (type == 5)
            identity = textField(value);
        else if (type == 7)
            version = textField(value);
        else if (type == 8)
            platform = textField(value);
        else if (type == 12)
            board = textField(value);
        else if (type == 17 && value.size() >= 4)
            announced = ipv4(value, 0);
    }

    if (mac.isEmpty())
        return std::nullopt;
    Node node;
    node.vendor = QStringLiteral("MikroTik");
    node.product = !board.isEmpty() ? board : platform;
    node.printer = identity;
    node.firmware = version;
    node.mac = mac;
    node.ip = chooseIp(announced, from);
    if (node.ip.isEmpty())
        return std::nullopt;
    return node;
}

std::optional<SsdpNotice> parseSsdpResponse(const QByteArray &datagram) {
    if (datagram.size() < 12)
        return std::nullopt;
    const int split = datagram.indexOf("\r\n");
    const QByteArray status = split < 0 ? datagram : datagram.left(split);
    if (!status.startsWith("HTTP/1.") || !status.contains(" 200"))
        return std::nullopt;

    SsdpNotice notice;
    int lineStart = split + 2;
    while (lineStart < datagram.size()) {
        int lineEnd = datagram.indexOf("\r\n", lineStart);
        if (lineEnd < 0)
            lineEnd = datagram.size();
        const QByteArray line = datagram.mid(lineStart, lineEnd - lineStart);
        lineStart = lineEnd + 2;
        if (line.isEmpty())
            break;
        const int colon = line.indexOf(':');
        if (colon <= 0)
            continue;
        const QString name = QString::fromLatin1(line.left(colon)).trimmed().toLower();
        const QString value = QString::fromLatin1(line.mid(colon + 1)).trimmed();
        if (name == QLatin1String("location") && notice.location.isEmpty())
            notice.location = value;
        else if (name == QLatin1String("server") && notice.server.isEmpty())
            notice.server = value;
        else if (name == QLatin1String("st") && notice.searchTarget.isEmpty())
            notice.searchTarget = value;
    }
    if (notice.location.isEmpty())
        return std::nullopt;
    return notice;
}

std::optional<Node> parseDescription(const QByteArray &xml, const QString &location, const QHostAddress &from) {
    if (xml.isEmpty() || from.protocol() != QAbstractSocket::IPv4Protocol)
        return std::nullopt;
    QXmlStreamReader reader(xml);
    QList<FoundDevice> open;
    FoundDevice best;
    bool any = false;
    while (!reader.atEnd()) {
        const auto token = reader.readNext();
        if (token == QXmlStreamReader::StartElement) {
            const QString name = reader.name().toString();
            if (name == QLatin1String("device")) {
                open.append(FoundDevice{});
                continue;
            }
            if (open.isEmpty())
                continue;
            FoundDevice &top = open.last();
            QString *field = nullptr;
            if (name == QLatin1String("deviceType"))
                field = &top.type;
            else if (name == QLatin1String("friendlyName"))
                field = &top.friendly;
            else if (name == QLatin1String("manufacturer"))
                field = &top.manufacturer;
            else if (name == QLatin1String("modelName"))
                field = &top.model;
            else if (name == QLatin1String("presentationURL"))
                field = &top.presentation;
            if (field && field->isEmpty())
                *field = clip(reader.readElementText(QXmlStreamReader::SkipChildElements));
        } else if (token == QXmlStreamReader::EndElement && reader.name() == QLatin1String("device") && !open.isEmpty()) {
            FoundDevice done = open.takeLast();
            done.score = deviceScore(done);
            if (!any || done.score >= best.score) {
                best = done;
                any = done.score > 0;
            }
        }
    }
    if (!any)
        return std::nullopt;

    Node node;
    node.vendor = brand(best.manufacturer, false);
    node.product = best.model;
    node.printer = best.friendly;
    node.ip = from.toString();
    if (!best.presentation.isEmpty()) {
        const QUrl resolved = QUrl(location).resolved(QUrl(best.presentation));
        if (isLanPage(resolved))
            node.url = resolved.toString(QUrl::RemoveFragment);
    }
    if (node.vendor.isEmpty() && node.product.isEmpty() && node.printer.isEmpty())
        return std::nullopt;
    return node;
}

std::optional<Node> nodeFromSsdp(const SsdpNotice &notice, const QHostAddress &from) {
    if (notice.location.isEmpty() || from.protocol() != QAbstractSocket::IPv4Protocol)
        return std::nullopt;
    Node node;
    node.ip = from.toString();
    node.vendor = brand(notice.server, true);
    if (node.vendor.isEmpty())
        node.vendor = QStringLiteral("UPnP");
    return node;
}

void absorbNode(QList<Node> &nodes, Node incoming) {
    incoming.mac = incoming.mac.toUpper();
    int byMac = -1;
    int byIp = -1;
    for (int i = 0; i < nodes.size(); ++i) {
        if (byMac < 0 && !incoming.mac.isEmpty() && nodes[i].mac.compare(incoming.mac, Qt::CaseInsensitive) == 0)
            byMac = i;
        if (byIp < 0 && !incoming.ip.isEmpty() && nodes[i].ip == incoming.ip)
            byIp = i;
    }
    const int found = byMac >= 0 ? byMac : byIp;
    if (found < 0) {
        nodes.append(incoming);
        return;
    }

    Node &have = nodes[found];
    const auto fill = [](QString &dst, const QString &src) {
        if (dst.isEmpty())
            dst = src;
    };
    // The ASUS reply is what carries the mesh mode, so it wins the identity and keeps a page already found.
    if (incoming.vendor == QLatin1String("ASUS") && incoming.mode != 0) {
        const QString url = !have.url.isEmpty() ? have.url : incoming.url;
        const QString printer = !incoming.printer.isEmpty() ? incoming.printer : have.printer;
        const QString product = !incoming.product.isEmpty() ? incoming.product : have.product;
        const QString firmware = !incoming.firmware.isEmpty() ? incoming.firmware : have.firmware;
        const QString ssid = !incoming.ssid.isEmpty() ? incoming.ssid : have.ssid;
        const QString mask = !incoming.mask.isEmpty() ? incoming.mask : have.mask;
        const QString mac = !incoming.mac.isEmpty() ? incoming.mac : have.mac;
        const QString ip = !incoming.ip.isEmpty() ? incoming.ip : have.ip;
        have = incoming;
        have.url = url;
        have.printer = printer;
        have.product = product;
        have.firmware = firmware;
        have.ssid = ssid;
        have.mask = mask;
        have.mac = mac;
        have.ip = ip;
        have.vendor = QStringLiteral("ASUS");
        return;
    }
    fill(have.vendor, incoming.vendor);
    fill(have.product, incoming.product);
    fill(have.ssid, incoming.ssid);
    fill(have.ip, incoming.ip);
    fill(have.mask, incoming.mask);
    fill(have.mac, incoming.mac);
    fill(have.firmware, incoming.firmware);
    fill(have.printer, incoming.printer);
    fill(have.url, incoming.url);
    if (have.mode == 0)
        have.mode = incoming.mode;
}

void assignMeshRoles(QList<Node> &nodes) {
    QHash<QString, QList<int>> bySsid;
    for (int i = 0; i < nodes.size(); ++i)
        if (!nodes[i].ssid.isEmpty())
            bySsid[nodes[i].ssid].append(i);

    for (const QList<int> &group : bySsid) {
        bool repeater = false;
        bool controller = false;
        for (int index : group) {
            repeater = repeater || nodes[index].mode == 2;
            controller = controller || nodes[index].mode == 1 || nodes[index].mode == 3;
        }
        // AiMesh reports the main unit as an access point or a router, and a
        // satellite as sw_mode 2, the same value as repeater mode. Sharing the
        // main unit's name makes it a mesh node. Alone, it stays a repeater.
        // A lone access point is not a mesh.
        if (!repeater || !controller)
            continue;
        for (int index : group) {
            if (nodes[index].mode == 2)
                nodes[index].meshRole = QStringLiteral("node");
            else if (nodes[index].mode == 1 || nodes[index].mode == 3)
                nodes[index].meshRole = QStringLiteral("main");
        }
    }

    std::sort(nodes.begin(), nodes.end(), [](const Node &a, const Node &b) {
        const int order = rank(a) - rank(b);
        if (order != 0)
            return order < 0;
        return QHostAddress(a.ip).toIPv4Address() < QHostAddress(b.ip).toIPv4Address();
    });
}

ScanOutcome scanLan() {
    ScanOutcome outcome;
    const QList<Destination> destinations = lanDestinations();
    Sockets sockets;

    // The ASUS query has to leave from port 9999. These devices ignore any other
    // source port, and the reply is a broadcast back to 9999. The other protocols
    // still run when that port is already taken.
    const Opened asus = openUdp(9999, true, false);
    sockets.add(asus.fd);

    const Opened ssdp = openUdp(0, false, true);
    sockets.add(ssdp.fd);
    const Opened ubiquiti = openUdp(0, true, true);
    sockets.add(ubiquiti.fd);
    const Opened ubiquitiListen = openUdp(10001, true, true);
    sockets.add(ubiquitiListen.fd);
    const Opened mikrotik = openUdp(0, true, false);
    sockets.add(mikrotik.fd);
    const Opened mikrotikListen = openUdp(5678, true, false);
    sockets.add(mikrotikListen.fd);

    // One socket per interface, bound to that interface's address. That send
    // path does not need CAP_NET_RAW, unlike SO_BINDTODEVICE.
    struct IfaceSockets {
        Destination dest;
        int asus = -1;
        int ssdp = -1;
        int ubiquiti = -1;
        int mikrotik = -1;
    };
    QList<IfaceSockets> ifaces;
    bool asusBound = asus.fd >= 0;
    for (const Destination &destination : destinations) {
        IfaceSockets iface;
        iface.dest = destination;
        iface.asus = openUdp(9999, true, false, destination.address).fd;
        iface.ssdp = openUdp(0, false, true, destination.address).fd;
        iface.ubiquiti = openUdp(0, true, true, destination.address).fd;
        iface.mikrotik = openUdp(0, true, false, destination.address).fd;
        sockets.add(iface.asus);
        sockets.add(iface.ssdp);
        sockets.add(iface.ubiquiti);
        sockets.add(iface.mikrotik);
        asusBound = asusBound || iface.asus >= 0;
        const bool searched = iface.asus >= 0 || iface.ssdp >= 0 || iface.ubiquiti >= 0 || iface.mikrotik >= 0
            || bindDevice(asus.fd, destination.device) || bindDevice(ssdp.fd, destination.device)
            || bindDevice(ubiquiti.fd, destination.device) || bindDevice(mikrotik.fd, destination.device);
        if (!searched)
            outcome.skipped.append(QString::fromLatin1(destination.device));
        ifaces.append(iface);
    }
    if (asus.fd >= 0)
        bindDevice(asus.fd, {});
    if (ssdp.fd >= 0)
        bindDevice(ssdp.fd, {});
    if (ubiquiti.fd >= 0)
        bindDevice(ubiquiti.fd, {});
    if (mikrotik.fd >= 0)
        bindDevice(mikrotik.fd, {});
    if (!asusBound)
        outcome.error = ScanError::PortBusy;

    const QHostAddress ssdpGroup(QStringLiteral("239.255.255.250"));
    const QHostAddress ubiquitiGroup(QStringLiteral("233.89.188.1"));
    const QByteArray query(512, '\0');
    QByteArray asusQuery = query;
    asusQuery[0] = 0x0C;
    asusQuery[1] = 0x15;
    asusQuery[2] = 0x1F;
    const QByteArray refresh(4, '\0');
    const QByteArray ubiquitiProbe = QByteArray::fromHex("01000000");
    // Version 2 discovery uses command 0x08. 0x06 is an announcement, not a probe.
    const QByteArray ubiquitiProbe2 = QByteArray::fromHex("02080000");
    QHash<QByteArray, QList<in_addr_t>> gatewayByDevice;
    for (const Destination &destination : destinations)
        gatewayByDevice.insert(destination.device, defaultGateways(destination.device));
    // Gateway and access-point targets only. ssdp:all would also wake printers and TVs.
    static const char *targets[] = {
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "urn:schemas-upnp-org:device:WANDevice:1",
        "urn:schemas-upnp-org:device:WANConnectionDevice:1",
        "urn:schemas-upnp-org:device:WLANAccessPointDevice:1",
        "urn:schemas-wifialliance-org:device:WFADevice:1",
        "urn:dslforum-org:device:InternetGatewayDevice:1",
    };

    if (ubiquitiListen.fd >= 0) {
        joinGroup(ubiquitiListen.fd, htonl(ubiquitiGroup.toIPv4Address()), htonl(INADDR_ANY));
        for (const Destination &destination : destinations)
            joinGroup(ubiquitiListen.fd, htonl(ubiquitiGroup.toIPv4Address()), destination.address);
    }

    const auto sendOn = [&](int fd, const std::function<void(in_addr_t)> &blast) {
        if (fd < 0)
            return;
        bindDevice(fd, {});
        blast(0);
        for (const Destination &destination : destinations) {
            bindDevice(fd, destination.device);
            blast(destination.address);
        }
        bindDevice(fd, {});
    };

    QList<SsdpNotice> notices;
    QList<QHostAddress> noticeFrom;
    QSet<QString> seenLocations;

    const auto collect = [&](int fd, void (*take)(ScanOutcome &, const QByteArray &, const QHostAddress &)) {
        if (fd < 0)
            return;
        while (true) {
            pollfd ready = {fd, POLLIN, 0};
            if (::poll(&ready, 1, 0) <= 0)
                break;
            char buffer[4096];
            sockaddr_in source = {};
            socklen_t length = sizeof source;
            const ssize_t got = ::recvfrom(fd, buffer, sizeof buffer, 0, reinterpret_cast<sockaddr *>(&source), &length);
            if (got < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                    break;
                break;
            }
            if (got == 0)
                continue;
            const QHostAddress address(ntohl(source.sin_addr.s_addr));
            take(outcome, QByteArray(buffer, static_cast<int>(got)), address);
        }
    };

    // SSDP is collected into a list so the description fetch happens after the probes, not between them.
    QList<QByteArray> ssdpPackets;
    QList<QHostAddress> ssdpFrom;
    const auto collectSsdp = [&](int fd) {
        if (fd < 0)
            return;
        while (true) {
            pollfd ready = {fd, POLLIN, 0};
            if (::poll(&ready, 1, 0) <= 0)
                break;
            char buffer[4096];
            sockaddr_in source = {};
            socklen_t length = sizeof source;
            const ssize_t got = ::recvfrom(fd, buffer, sizeof buffer, 0, reinterpret_cast<sockaddr *>(&source), &length);
            if (got <= 0)
                break;
            ssdpPackets.append(QByteArray(buffer, static_cast<int>(got)));
            ssdpFrom.append(QHostAddress(ntohl(source.sin_addr.s_addr)));
        }
    };

    const auto takeAsus = [](ScanOutcome &outcome, const QByteArray &packet, const QHostAddress &address) {
        const auto node = parseDiscoveryReply(packet, address);
        if (node)
            absorbNode(outcome.nodes, *node);
    };
    const auto takeUbiquiti = [](ScanOutcome &outcome, const QByteArray &packet, const QHostAddress &address) {
        const auto node = parseUbiquitiReply(packet, address);
        if (node)
            absorbNode(outcome.nodes, *node);
    };
    const auto takeMndp = [](ScanOutcome &outcome, const QByteArray &packet, const QHostAddress &address) {
        const auto node = parseMndpReply(packet, address);
        if (node)
            absorbNode(outcome.nodes, *node);
    };

    const auto blastSsdp = [&](int fd, in_addr_t iface) {
        if (fd < 0)
            return;
        useInterface(fd, iface);
        for (const char *target : targets) {
            const QByteArray message = QByteArray("M-SEARCH * HTTP/1.1\r\n"
                                                  "HOST: 239.255.255.250:1900\r\n"
                                                  "MAN: \"ssdp:discover\"\r\n"
                                                  "MX: 1\r\n"
                                                  "ST: ")
                + target + "\r\n\r\n";
            sendTo(fd, toIp(ssdpGroup, 1900), message);
        }
    };

    const auto blastUbiquiti = [&](int fd, in_addr_t iface) {
        if (fd < 0)
            return;
        useInterface(fd, iface);
        sendTo(fd, endpoint(htonl(INADDR_BROADCAST), 10001), ubiquitiProbe);
        sendTo(fd, endpoint(htonl(INADDR_BROADCAST), 10001), ubiquitiProbe2);
        sendTo(fd, toIp(ubiquitiGroup, 10001), ubiquitiProbe);
        sendTo(fd, toIp(ubiquitiGroup, 10001), ubiquitiProbe2);
    };

    const auto transmit = [&] {
        // One unlimited broadcast, then the same query out each real interface,
        // including that interface's own broadcast address.
        if (asus.fd >= 0) {
            bindDevice(asus.fd, {});
            sendTo(asus.fd, endpoint(htonl(INADDR_BROADCAST), 9999), asusQuery);
        }
        for (const IfaceSockets &iface : ifaces) {
            const Destination &destination = iface.dest;
            int fd = iface.asus;
            if (fd < 0 && asus.fd >= 0 && bindDevice(asus.fd, destination.device))
                fd = asus.fd;
            if (fd >= 0) {
                sendTo(fd, endpoint(htonl(INADDR_BROADCAST), 9999), asusQuery);
                if (destination.directed != 0 && destination.directed != htonl(INADDR_BROADCAST))
                    sendTo(fd, endpoint(destination.directed, 9999), asusQuery);
            }
        }
        if (asus.fd >= 0)
            bindDevice(asus.fd, {});

        sendOn(ssdp.fd, [&](in_addr_t iface) { blastSsdp(ssdp.fd, iface); });
        for (const IfaceSockets &iface : ifaces)
            blastSsdp(iface.ssdp, iface.dest.address);

        const auto sendUbiquiti = [&](int fd) {
            sendOn(fd, [&](in_addr_t iface) { blastUbiquiti(fd, iface); });
            if (fd < 0)
                return;
            for (const Destination &destination : destinations) {
                bindDevice(fd, destination.device);
                if (destination.directed != 0 && destination.directed != htonl(INADDR_BROADCAST)) {
                    sendTo(fd, endpoint(destination.directed, 10001), ubiquitiProbe);
                    sendTo(fd, endpoint(destination.directed, 10001), ubiquitiProbe2);
                }
                for (in_addr_t gateway : gatewayByDevice.value(destination.device)) {
                    sendTo(fd, endpoint(gateway, 10001), ubiquitiProbe);
                    sendTo(fd, endpoint(gateway, 10001), ubiquitiProbe2);
                }
            }
            if (fd >= 0)
                bindDevice(fd, {});
        };
        sendUbiquiti(ubiquiti.fd);
        sendUbiquiti(ubiquitiListen.fd);
        for (const IfaceSockets &iface : ifaces) {
            blastUbiquiti(iface.ubiquiti, iface.dest.address);
            if (iface.dest.directed != 0 && iface.dest.directed != htonl(INADDR_BROADCAST)) {
                sendTo(iface.ubiquiti, endpoint(iface.dest.directed, 10001), ubiquitiProbe);
                sendTo(iface.ubiquiti, endpoint(iface.dest.directed, 10001), ubiquitiProbe2);
            }
            for (in_addr_t gateway : gatewayByDevice.value(iface.dest.device)) {
                sendTo(iface.ubiquiti, endpoint(gateway, 10001), ubiquitiProbe);
                sendTo(iface.ubiquiti, endpoint(gateway, 10001), ubiquitiProbe2);
            }
        }

        const auto sendMndp = [&](int fd) {
            if (fd < 0)
                return;
            bindDevice(fd, {});
            sendTo(fd, endpoint(htonl(INADDR_BROADCAST), 5678), refresh);
            for (const Destination &destination : destinations) {
                bindDevice(fd, destination.device);
                sendTo(fd, endpoint(htonl(INADDR_BROADCAST), 5678), refresh);
                if (destination.directed != 0 && destination.directed != htonl(INADDR_BROADCAST))
                    sendTo(fd, endpoint(destination.directed, 5678), refresh);
            }
            bindDevice(fd, {});
        };
        sendMndp(mikrotik.fd);
        sendMndp(mikrotikListen.fd);
        for (const IfaceSockets &iface : ifaces) {
            sendTo(iface.mikrotik, endpoint(htonl(INADDR_BROADCAST), 5678), refresh);
            if (iface.dest.directed != 0 && iface.dest.directed != htonl(INADDR_BROADCAST))
                sendTo(iface.mikrotik, endpoint(iface.dest.directed, 5678), refresh);
        }
    };

    // Our own broadcast comes back at once, so the wait keeps going after that echo.
    // SSDP's MX asks devices to answer within a second, which this window covers.
    const auto started = std::chrono::steady_clock::now();
    const auto horizon = started + std::chrono::milliseconds(asusBound ? 2100 : 1600);
    auto nextSend = started;
    enum class Kind { Asus, Ssdp, Ubiquiti, Mndp };
    struct Watch {
        int fd = -1;
        Kind kind = Kind::Asus;
    };
    QList<Watch> watches;
    const auto watch = [&](int fd, Kind kind) {
        if (fd >= 0)
            watches.append(Watch{fd, kind});
    };
    watch(asus.fd, Kind::Asus);
    watch(ssdp.fd, Kind::Ssdp);
    watch(ubiquiti.fd, Kind::Ubiquiti);
    watch(ubiquitiListen.fd, Kind::Ubiquiti);
    watch(mikrotik.fd, Kind::Mndp);
    watch(mikrotikListen.fd, Kind::Mndp);
    for (const IfaceSockets &iface : ifaces) {
        watch(iface.asus, Kind::Asus);
        watch(iface.ssdp, Kind::Ssdp);
        watch(iface.ubiquiti, Kind::Ubiquiti);
        watch(iface.mikrotik, Kind::Mndp);
    }
    while (std::chrono::steady_clock::now() < horizon) {
        if (std::chrono::steady_clock::now() >= nextSend) {
            transmit();
            nextSend += std::chrono::milliseconds(700);
        }
        const auto until = std::min(nextSend, horizon);
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(until - std::chrono::steady_clock::now());
        if (left.count() <= 0)
            continue;
        if (watches.isEmpty())
            break;
        QList<pollfd> ready(watches.size());
        for (int i = 0; i < watches.size(); ++i) {
            ready[i].fd = watches.at(i).fd;
            ready[i].events = POLLIN;
            ready[i].revents = 0;
        }
        const int result = ::poll(ready.data(), static_cast<nfds_t>(ready.size()), static_cast<int>(left.count()));
        if (result < 0 && errno == EINTR)
            continue;
        if (result <= 0)
            continue;
        for (int i = 0; i < watches.size(); ++i) {
            if ((ready[i].revents & POLLIN) == 0)
                continue;
            switch (watches.at(i).kind) {
            case Kind::Asus:
                collect(watches.at(i).fd, takeAsus);
                break;
            case Kind::Ssdp:
                collectSsdp(watches.at(i).fd);
                break;
            case Kind::Ubiquiti:
                collect(watches.at(i).fd, takeUbiquiti);
                break;
            case Kind::Mndp:
                collect(watches.at(i).fd, takeMndp);
                break;
            }
        }
    }

    for (int i = 0; i < ssdpPackets.size(); ++i) {
        const auto notice = parseSsdpResponse(ssdpPackets.at(i));
        if (!notice || seenLocations.contains(notice->location))
            continue;
        seenLocations.insert(notice->location);
        notices.append(*notice);
        noticeFrom.append(ssdpFrom.at(i));
    }

    // Descriptions are fetched only from private addresses, with no redirects, after the search window.
    const auto fetchUntil = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
    int fetched = 0;
    for (int i = 0; i < notices.size(); ++i) {
        const QUrl location(notices.at(i).location);
        std::optional<Node> described;
        const bool readable = location.scheme() == QLatin1String("http") && isPrivateIpv4(QHostAddress(location.host()))
            && location.userName().isEmpty();
        if (readable && fetched < 12 && std::chrono::steady_clock::now() < fetchUntil) {
            const QByteArray device = deviceFor(destinations, QHostAddress(location.host()));
            const QByteArray body = httpGet(location, fetchUntil, device, addressFor(destinations, device));
            ++fetched;
            if (!body.isEmpty())
                described = parseDescription(body, notices.at(i).location, noticeFrom.at(i));
        }
        if (described)
            absorbNode(outcome.nodes, *described);
        else if (const auto plain = nodeFromSsdp(notices.at(i), noticeFrom.at(i)))
            absorbNode(outcome.nodes, *plain);
    }

    assignMeshRoles(outcome.nodes);
    return outcome;
}
