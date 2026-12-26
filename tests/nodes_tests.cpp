#include <QColor>
#include <QDir>
#include <QFile>
#include <QFont>
#include <QHostAddress>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QProcess>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QUdpSocket>
#include <QtTest>

#include "backend.h"
#include "discovery.h"
#include "theme.h"
#include "translator.h"

namespace {

bool write(const QString &path, const QByteArray &contents) {
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(contents) == contents.size();
}

int lines(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll().count('\n') : 0;
}

// The window's item with this objectName. What a Repeater, ListView or Loader
// makes isn't a QObject child of the window, so findChild never finds it; walk
// the items instead. Popups aren't items: find those with findChild.
QQuickItem *item(QQuickItem *from, const QString &name) {
    for (auto *child : from->childItems()) {
        if (child->objectName() == name)
            return child;
        if (auto *found = item(child, name))
            return found;
    }
    return nullptr;
}

// A hyprctl that answers with response.json beside it and counts its calls.
QString fakeHyprctl(const QString &directory) {
    const QString command = directory + "/hyprctl";
    write(command, "#!/bin/bash\necho >> '" + directory.toUtf8() + "/calls'\ncat '" + directory.toUtf8()
                       + "/response.json'\n");
    QFile::setPermissions(command, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    return command;
}

// A 256-byte infosvr get-info response. Offsets match PKT_GET_INFO.
QByteArray discoveryReply(const char *ssid, const char *product, int mode, const unsigned char mac[6],
                          const char *printer = "", int size = 256, unsigned char type = 0x16) {
    QByteArray packet(size, '\0');
    if (packet.size() >= 3) {
        packet[0] = 0x0C;
        packet[1] = static_cast<char>(type);
        packet[2] = 0x1F;
    }
    auto put = [&](int offset, const QByteArray &bytes) {
        if (offset < 0 || offset >= packet.size() || bytes.isEmpty())
            return;
        packet.replace(offset, qMin(bytes.size(), packet.size() - offset), bytes);
    };
    put(8, printer);
    put(8 + 128, ssid);
    put(8 + 160, "255.255.255.0");
    put(8 + 192, product);
    put(8 + 224, "3.0.0.1");
    if (packet.size() >= 256) {
        for (int i = 0; i < 6; ++i)
            packet[8 + 241 + i] = static_cast<char>(mac[i]);
        packet[8 + 247] = static_cast<char>(mode);
    }
    return packet;
}

Node device(const char *ssid, int mode, const char *ip, unsigned char last) {
    const unsigned char mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, last};
    return *parseDiscoveryReply(discoveryReply(ssid, "Lyra", mode, mac), QHostAddress(ip));
}

QByteArray be16(int value) {
    QByteArray out;
    out.append(static_cast<char>(static_cast<unsigned char>((value >> 8) & 0xff)));
    out.append(static_cast<char>(static_cast<unsigned char>(value & 0xff)));
    return out;
}

QByteArray ubntTlv(unsigned char type, const QByteArray &value) {
    return QByteArray(1, static_cast<char>(type)) + be16(value.size()) + value;
}

QByteArray mndpTlv(int type, const QByteArray &value) {
    return be16(type) + be16(value.size()) + value;
}

QQuickItem *withText(QQuickItem *from, const QString &wanted) {
    if (from->property("text").toString() == wanted)
        return from;
    for (auto *child : from->childItems())
        if (auto *found = withText(child, wanted))
            return found;
    return nullptr;
}

QJsonObject readCatalog(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(file.readAll()).object() : QJsonObject();
}

// The placeholders in a text, sorted: %1 to %99, and the count (%n, %Ln).
QStringList placeholders(const QString &text) {
    static const QRegularExpression placeholder("%L?(?:[1-9][0-9]?|n)");
    QStringList found;
    for (auto it = placeholder.globalMatch(text); it.hasNext();)
        found << it.next().captured();
    found.sort();
    return found;
}

// Every text the sources hand to qsTr() or tr(), and whether a call passes it
// a count. It walks the code a token at a time, so a string never hides a
// comment or the other way round, C++'s adjacent literals join, and QML's
// single quotes count. A text that isn't a literal can't be in a catalog.
QMap<QString, bool> translatables(const QString &folder, QStringList *problems) {
    QMap<QString, bool> found;
    for (const QFileInfo &info : QDir(folder).entryInfoList({"*.qml", "*.js", "*.cpp", "*.h"}, QDir::Files)) {
        QFile file(info.filePath());
        if (!file.open(QIODevice::ReadOnly))
            continue;
        const QString code = QString::fromUtf8(file.readAll());
        qsizetype i = 0;
        auto literal = [&](QString *text) {
            const QChar quote = code[i++];
            for (; i < code.size() && code[i] != quote; ++i) {
                if (code[i] == '\\' && i + 1 < code.size()) {
                    const QChar escaped = code[++i];
                    const int digits = escaped == 'u' ? 4 : escaped == 'x' ? 2 : 0;
                    bool hex = false;
                    const ushort unit = code.mid(i + 1, digits).toUShort(&hex, 16);
                    if (digits && hex) {
                        *text += QChar(unit);
                        i += digits;
                    } else {
                        *text += escaped == 'n' ? QChar('\n') : escaped == 't' ? QChar('\t') : escaped;
                    }
                } else {
                    *text += code[i];
                }
            }
            ++i;
        };
        auto skipSpace = [&] {
            while (i < code.size() && code[i].isSpace())
                ++i;
        };
        while (i < code.size()) {
            const QChar c = code[i];
            if (code.mid(i, 2) == "//") {
                i = code.indexOf('\n', i);
                if (i < 0)
                    break;
            } else if (code.mid(i, 2) == "/*") {
                i = code.indexOf("*/", i + 2);
                if (i < 0)
                    break;
                i += 2;
            } else if (c == '"' || c == '\'') {
                QString skipped;
                literal(&skipped);
            } else if (c.isLetter() || c == '_') {
                const qsizetype start = i;
                while (i < code.size() && (code[i].isLetterOrNumber() || code[i] == '_'))
                    ++i;
                const QString word = code.mid(start, i - start);
                skipSpace();
                if ((word != "qsTr" && word != "tr") || i >= code.size() || code[i] != '(')
                    continue;
                ++i;
                skipSpace();
                if (i >= code.size() || (code[i] != '"' && code[i] != '\'')) {
                    *problems << info.fileName() + ": not a literal: " + code.mid(start, 40);
                    continue;
                }
                QString text;
                do {
                    literal(&text);
                    skipSpace();
                } while (i < code.size() && code[i] == '"');
                // The arguments after the text, to the call's closing parenthesis.
                int depth = 0, commas = 0;
                while (i < code.size()) {
                    const QChar d = code[i];
                    if (d == '"' || d == '\'') {
                        QString skipped;
                        literal(&skipped);
                        continue;
                    }
                    if (d == '(' || d == '[' || d == '{')
                        ++depth;
                    else if ((d == ')' || d == ']' || d == '}') && depth-- == 0)
                        break;
                    else if (d == ',' && depth == 0)
                        ++commas;
                    ++i;
                }
                found[text] = found.value(text) || commas >= 2;
            } else {
                ++i;
            }
        }
    }
    return found;
}

} // namespace

class NodesTests : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QQuickStyle::setStyle("Material"); }

    void discoveryIgnoresWhatIsNotAReply() {
        const unsigned char mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
        const unsigned char zero[6] = {};
        QVERIFY(!parseDiscoveryReply(discoveryReply("home", "Lyra", 3, mac, "", 100), QHostAddress("192.0.2.1")));
        QVERIFY(!parseDiscoveryReply(discoveryReply("home", "Lyra", 3, mac, "", 256, 0x15), QHostAddress("192.0.2.1")));
        QVERIFY(!parseDiscoveryReply(discoveryReply("home", "Lyra", 3, mac), QHostAddress("2001:db8::1")));
        QVERIFY(!parseDiscoveryReply(discoveryReply("home", "", 3, zero), QHostAddress("192.0.2.1")));
    }

    void thisComputerKeepsToTheLan() {
        QSet<QString> seen;
        for (const QString &ip : localLanAddresses()) {
            QVERIFY(!seen.contains(ip));
            seen.insert(ip);
            QVERIFY(isLanPage(QUrl(QStringLiteral("http://") + ip)));
            QVERIFY(!ip.startsWith(QLatin1String("127.")));
        }

        Backend backend;
        backend.showDemo();
        QCOMPARE(backend.clientAddress(), QString("192.0.2.100"));
    }

    void discoveryReadsTheReply() {
        const unsigned char mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
        const auto node = parseDiscoveryReply(discoveryReply("home", "Lyra", 3, mac, "   "), QHostAddress("192.0.2.1"));
        QVERIFY(node);
        QCOMPARE(node->product, QString("Lyra"));
        QCOMPARE(node->ssid, QString("home"));
        QCOMPARE(node->ip, QString("192.0.2.1"));
        QCOMPARE(node->mask, QString("255.255.255.0"));
        QCOMPARE(node->mac, QString("02:00:00:00:00:01"));
        QCOMPARE(node->firmware, QString("3.0.0.1"));
        QCOMPARE(node->printer, QString());
        QCOMPARE(node->mode, 3);
        QCOMPARE(node->vendor, QString("ASUS"));
    }

    void ubiquitiReadsTheAnnouncementAndDropsTheSecret() {
        const QByteArray mac = QByteArray::fromHex("02000000000a");
        QByteArray body = ubntTlv(0x01, mac);
        body += ubntTlv(0x02, mac + QByteArray::fromHex("0a01000a"));
        body += ubntTlv(0x03, "1.2.3");
        body += ubntTlv(0x06, "rootuser");
        body += ubntTlv(0x07, QByteArray::fromHex("0001ff"));
        body += ubntTlv(0x0b, "Hall");
        body += ubntTlv(0x0c, "U6-Lite");
        body += ubntTlv(0x0d, "home");
        const QByteArray packet = QByteArray::fromHex("0206") + be16(body.size()) + body;

        const auto node = parseUbiquitiReply(packet, QHostAddress("198.51.100.8"));
        QVERIFY(node);
        QCOMPARE(node->vendor, QString("Ubiquiti"));
        QCOMPARE(node->product, QString("U6-Lite"));
        QCOMPARE(node->printer, QString("Hall"));
        QCOMPARE(node->firmware, QString("1.2.3"));
        QCOMPARE(node->ssid, QString("home"));
        QCOMPARE(node->mac, QString("02:00:00:00:00:0A"));
        QCOMPARE(node->ip, QString("10.1.0.10"));
        QCOMPARE(node->mode, 0);
        QVERIFY(!node->product.contains("rootuser"));
        QVERIFY(!node->printer.contains("rootuser"));
        QVERIFY(!node->firmware.contains("rootuser"));

        // The address that answered wins over another interface named in the packet.
        const QByteArray other = QByteArray::fromHex("02000000000b");
        QByteArray edge = ubntTlv(0x02, other + QByteArray::fromHex("0a020001"));
        edge += ubntTlv(0x02, mac + QByteArray::fromHex("0a010001"));
        edge += ubntTlv(0x0b, "Hall");
        edge += ubntTlv(0x0c, "ER-X");
        const QByteArray edgePacket = QByteArray::fromHex("0100") + be16(edge.size()) + edge;
        const auto router = parseUbiquitiReply(edgePacket, QHostAddress("10.1.0.1"));
        QVERIFY(router);
        QCOMPARE(router->ip, QString("10.1.0.1"));
        QCOMPARE(router->product, QString("ER-X"));
        QCOMPARE(router->printer, QString("Hall"));
        QCOMPARE(router->mac, QString("02:00:00:00:00:0B"));

        QVERIFY(!parseUbiquitiReply(QByteArray::fromHex("01000000"), QHostAddress("192.0.2.10")));
        QList<Node> alone{*node};
        assignMeshRoles(alone);
        QCOMPARE(alone[0].meshRole, QString());
    }

    void mikrotikReadsTheNeighbor() {
        const QByteArray mac = QByteArray::fromHex("020000000014");
        QByteArray packet(4, '\0');
        packet[0] = 1;
        packet += mndpTlv(1, mac);
        packet += mndpTlv(5, "Hall");
        packet += mndpTlv(7, "7.1");
        packet += mndpTlv(8, "MikroTik");
        packet += mndpTlv(12, "hAP ac2");
        packet += mndpTlv(17, QByteArray::fromHex("0a010014"));

        const auto node = parseMndpReply(packet, QHostAddress("198.51.100.8"));
        QVERIFY(node);
        QCOMPARE(node->vendor, QString("MikroTik"));
        QCOMPARE(node->product, QString("hAP ac2"));
        QCOMPARE(node->printer, QString("Hall"));
        QCOMPARE(node->firmware, QString("7.1"));
        QCOMPARE(node->mac, QString("02:00:00:00:00:14"));
        QCOMPARE(node->ip, QString("10.1.0.20"));
        QCOMPARE(node->mode, 0);

        QVERIFY(!parseMndpReply(QByteArray(4, '\0'), QHostAddress("192.0.2.20")));
        QByteArray identityFirst(4, '\0');
        identityFirst += mndpTlv(5, "Hall");
        identityFirst += mndpTlv(1, mac);
        QVERIFY(!parseMndpReply(identityFirst, QHostAddress("192.0.2.20")));
    }

    void ssdpReadsAGatewayAndIgnoresTheSearch() {
        const QByteArray response =
            "HTTP/1.1 200 OK\r\n"
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
            "LOCATION: http://10.1.0.1:49000/igddesc.xml\r\n"
            "SERVER: FRITZ!Box 7590 UPnP/1.0 AVM\r\n"
            "\r\n";
        const auto notice = parseSsdpResponse(response);
        QVERIFY(notice);
        QCOMPARE(notice->location, QString("http://10.1.0.1:49000/igddesc.xml"));
        QCOMPARE(notice->server, QString("FRITZ!Box 7590 UPnP/1.0 AVM"));

        QVERIFY(!parseSsdpResponse("M-SEARCH * HTTP/1.1\r\nST: upnp:rootdevice\r\n\r\n"));
        const auto named = nodeFromSsdp(*notice, QHostAddress("10.1.0.1"));
        QVERIFY(named);
        QCOMPARE(named->vendor, QString("AVM"));
        QCOMPARE(named->ip, QString("10.1.0.1"));
    }

    void descriptionNamesTheGatewayAndKeepsThePageLocal() {
        const QByteArray xml =
            "<?xml version=\"1.0\"?>"
            "<root xmlns=\"urn:schemas-upnp-org:device-1-0\">"
            "<device>"
            "<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
            "<friendlyName>Office</friendlyName>"
            "<manufacturer>AVM Berlin</manufacturer>"
            "<modelName>FRITZ!Box 7590</modelName>"
            "<presentationURL>/</presentationURL>"
            "<device>"
            "<deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>"
            "<friendlyName>WAN</friendlyName>"
            "<manufacturer>AVM Berlin</manufacturer>"
            "</device>"
            "</device>"
            "</root>";
        const auto node = parseDescription(xml, "http://10.1.0.1:49000/igddesc.xml", QHostAddress("10.1.0.1"));
        QVERIFY(node);
        QCOMPARE(node->vendor, QString("AVM"));
        QCOMPARE(node->product, QString("FRITZ!Box 7590"));
        QCOMPARE(node->printer, QString("Office"));
        QCOMPARE(node->ip, QString("10.1.0.1"));
        QCOMPARE(node->url, QString("http://10.1.0.1:49000/"));

        const QByteArray published =
            "<root><device>"
            "<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
            "<friendlyName>Lobby</friendlyName>"
            "<manufacturer>NETGEAR, Inc.</manufacturer>"
            "<modelName>R7000</modelName>"
            "<presentationURL>http://1.2.3.4/admin</presentationURL>"
            "</device></root>";
        const auto netgear = parseDescription(published, "http://10.1.0.1/desc.xml", QHostAddress("10.1.0.1"));
        QVERIFY(netgear);
        QCOMPARE(netgear->vendor, QString("Netgear"));
        QCOMPARE(netgear->product, QString("R7000"));
        QCOMPARE(netgear->url, QString());
        QVERIFY(!parseDescription("<html>nope</html>", "http://10.1.0.1/desc.xml", QHostAddress("10.1.0.1")));
    }

    void pagesStayOnTheLan() {
        QVERIFY(isLanPage(QUrl("http://10.0.0.1/")));
        QVERIFY(isLanPage(QUrl("https://192.168.1.1/login")));
        QVERIFY(isLanPage(QUrl("http://172.16.0.1/")));
        QVERIFY(isLanPage(QUrl("http://fritz.box/")));
        QVERIFY(isLanPage(QUrl("http://router.local/")));
        QVERIFY(!isLanPage(QUrl("http://192.0.2.1/")));
        QVERIFY(!isLanPage(QUrl("http://1.2.3.4/")));
        QVERIFY(!isLanPage(QUrl("http://user:pass@192.168.1.1/")));
        QVERIFY(!isLanPage(QUrl("http://evil.com/")));
        QVERIFY(!isLanPage(QUrl("http://192.168.1.1.evil.com/")));
        QVERIFY(!isLanPage(QUrl("file:///etc/passwd")));
    }

    void asusKeepsItsRoleWhenThePageArrivesLater() {
        const unsigned char mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
        QList<Node> nodes;
        const QByteArray xml =
            "<root><device>"
            "<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
            "<friendlyName>Loft</friendlyName>"
            "<manufacturer>ASUSTeK Computer Inc.</manufacturer>"
            "<modelName>Lyra Trio</modelName>"
            "<presentationURL>http://10.1.0.1/</presentationURL>"
            "</device></root>";
        absorbNode(nodes, *parseDescription(xml, "http://10.1.0.1/desc.xml", QHostAddress("10.1.0.1")));
        absorbNode(nodes, *parseDiscoveryReply(discoveryReply("home", "Lyra", 3, mac, "Loft"), QHostAddress("10.1.0.1")));
        QCOMPARE(nodes.size(), 1);
        QCOMPARE(nodes[0].vendor, QString("ASUS"));
        QCOMPARE(nodes[0].product, QString("Lyra"));
        QCOMPARE(nodes[0].mode, 3);
        QCOMPARE(nodes[0].url, QString("http://10.1.0.1/"));
        QCOMPARE(nodes[0].printer, QString("Loft"));
        QCOMPARE(nodes[0].ssid, QString("home"));
    }

    void meshMarksTheControllerWhenRepeatersShareItsName() {
        QList<Node> nodes{device("home", 2, "192.0.2.30", 3), device("office", 3, "192.0.2.5", 5),
                          device("home", 3, "192.0.2.10", 1), device("guest", 2, "192.0.2.4", 4),
                          device("home", 2, "192.0.2.2", 2)};
        assignMeshRoles(nodes);
        QCOMPARE(nodes.size(), 5);
        QCOMPARE(nodes[0].ip, QString("192.0.2.10"));
        QCOMPARE(nodes[0].meshRole, QString("main"));
        QCOMPARE(nodes[1].ip, QString("192.0.2.2"));
        QCOMPARE(nodes[1].meshRole, QString("node"));
        QCOMPARE(nodes[2].ip, QString("192.0.2.30"));
        QCOMPARE(nodes[2].meshRole, QString("node"));
        QCOMPARE(nodes[3].meshRole, QString());
        QCOMPARE(nodes[3].ip, QString("192.0.2.4"));
        QCOMPARE(nodes[4].meshRole, QString());
        QCOMPARE(nodes[4].ip, QString("192.0.2.5"));

        QList<Node> routed{device("home", 1, "192.0.2.1", 1), device("home", 2, "192.0.2.2", 2)};
        assignMeshRoles(routed);
        QCOMPARE(routed[0].meshRole, QString("main"));
        QCOMPARE(routed[1].meshRole, QString("node"));
    }

    void aLoneDeviceIsNotAMesh() {
        QList<Node> alone{device("home", 3, "192.0.2.1", 1)};
        assignMeshRoles(alone);
        QCOMPARE(alone[0].meshRole, QString());

        QList<Node> repeater{device("home", 2, "192.0.2.2", 2)};
        assignMeshRoles(repeater);
        QCOMPARE(repeater[0].meshRole, QString());
    }

    void setNodesSortsTheMainNodeFirst() {
        Backend backend;
        backend.setNodes({device("home", 2, "192.0.2.3", 3), device("home", 3, "192.0.2.1", 1),
                          device("home", 2, "192.0.2.2", 2)});
        QCOMPARE(backend.nodes()->count(), 3);
        QCOMPARE(backend.nodes()->nodeAt(0).meshRole, QString("main"));
        QCOMPARE(backend.nodes()->nodeAt(0).ip, QString("192.0.2.1"));
        QCOMPARE(backend.nodes()->nodeAt(1).ip, QString("192.0.2.2"));
        QCOMPARE(backend.nodes()->nodeAt(1).meshRole, QString("node"));
        QCOMPARE(backend.nodes()->nodeAt(2).ip, QString("192.0.2.3"));
        QCOMPARE(backend.nodes()->nodeAt(2).meshRole, QString("node"));
    }

    void themeFallsBack() {
        QTemporaryDir dir;
        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QColor("#FFD60A"));
        QCOMPARE(theme.accentForeground(), QColor("black"));
        QVERIFY(!theme.light());
        QCOMPARE(theme.radius(), 0);
    }

    void themeReadsThePalette() {
        QTemporaryDir dir;
        QVERIFY(QDir(dir.path()).mkpath("theme"));
        QVERIFY(write(dir.path() + "/theme/colors.toml", "mode = \"light\"\n"
                                                         "theme_type = \"dark\"\n"
                                                         "accent = \"#112233\"\n"
                                                         "bg = #fafafa # paper\n"
                                                         "foreground = '#202020'\n"
                                                         "color1 = \"#aa0000\"\n"));

        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QColor("#112233"));
        QCOMPARE(theme.accentForeground(), QColor("white"));
        QCOMPARE(theme.background(), QColor("#fafafa"));
        QCOMPARE(theme.foreground(), QColor("#202020"));
        QCOMPARE(theme.colors().value("red").value<QColor>(), QColor("#aa0000"));
        QVERIFY(theme.light());
    }

    void themeAsksHyprlandAgainOnlyWhenItReloads() {
        // The fake Hyprland lives outside the theme directory, whose changes
        // the Theme also follows.
        QTemporaryDir dir, hypr;
        const QString command = fakeHyprctl(hypr.path());
        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":4}"));
        QLocalServer events;
        QVERIFY(events.listen(hypr.filePath("events.sock")));

        // Once on start, and once more when the event socket connects.
        Theme theme(dir.path(), nullptr, command, events.fullServerName());
        QTRY_VERIFY(events.hasPendingConnections());
        QLocalSocket *hyprland = events.nextPendingConnection();
        QTRY_COMPARE(lines(hypr.filePath("calls")), 2);
        QTRY_COMPARE(theme.radius(), 4);

        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":10}"));
        QTest::qWait(300);
        QCOMPARE(lines(hypr.filePath("calls")), 2);
        // Events arrive in pieces; only a whole configreloaded line counts.
        hyprland->write("activewindow>>kitty,~\nconfigrel");
        hyprland->flush();
        QTest::qWait(100);
        QCOMPARE(lines(hypr.filePath("calls")), 2);
        hyprland->write("oaded>>\n");
        QTRY_COMPARE(theme.radius(), 10);
        QCOMPARE(lines(hypr.filePath("calls")), 3);
    }

    void themeReachesHyprlandOnceItListens() {
        QTemporaryDir dir, hypr;
        const QString command = fakeHyprctl(hypr.path());
        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":4}"));
        Theme theme(dir.path(), nullptr, command, hypr.filePath("events.sock"));
        QTRY_COMPARE(theme.radius(), 4);

        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":8}"));
        QLocalServer events;
        QVERIFY(events.listen(hypr.filePath("events.sock")));
        QTRY_VERIFY_WITH_TIMEOUT(events.hasPendingConnections(), 5000);
        QTRY_COMPARE(theme.radius(), 8);
    }

    void translatorFallsBackToEnglish() {
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.language(), QString("en"));
        QVERIFY(translator.translate("Main", "Save").isNull());
    }

    void translatorFollowsTheLanguageFile() {
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/language", "pt-BR\n"));
        QVERIFY(write(dir.path() + "/pt.json", R"({"Save": "Guardar", "Open": "Abrir"})"));
        QVERIFY(write(dir.path() + "/pt-BR.json", R"({"Save": "Salvar"})"));

        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.language(), QString("pt-BR"));
        QCOMPARE(translator.translate("Main", "Save"), QString("Salvar"));
        QCOMPARE(translator.translate("Main", "Open"), QString("Abrir"));
        QVERIFY(translator.translate("Main", "Quit").isNull());
    }

    void translatorSeesAFirstPick() {
        // Before the first pick there is no ~/.config/omarchy to watch.
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/da.json", R"({"Save": "Gem"})"));
        Translator translator(dir.path() + "/omarchy/language", dir.path());
        QVERIFY(QDir(dir.path()).mkpath("omarchy"));
        QVERIFY(write(dir.path() + "/omarchy/language", "da\n"));
        QTRY_COMPARE(translator.translate("Main", "Save"), QString("Gem"));
    }

    void translatorPicksPluralForms() {
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/language", "ru\n"));
        QVERIFY(write(dir.path() + "/en.json", R"({"%n clips": {"one": "%n clip", "other": "%n clips"},
                                                   "%n files": {"one": "%n file", "other": "%n files"}})"));
        QVERIFY(write(dir.path() + "/ru.json", R"({"%n clips": {"one": "%n клип", "few": "%n клипа", "many": "%n клипов", "other": "%n клипа"}})"));

        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 21), QString("%n клип"));
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 22), QString("%n клипа"));
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 25), QString("%n клипов"));
        // An untranslated counted string falls back to English, with English rules.
        QCOMPARE(translator.translate("Main", "%n files", nullptr, 21), QString("%n files"));
    }

    void englishCatalogListsEveryString() {
        // en.json is what translators work from: every text the sources
        // translate is in it, as itself or, when counted, as its English
        // plural forms, and nothing else is.
        const QString sources = QFileInfo(QFINDTESTDATA("../src/Main.qml")).absolutePath();
        QStringList problems;
        const QMap<QString, bool> used = translatables(sources, &problems);
        const QJsonObject english = readCatalog(sources + "/i18n/en.json");
        for (auto it = used.begin(); it != used.end(); ++it) {
            const QJsonValue value = english.value(it.key());
            if (value.isUndefined())
                problems << "missing from en.json: " + it.key();
            else if (it.value() && (value.toObject().keys() != QStringList{"one", "other"}
                                    || value.toObject().value("other").toString() != it.key()))
                problems << "counted, so needs its one and other forms: " + it.key();
            else if (!it.value() && value.toString() != it.key())
                problems << "should be itself: " + it.key();
        }
        for (const QString &key : english.keys())
            if (!used.contains(key))
                problems << "in en.json but no source translates it: " + key;
        QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
    }

    void catalogsMatchTheEnglishOne() {
        // A catalog may lack a string (it shows in English meanwhile), but what
        // it has translates something in en.json, with the same placeholders,
        // and a counted string has every form its language uses.
        const QString folder = QFileInfo(QFINDTESTDATA("../src/i18n/en.json")).absolutePath();
        const QJsonObject english = readCatalog(folder + "/en.json");
        QStringList problems;
        for (const QFileInfo &file : QDir(folder).entryInfoList({"*.json"}, QDir::Files)) {
            const QString code = file.completeBaseName();
            const QJsonObject catalog = readCatalog(file.filePath());
            if (catalog.isEmpty())
                problems << code + ": not a JSON object, or empty";
            // Some languages reach a form only at a million ("many" in French).
            QSet<QString> categories{"other", Translator::pluralCategory(code, 1000000)};
            for (long long n = 0; n <= 1000; ++n)
                categories << Translator::pluralCategory(code, n);
            for (auto it = catalog.begin(); it != catalog.end(); ++it) {
                const QString where = code + ": " + it.key() + ": ";
                const QJsonValue source = english.value(it.key());
                if (source.isUndefined()) {
                    problems << where + "not in en.json";
                } else if (source.isString()) {
                    if (!it.value().isString() || it.value().toString().isEmpty())
                        problems << where + "needs a translation";
                    else if (placeholders(it.value().toString()) != placeholders(it.key()))
                        problems << where + "has other placeholders than the English";
                } else {
                    const QJsonObject forms = it.value().toObject();
                    const QStringList wanted = placeholders(source.toObject().value("other").toString());
                    for (const QString &category : categories)
                        if (forms.value(category).toString().isEmpty())
                            problems << where + "needs its " + category + " form";
                    // A form other than "other" may say its number in words.
                    for (auto form = forms.begin(); form != forms.end(); ++form) {
                        const QStringList has = placeholders(form.value().toString());
                        QStringList needed = wanted;
                        if (form.key() != "other")
                            needed.removeIf([&](const QString &p) { return p.endsWith('n') && !has.contains(p); });
                        if (has != needed)
                            problems << where + form.key() + " has other placeholders than the English";
                    }
                }
            }
        }
        QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
    }

    void meshesFoldUnderTheMainUnit() {
        Backend backend;
        backend.showDemo();
        DeviceModel *shown = backend.devices();
        QCOMPARE(shown->rowCount(), 4);
        QCOMPARE(shown->data(shown->index(0), DeviceModel::HeaderRole).toBool(), true);
        QCOMPARE(shown->data(shown->index(0), DeviceModel::ExpandedRole).toBool(), true);
        QCOMPARE(shown->data(shown->index(0), DeviceModel::NestRole).toBool(), false);
        QCOMPARE(shown->data(shown->index(0), DeviceModel::IpRole).toString(), QString("192.0.2.1"));
        QCOMPARE(shown->data(shown->index(1), DeviceModel::NestRole).toBool(), true);
        QCOMPARE(shown->data(shown->index(1), DeviceModel::IpRole).toString(), QString("192.0.2.2"));
        QCOMPARE(shown->data(shown->index(2), DeviceModel::LastRole).toBool(), true);
        QCOMPARE(shown->data(shown->index(3), DeviceModel::HeaderRole).toBool(), false);
        QCOMPARE(shown->data(shown->index(3), DeviceModel::ProductRole).toString(), QString("FRITZ!Box 7590"));

        shown->setOpen(1, false);
        QCOMPARE(shown->rowCount(), 2);
        QCOMPARE(shown->data(shown->index(0), DeviceModel::HiddenRole).toInt(), 2);
        QCOMPARE(shown->data(shown->index(0), DeviceModel::ExpandedRole).toBool(), false);
        QCOMPARE(shown->visibleOf(2), 0);
        QCOMPARE(shown->visibleOf(3), 1);
        QCOMPARE(shown->sourceAt(1), 3);
        shown->setOpen(0, false);
        QCOMPARE(shown->rowCount(), 2);
        shown->setOpen(0, true);
        QCOMPARE(shown->rowCount(), 4);
        QCOMPARE(shown->visibleOf(2), 2);
        shown->setOpen(0, false);

        // Folding survives a new search, and a second network is its own stack.
        QList<Node> nodes;
        nodes << device("home", 2, "192.0.2.3", 3);
        nodes << device("guest", 3, "192.0.2.20", 20);
        nodes << device("home", 3, "192.0.2.1", 1);
        nodes << device("guest", 2, "192.0.2.21", 21);
        nodes << device("home", 2, "192.0.2.2", 2);
        Node lone;
        lone.product = QStringLiteral("Edge");
        lone.ssid = QStringLiteral("home");
        lone.ip = QStringLiteral("192.0.2.50");
        lone.mac = QStringLiteral("02:00:00:00:00:32");
        nodes << lone;
        backend.setNodes(nodes);
        QCOMPARE(shown->rowCount(), 4);
        QCOMPARE(shown->data(shown->index(0), DeviceModel::HiddenRole).toInt(), 2);
        QCOMPARE(shown->data(shown->index(1), DeviceModel::IpRole).toString(), QString("192.0.2.20"));
        QCOMPARE(shown->data(shown->index(2), DeviceModel::NestRole).toBool(), true);
        QCOMPARE(shown->data(shown->index(3), DeviceModel::ProductRole).toString(), QString("Edge"));
        QCOMPARE(shown->data(shown->index(3), DeviceModel::HeaderRole).toBool(), false);
    }

    void windowLoadsAndAnswersTheKeyboard() {
        // A temp language and theme, so the test never depends on the desktop's.
        QTemporaryDir dir;
        QCoreApplication::setApplicationVersion(QStringLiteral("0.1.0"));
        Translator translator(dir.path() + "/language");
        QCoreApplication::installTranslator(&translator);
        Theme theme(dir.path());
        Backend backend;

        QQmlApplicationEngine engine;
        QStringList warnings;
        connect(&engine, &QQmlEngine::warnings, this, [&](const QList<QQmlError> &errors) {
            for (const auto &error : errors)
                warnings << error.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(window);
        QVERIFY(QTest::qWaitForWindowExposed(window));
        window->requestActivate();
        QVERIFY(QTest::qWaitForWindowActive(window));

        auto *status = item(window->contentItem(), "status");
        auto *empty = item(window->contentItem(), "empty");
        auto *list = item(window->contentItem(), "list");
        auto *version = item(window->contentItem(), "version");
        auto *client = item(window->contentItem(), "client");
        QVERIFY(status);
        QVERIFY(empty);
        QVERIFY(list);
        QVERIFY(version);
        QVERIFY(client);
        QCOMPARE(version->property("text").toString(), QString("0.1.0"));
        QCOMPARE(version->property("font").value<QFont>().pixelSize(), 11);
        QCOMPARE(client->property("text").toString(), backend.clientAddress());
        QCOMPARE(client->property("font").value<QFont>().pixelSize(), 11);
        QCOMPARE(client->property("color").value<QColor>(), version->property("color").value<QColor>());
        QCOMPARE(client->property("visible").toBool(), !backend.clientAddress().isEmpty());
        QCOMPARE(status->property("text").toString(), QString("No devices answered."));
        QVERIFY(empty->isVisible());
        QCOMPARE(empty->property("text").toString(), QString("Press Space to search again"));
        auto *search = item(window->contentItem(), "search");
        auto *helpButton = item(window->contentItem(), "helpButton");
        QVERIFY(search);
        QVERIFY(helpButton);
        QCOMPARE(search->property("text").toString(), QString("Search"));
        QCOMPARE(helpButton->property("text").toString(), QString("Help"));
        QVERIFY(search->height() >= 32);
        QVERIFY(helpButton->height() >= 32);
        auto *searchLabel = qobject_cast<QQuickItem *>(search->property("contentItem").value<QObject *>());
        auto *helpLabel = qobject_cast<QQuickItem *>(helpButton->property("contentItem").value<QObject *>());
        QVERIFY(searchLabel);
        QVERIFY(helpLabel);
        QCOMPARE(searchLabel->property("text").toString(), QString("Search"));
        QCOMPARE(helpLabel->property("text").toString(), QString("Help"));
        QVERIFY(searchLabel->isVisible());
        QVERIFY(helpLabel->isVisible());
        QVERIFY(searchLabel->height() > 0);
        QVERIFY(helpLabel->height() > 0);
        QCOMPARE(searchLabel->property("color").value<QColor>(), theme.foreground());
        QCOMPARE(helpLabel->property("color").value<QColor>(), theme.foreground());
        auto *warning = item(window->contentItem(), "warning");
        QVERIFY(warning);
        QVERIFY(!warning->isVisible());

        // Synthetic replies only. search() would bind port 9999 and ask the live network.
        const unsigned char loft[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
        const unsigned char kitchen[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
        QList<Node> nodes;
        nodes << *parseDiscoveryReply(discoveryReply("home", "Lyra", 2, kitchen), QHostAddress("192.0.2.2"));
        auto main = *parseDiscoveryReply(discoveryReply("home", "Lyra", 3, loft, "Loft"), QHostAddress("192.0.2.1"));
        nodes << main;
        const QByteArray xml =
            "<root><device>"
            "<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
            "<friendlyName>Office</friendlyName>"
            "<manufacturer>AVM Berlin</manufacturer>"
            "<modelName>FRITZ!Box 7590</modelName>"
            "</device></root>";
        nodes << *parseDescription(xml, "http://192.0.2.10/desc.xml", QHostAddress("192.0.2.10"));
        backend.setNodes(nodes);

        QTRY_VERIFY(withText(window->contentItem(), QString("Main")));
        QTRY_VERIFY(withText(window->contentItem(), QString("Mesh")));
        QTRY_VERIFY(withText(window->contentItem(), QString("ASUS  ·  home")));
        QVERIFY(!withText(window->contentItem(), QString("Repeater")));
        QTRY_VERIFY(withText(window->contentItem(), QString("Loft")));
        QTRY_VERIFY(withText(window->contentItem(), QString("Office")));
        QTRY_VERIFY(withText(window->contentItem(), QString("AVM  ·  FRITZ!Box 7590")));
        QCOMPARE(status->property("text").toString(), QString("3 devices"));
        QVERIFY(!empty->isVisible());
        QCOMPARE(list->property("currentIndex").toInt(), 0);
        QTRY_VERIFY(item(window->contentItem(), "card"));
        const auto cards = [&] {
            QList<QQuickItem *> found;
            const auto walk = [&](auto &&self, QQuickItem *from) -> void {
                for (auto *child : from->childItems()) {
                    if (child->objectName() == QLatin1String("card"))
                        found.append(child);
                    self(self, child);
                }
            };
            walk(walk, window->contentItem());
            return found;
        };
        QTRY_VERIFY(cards().size() >= 2);
        const QColor selected = cards().at(0)->property("color").value<QColor>();
        const QColor other = cards().at(1)->property("color").value<QColor>();
        QVERIFY(selected != other);
        QTest::keyClick(window, Qt::Key_Down);
        QCOMPARE(list->property("currentIndex").toInt(), 1);
        QTRY_VERIFY(cards().at(1)->property("color").value<QColor>() != cards().at(0)->property("color").value<QColor>());
        QTest::keyClick(window, Qt::Key_Up);
        QCOMPARE(list->property("currentIndex").toInt(), 0);

        const QString nodeAddress = QStringLiteral("192.0.2.2   255.255.255.0");
        QTRY_VERIFY(withText(window->contentItem(), nodeAddress));
        QTest::keyClick(window, Qt::Key_Left);
        QTRY_COMPARE(backend.devices()->rowCount(), 2);
        QCOMPARE(list->property("currentIndex").toInt(), 0);
        QTRY_VERIFY(withText(window->contentItem(), QString("1")));
        QVERIFY(!withText(window->contentItem(), nodeAddress));
        QVERIFY(withText(window->contentItem(), QString("Loft")));
        QVERIFY(withText(window->contentItem(), QString("Office")));
        QTest::keyClick(window, Qt::Key_Right);
        QTRY_VERIFY(withText(window->contentItem(), nodeAddress));
        QVERIFY(!withText(window->contentItem(), QString("1")));

        // The main mark reads on the accent: black on the fallback yellow.
        QCOMPARE(withText(window->contentItem(), QString("Main"))->property("color").value<QColor>(),
                 theme.accentForeground());

        auto *help = window->findChild<QObject *>("help");
        QTest::keyClick(window, '?');
        QTRY_VERIFY(help->property("opened").toBool());
        QTest::keyClick(window, '?');
        QTRY_VERIFY(!help->property("visible").toBool());
        QTest::keyClick(window, '?');
        QTRY_VERIFY(help->property("opened").toBool());
        // A Material popup animates out: `opened` drops at once, `visible` after.
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!help->property("visible").toBool());

        QTest::mouseClick(window, Qt::LeftButton, Qt::NoModifier,
                          item(window->contentItem(), "helpButton")->mapToScene(
                              QPointF(item(window->contentItem(), "helpButton")->width() / 2,
                                      item(window->contentItem(), "helpButton")->height() / 2)).toPoint());
        QTRY_VERIFY(help->property("opened").toBool());
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!help->property("visible").toBool());

        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
        QCoreApplication::removeTranslator(&translator);
    }

    void busyPortWarnsEvenWhenDevicesAnswer() {
        QUdpSocket holder;
        QVERIFY(holder.bind(QHostAddress::AnyIPv4, 9999, QUdpSocket::DontShareAddress));

        QTemporaryDir dir;
        Translator translator(dir.path() + "/language");
        QCoreApplication::installTranslator(&translator);
        Theme theme(dir.path());
        Backend backend;

        QQmlApplicationEngine engine;
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(window);
        QVERIFY(QTest::qWaitForWindowExposed(window));

        backend.search();
        QTRY_VERIFY_WITH_TIMEOUT(!backend.searching(), 8000);
        QVERIFY(backend.portBusy());
        auto *warning = item(window->contentItem(), "warning");
        QVERIFY(warning);
        QTRY_VERIFY(warning->isVisible());
        QVERIFY(warning->property("text").toString().contains(QStringLiteral("Port 9999 is in use.")));

        // Other protocols can still fill the list. The warning stays up beside the count.
        const unsigned char mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
        backend.setNodes({*parseDiscoveryReply(discoveryReply("home", "Lyra", 3, mac, "Loft"), QHostAddress("192.0.2.1"))});
        auto *status = item(window->contentItem(), "status");
        QVERIFY(status);
        QTRY_COMPARE(status->property("text").toString(), QString("1 device"));
        QVERIFY(warning->isVisible());
        QVERIFY(warning->property("text").toString().contains(QStringLiteral("Port 9999 is in use.")));

        QCoreApplication::removeTranslator(&translator);
    }

    void helpAndVersionPrintAndExit() {
        const QString binary = QCoreApplication::applicationDirPath() + QStringLiteral("/nodes");
        if (!QFile::exists(binary))
            QSKIP("nodes binary is not next to the tests");
        QProcess help;
        help.start(binary, {QStringLiteral("--help")});
        QVERIFY(help.waitForFinished(3000));
        QCOMPARE(help.exitCode(), 0);
        QVERIFY(QString::fromUtf8(help.readAllStandardOutput()).contains(QStringLiteral("--demo")));
        QProcess version;
        version.start(binary, {QStringLiteral("--version")});
        QVERIFY(version.waitForFinished(3000));
        QCOMPARE(version.exitCode(), 0);
        QCOMPARE(QString::fromUtf8(version.readAllStandardOutput()).trimmed(), QStringLiteral("nodes 0.1.0"));
    }
};

QTEST_MAIN(NodesTests)
#include "nodes_tests.moc"
