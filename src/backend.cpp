#include "backend.h"

#include <QDesktopServices>
#include <QEventLoopLocker>
#include <QHash>
#include <QUrl>

int NodeModel::rowCount(const QModelIndex &parent) const {
    return parent.isValid() ? 0 : m_nodes.size();
}

QVariant NodeModel::data(const QModelIndex &index, int role) const {
    if (!index.isValid() || index.row() < 0 || index.row() >= m_nodes.size())
        return {};
    const Node &node = m_nodes.at(index.row());
    switch (role) {
    case ProductRole:
        return node.product;
    case VendorRole:
        return node.vendor;
    case SsidRole:
        return node.ssid;
    case IpRole:
        return node.ip;
    case MaskRole:
        return node.mask;
    case MacRole:
        return node.mac;
    case FirmwareRole:
        return node.firmware;
    case PrinterRole:
        return node.printer;
    case ModeRole:
        return node.mode;
    case MeshRole:
        return node.meshRole;
    default:
        return {};
    }
}

QHash<int, QByteArray> NodeModel::roleNames() const {
    return {{ProductRole, "product"}, {VendorRole, "vendor"}, {SsidRole, "ssid"},
            {IpRole, "ip"},           {MaskRole, "mask"},       {MacRole, "mac"},
            {FirmwareRole, "firmware"}, {PrinterRole, "printer"}, {ModeRole, "mode"},
            {MeshRole, "meshRole"}};
}

void NodeModel::setNodes(QList<Node> nodes) {
    beginResetModel();
    m_nodes = std::move(nodes);
    endResetModel();
    emit countChanged();
}

int DeviceModel::rowCount(const QModelIndex &parent) const {
    return parent.isValid() ? 0 : m_rows.size();
}

QVariant DeviceModel::data(const QModelIndex &index, int role) const {
    if (!index.isValid() || index.row() < 0 || index.row() >= m_rows.size())
        return {};
    const Row &row = m_rows.at(index.row());
    if (row.source < 0 || row.source >= m_nodes.size())
        return {};
    const Node &node = m_nodes.at(row.source);
    switch (role) {
    case ProductRole:
        return node.product;
    case VendorRole:
        return node.vendor;
    case SsidRole:
        return node.ssid;
    case IpRole:
        return node.ip;
    case MaskRole:
        return node.mask;
    case MacRole:
        return node.mac;
    case FirmwareRole:
        return node.firmware;
    case PrinterRole:
        return node.printer;
    case ModeRole:
        return node.mode;
    case MeshRole:
        return node.meshRole;
    case SourceRole:
        return row.source;
    case HeaderRole:
        return row.header;
    case ExpandedRole:
        return row.expanded;
    case HiddenRole:
        return row.hidden;
    case NestRole:
        return row.nest;
    case LastRole:
        return row.last;
    default:
        return {};
    }
}

QHash<int, QByteArray> DeviceModel::roleNames() const {
    return {{ProductRole, "product"}, {VendorRole, "vendor"},   {SsidRole, "ssid"},
            {IpRole, "ip"},           {MaskRole, "mask"},       {MacRole, "mac"},
            {FirmwareRole, "firmware"}, {PrinterRole, "printer"}, {ModeRole, "mode"},
            {MeshRole, "meshRole"},   {SourceRole, "source"},   {HeaderRole, "header"},
            {ExpandedRole, "expanded"}, {HiddenRole, "hidden"}, {NestRole, "nest"},
            {LastRole, "last"}};
}

void DeviceModel::setNodes(const QList<Node> &nodes) {
    m_nodes = nodes;
    rebuild();
}

void DeviceModel::setOpen(int visibleIndex, bool open) {
    if (visibleIndex < 0 || visibleIndex >= m_rows.size())
        return;
    const QString key = m_rows.at(visibleIndex).key;
    if (key.isEmpty())
        return;
    const bool collapsed = m_collapsed.contains(key);
    if (open == !collapsed)
        return;
    if (open)
        m_collapsed.remove(key);
    else
        m_collapsed.insert(key);
    rebuild();
}

int DeviceModel::sourceAt(int visibleIndex) const {
    if (visibleIndex < 0 || visibleIndex >= m_rows.size())
        return -1;
    return m_rows.at(visibleIndex).source;
}

int DeviceModel::visibleOf(int source) const {
    if (source < 0 || source >= m_nodes.size())
        return -1;
    for (int i = 0; i < m_rows.size(); ++i)
        if (m_rows.at(i).source == source)
            return i;
    const QString key = m_nodes.at(source).ssid;
    for (int i = 0; i < m_rows.size(); ++i)
        if (m_rows.at(i).header && m_rows.at(i).key == key)
            return i;
    return -1;
}

void DeviceModel::rebuild() {
    struct Group {
        QString key;
        QList<int> rows;
        bool mesh = false;
    };
    QList<Group> groups;
    QHash<QString, int> meshAt;
    for (int i = 0; i < m_nodes.size(); ++i) {
        const Node &node = m_nodes.at(i);
        const bool member = !node.ssid.isEmpty()
            && (node.meshRole == QLatin1String("main") || node.meshRole == QLatin1String("node"));
        if (!member) {
            groups.append(Group{QString(), {i}, false});
            continue;
        }
        if (!meshAt.contains(node.ssid)) {
            meshAt.insert(node.ssid, groups.size());
            groups.append(Group{node.ssid, {}, true});
        }
        groups[meshAt.value(node.ssid)].rows.append(i);
    }

    QList<Row> rows;
    for (const Group &group : groups) {
        const bool mesh = group.mesh && group.rows.size() > 1;
        const bool expanded = !mesh || !m_collapsed.contains(group.key);
        const int count = mesh && !expanded ? 1 : group.rows.size();
        for (int i = 0; i < count; ++i) {
            Row row;
            row.source = group.rows.at(i);
            row.key = group.key;
            row.header = mesh && i == 0;
            row.expanded = expanded;
            row.hidden = row.header && !expanded ? group.rows.size() - 1 : 0;
            row.nest = mesh && expanded && i > 0;
            row.last = i == count - 1;
            rows.append(row);
        }
    }

    beginResetModel();
    m_rows = std::move(rows);
    endResetModel();
}

Node NodeModel::nodeAt(int row) const {
    if (row < 0 || row >= m_nodes.size())
        return {};
    return m_nodes.at(row);
}

void ScanThread::run() {
    // Closing the window must not quit while a search is still on the network.
    const QEventLoopLocker locker;
    outcome = scanLan();
}

Backend::Backend(QObject *parent) : QObject(parent) {
    setClientAddress(localLanAddresses().join(QStringLiteral("  ·  ")));
}

void Backend::setClientAddress(const QString &address) {
    if (m_clientAddress == address)
        return;
    m_clientAddress = address;
    emit clientAddressChanged();
}

void Backend::search() {
    if (m_searching)
        return;
    m_searching = true;
    if (m_portBusy) {
        m_portBusy = false;
        emit portBusyChanged();
    }
    if (!m_skippedInterfaces.isEmpty()) {
        m_skippedInterfaces.clear();
        emit skippedInterfacesChanged();
    }
    emit searchingChanged();

    auto *thread = new ScanThread;
    connect(thread, &QThread::finished, this, [this, thread] {
        m_portBusy = thread->outcome.error == ScanError::PortBusy;
        m_skippedInterfaces = thread->outcome.skipped;
        setNodes(thread->outcome.nodes);
        thread->deleteLater();
        m_searching = false;
        setClientAddress(localLanAddresses().join(QStringLiteral("  ·  ")));
        emit portBusyChanged();
        emit skippedInterfacesChanged();
        emit searchingChanged();
    });
    thread->start();
}

void Backend::openAt(int row) {
    const Node node = m_nodes.nodeAt(row);
    QUrl page;
    if (!node.url.isEmpty()) {
        const QUrl published(node.url);
        if (isLanPage(published))
            page = published;
    }
    if (!page.isValid()) {
        const QUrl fallback(QStringLiteral("http://") + node.ip);
        if (isLanPage(fallback))
            page = fallback;
    }
    if (page.isValid())
        QDesktopServices::openUrl(page);
}

void Backend::setNodes(QList<Node> nodes) {
    assignMeshRoles(nodes);
    m_devices.setNodes(nodes);
    m_nodes.setNodes(std::move(nodes));
}

void Backend::showDemo() {
    Node main;
    main.vendor = QStringLiteral("ASUS");
    main.product = QStringLiteral("Lyra");
    main.ssid = QStringLiteral("home");
    main.ip = QStringLiteral("192.0.2.1");
    main.mask = QStringLiteral("255.255.255.0");
    main.mac = QStringLiteral("02:00:00:00:00:01");
    main.firmware = QStringLiteral("3.0.0.1");
    main.printer = QStringLiteral("Loft");
    main.mode = 3;

    Node living = main;
    living.printer = QStringLiteral("Kitchen");
    living.ip = QStringLiteral("192.0.2.2");
    living.mac = QStringLiteral("02:00:00:00:00:02");
    living.mode = 2;

    Node aisle = main;
    aisle.printer = QStringLiteral("Study");
    aisle.ip = QStringLiteral("192.0.2.3");
    aisle.mac = QStringLiteral("02:00:00:00:00:03");
    aisle.mode = 2;

    Node office;
    office.vendor = QStringLiteral("AVM");
    office.product = QStringLiteral("FRITZ!Box 7590");
    office.printer = QStringLiteral("Office");
    office.ip = QStringLiteral("192.0.2.10");
    office.mac = QStringLiteral("02:00:00:00:00:10");
    office.firmware = QStringLiteral("7.57");

    setNodes({aisle, office, main, living});
    // TEST-NET, like the rows above, so a demo shot never shows this computer.
    setClientAddress(QStringLiteral("192.0.2.100"));
    if (m_portBusy) {
        m_portBusy = false;
        emit portBusyChanged();
    }
    if (!m_skippedInterfaces.isEmpty()) {
        m_skippedInterfaces.clear();
        emit skippedInterfacesChanged();
    }
}
