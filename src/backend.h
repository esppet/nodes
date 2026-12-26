#pragma once

#include "discovery.h"

#include <QAbstractListModel>
#include <QSet>
#include <QStringList>
#include <QThread>

class NodeModel : public QAbstractListModel {
    Q_OBJECT
    Q_PROPERTY(int count READ count NOTIFY countChanged)

public:
    enum Role {
        ProductRole = Qt::UserRole + 1,
        VendorRole,
        SsidRole,
        IpRole,
        MaskRole,
        MacRole,
        FirmwareRole,
        PrinterRole,
        ModeRole,
        MeshRole
    };

    explicit NodeModel(QObject *parent = nullptr) : QAbstractListModel(parent) {}

    int rowCount(const QModelIndex &parent = {}) const override;
    int count() const { return m_nodes.size(); }
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;

    void setNodes(QList<Node> nodes);
    Node nodeAt(int row) const;

signals:
    void countChanged();

private:
    QList<Node> m_nodes;
};

// The rows on screen. A mesh is contiguous: its main unit, then its nodes
// indented under it. Folding keeps the main unit and hides the nodes.
class DeviceModel : public QAbstractListModel {
    Q_OBJECT

public:
    enum Role {
        ProductRole = Qt::UserRole + 1,
        VendorRole,
        SsidRole,
        IpRole,
        MaskRole,
        MacRole,
        FirmwareRole,
        PrinterRole,
        ModeRole,
        MeshRole,
        SourceRole,
        HeaderRole,
        ExpandedRole,
        HiddenRole,
        NestRole,
        LastRole
    };

    explicit DeviceModel(QObject *parent = nullptr) : QAbstractListModel(parent) {}

    int rowCount(const QModelIndex &parent = {}) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;

    void setNodes(const QList<Node> &nodes);
    // visibleIndex is a row on screen. Nodes of the same mesh follow their main unit.
    Q_INVOKABLE void setOpen(int visibleIndex, bool open);
    Q_INVOKABLE int sourceAt(int visibleIndex) const;
    // The on-screen row for a device, or its main unit when the mesh is folded.
    Q_INVOKABLE int visibleOf(int source) const;

private:
    struct Row {
        int source = 0;
        QString key;
        bool header = false;
        bool expanded = false;
        int hidden = 0;
        bool nest = false;
        bool last = false;
    };

    void rebuild();

    QList<Node> m_nodes;
    QList<Row> m_rows;
    QSet<QString> m_collapsed;
};

class ScanThread : public QThread {
    Q_OBJECT

public:
    ScanOutcome outcome;

protected:
    void run() override;
};

class Backend : public QObject {
    Q_OBJECT
    Q_PROPERTY(NodeModel *nodes READ nodes CONSTANT)
    Q_PROPERTY(DeviceModel *devices READ devices CONSTANT)
    Q_PROPERTY(QString clientAddress READ clientAddress NOTIFY clientAddressChanged)
    Q_PROPERTY(bool searching READ searching NOTIFY searchingChanged)
    Q_PROPERTY(bool portBusy READ portBusy NOTIFY portBusyChanged)
    Q_PROPERTY(QStringList skippedInterfaces READ skippedInterfaces NOTIFY skippedInterfacesChanged)

public:
    explicit Backend(QObject *parent = nullptr);

    NodeModel *nodes() { return &m_nodes; }
    DeviceModel *devices() { return &m_devices; }
    QString clientAddress() const { return m_clientAddress; }
    bool searching() const { return m_searching; }
    bool portBusy() const { return m_portBusy; }
    QStringList skippedInterfaces() const { return m_skippedInterfaces; }

    Q_INVOKABLE void search();
    Q_INVOKABLE void openAt(int row);
    // Made-up devices, for the screenshot and for trying the window.
    Q_INVOKABLE void showDemo();
    void setNodes(QList<Node> nodes);

signals:
    void searchingChanged();
    void portBusyChanged();
    void skippedInterfacesChanged();
    void clientAddressChanged();

private:
    void setClientAddress(const QString &address);

    NodeModel m_nodes;
    DeviceModel m_devices;
    QString m_clientAddress;
    bool m_searching = false;
    bool m_portBusy = false;
    QStringList m_skippedInterfaces;
};
