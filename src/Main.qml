import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ApplicationWindow {
    id: win
    width: 680
    height: 640
    minimumWidth: 560
    minimumHeight: 420
    visible: true
    title: qsTr("Nodes")
    color: theme.background

    Material.theme: theme.light ? Material.Light : Material.Dark
    Material.accent: theme.accent
    Material.background: theme.background
    Material.foreground: theme.foreground

    readonly property bool rightToLeft: Qt.application.layoutDirection === Qt.RightToLeft
    // In Arabic, AlignLeft is the right edge. AlignRight would be flipped back.
    readonly property color muted: theme.colors.muted || theme.colors.dark_foreground || theme.foreground
    readonly property color card: theme.colors.lighter_background || theme.colors.background || theme.background

    // Reading translator.language keeps the line in the new language.
    readonly property string summary: {
        const language = translator.language
        if (backend.searching)
            return qsTr("Searching…")
        if (backend.nodes.count === 0)
            return qsTr("No devices answered.")
        return qsTr("%Ln devices", "", backend.nodes.count)
    }

    readonly property string warning: {
        const language = translator.language
        const parts = []
        if (backend.portBusy)
            parts.push(qsTr("Port 9999 is in use."))
        if (backend.skippedInterfaces.length > 0)
            parts.push(qsTr("Could not search %1.").arg(backend.skippedInterfaces.join(", ")))
        return parts.join(" ")
    }

    function modeName(mode) {
        const language = translator.language
        switch (mode) {
        case 1: return qsTr("Router")
        case 2: return qsTr("Repeater")
        case 3: return qsTr("Access point")
        case 4: return qsTr("Hotspot")
        }
        return ""
    }

    function chipText(meshRole, mode) {
        const language = translator.language
        if (meshRole === "main")
            return qsTr("Main")
        if (meshRole === "node")
            return qsTr("Mesh")
        return modeName(mode)
    }

    function toggleHelp() {
        if (help.opened)
            help.close()
        else
            help.open()
    }

    Shortcut { sequence: "?"; context: Qt.ApplicationShortcut; onActivated: win.toggleHelp() }
    Shortcut { sequence: "Q"; onActivated: Qt.quit() }
    Shortcut { sequence: "Space"; onActivated: backend.search() }
    Shortcut { sequence: "Return"; enabled: list.count > 0; onActivated: backend.openAt(backend.devices.sourceAt(list.currentIndex)) }
    // The device that stays selected when a mesh folds and its row number changes.
    property int selectedSource: -1

    function choose(index) {
        if (index < 0 || index >= list.count)
            return
        list.currentIndex = index
        selectedSource = backend.devices.sourceAt(index)
    }

    Shortcut { sequence: "Up"; enabled: list.count > 0; onActivated: win.choose(list.currentIndex - 1) }
    Shortcut { sequence: "Down"; enabled: list.count > 0; onActivated: win.choose(list.currentIndex + 1) }
    Shortcut { sequence: "Left"; enabled: list.count > 0; onActivated: backend.devices.setOpen(list.currentIndex, win.rightToLeft) }
    Shortcut { sequence: "Right"; enabled: list.count > 0; onActivated: backend.devices.setOpen(list.currentIndex, !win.rightToLeft) }

    Item {
        anchors.fill: parent
        LayoutMirroring.enabled: win.rightToLeft
        LayoutMirroring.childrenInherit: true

        ColumnLayout {
            anchors.fill: parent
            anchors.margins: 24
            spacing: 16

            RowLayout {
                Layout.fillWidth: true
                spacing: 16

                Label {
                    text: qsTr("Nodes")
                    font.pixelSize: 28
                    font.weight: Font.Medium
                }
                Item { Layout.fillWidth: true }
                Button {
                    id: searchButton
                    objectName: "search"
                    text: qsTr("Search")
                    enabled: !backend.searching
                    onClicked: backend.search()
                    // Qt 6.8 Material buttons pad 14px above and below the label.
                    // A fixed 28px height leaves the label with no room, so the
                    // button draws as an empty pill.
                    contentItem: Label {
                        text: searchButton.text
                        font: searchButton.font
                        color: searchButton.enabled ? theme.foreground : win.muted
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }
                Button {
                    id: helpButton
                    objectName: "helpButton"
                    text: qsTr("Help")
                    onClicked: win.toggleHelp()
                    contentItem: Label {
                        text: helpButton.text
                        font: helpButton.font
                        color: theme.foreground
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }
                Label {
                    objectName: "status"
                    text: win.summary
                    color: win.muted
                    font.pixelSize: 14
                }
            }

            Label {
                objectName: "warning"
                visible: text !== "" && !backend.searching
                Layout.fillWidth: true
                text: win.warning
                color: theme.colors.yellow || theme.accent
                font.pixelSize: 13
                wrapMode: Text.Wrap
            }

            ListView {
                id: list
                objectName: "list"
                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                spacing: 0
                model: backend.devices
                boundsBehavior: Flickable.StopAtBounds
                ScrollBar.vertical: ScrollBar {
                    policy: ScrollBar.AlwaysOn
                    visible: list.contentHeight > list.height + 1
                    width: 10
                    contentItem: Rectangle {
                        implicitWidth: 8
                        radius: 4
                        color: win.muted
                    }
                }
                // A binding here would pin the selection on the first row.
                keyNavigationEnabled: false
                onCountChanged: {
                    if (count === 0) {
                        currentIndex = -1
                        return
                    }
                    const keep = win.selectedSource < 0 ? 0 : backend.devices.visibleOf(win.selectedSource)
                    currentIndex = keep >= 0 ? keep : 0
                    if (win.selectedSource < 0 || keep < 0)
                        win.selectedSource = backend.devices.sourceAt(currentIndex)
                }

                Label {
                    objectName: "empty"
                    anchors.centerIn: parent
                    visible: list.count === 0 && !backend.searching
                    text: qsTr("Press Space to search again")
                    color: win.muted
                }

                delegate: Item {
                    id: row
                    required property int index
                    required property string product
                    required property string vendor
                    required property string ssid
                    required property string ip
                    required property string mask
                    required property string mac
                    required property string firmware
                    required property string printer
                    required property int mode
                    required property string meshRole
                    required property int source
                    required property bool header
                    required property bool expanded
                    required property int hidden
                    required property bool nest
                    required property bool last

                    width: ListView.view.width
                    // Nodes of one mesh sit close together. The next network gets a gap.
                    height: card.height + (last ? 10 : 2)
                    // Attached to the delegate root. A child Rectangle does not see it.
                    readonly property bool current: ListView.isCurrentItem

                    Rectangle {
                        id: card
                        objectName: "card"
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.top: parent.top
                        anchors.leftMargin: nest ? 28 : 0
                        height: body.implicitHeight + 28
                        radius: theme.radius
                        color: row.current ? (theme.colors.selection || theme.accent) : win.card
                        border.width: row.current ? 2 : 1
                        border.color: row.current ? theme.accent : (theme.colors.border || theme.colors.selection || win.muted)

                    ColumnLayout {
                        id: body
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.top: parent.top
                        anchors.margins: 14
                        spacing: 4

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 12

                            Label {
                                visible: header
                                text: expanded ? "▾" : (win.rightToLeft ? "◂" : "▸")
                                color: fold.containsMouse ? theme.foreground : win.muted
                                font.pixelSize: 16
                                Layout.preferredWidth: 16
                            }
                            Label {
                                objectName: "hidden"
                                visible: text !== ""
                                text: header && hidden > 0 ? "" + hidden : ""
                                color: win.muted
                                font.pixelSize: 13
                            }
                            Label {
                                Layout.fillWidth: true
                                text: printer !== "" ? printer : (product !== "" ? product : mac)
                                font.pixelSize: 18
                                font.weight: Font.Medium
                                horizontalAlignment: Text.AlignLeft
                                elide: Text.ElideRight
                            }
                            Rectangle {
                                visible: chip.text !== ""
                                radius: Math.min(4, theme.radius)
                                color: meshRole === "main" ? theme.accent : "transparent"
                                border.width: meshRole === "main" ? 0 : 1
                                border.color: win.muted
                                implicitWidth: chip.implicitWidth + 16
                                implicitHeight: chip.implicitHeight + 6

                                Label {
                                    id: chip
                                    anchors.centerIn: parent
                                    text: win.chipText(meshRole, mode)
                                    font.pixelSize: 12
                                    font.weight: Font.Medium
                                    color: meshRole === "main" ? theme.accentForeground : win.muted
                                }
                            }
                        }

                        Label {
                            Layout.fillWidth: true
                            visible: text !== ""
                            text: {
                                const parts = []
                                const named = win.modeName(mode)
                                const title = printer !== "" ? printer : product
                                // sw_mode 2 is both a mesh satellite and a repeater. The chip
                                // says which, so the line does not call a mesh unit a repeater.
                                if (meshRole === "main" && named !== "")
                                    parts.push(named)
                                if (vendor !== "" && title.indexOf(vendor) < 0 && product.indexOf(vendor) < 0)
                                    parts.push(vendor)
                                if (product !== "" && product !== title)
                                    parts.push(product)
                                if (ssid !== "")
                                    parts.push(ssid)
                                return parts.join("  ·  ")
                            }
                            color: win.muted
                            font.pixelSize: 13
                            horizontalAlignment: Text.AlignLeft
                            elide: Text.ElideRight
                        }

                        Label {
                            Layout.fillWidth: true
                            text: mask !== "" ? ip + "   " + mask : ip
                            font.pixelSize: 14
                            horizontalAlignment: Text.AlignLeft
                            elide: Text.ElideRight
                        }

                        Label {
                            Layout.fillWidth: true
                            visible: firmware !== "" || mac !== ""
                            text: [firmware, mac].filter(function (part) { return part !== "" }).join("   ")
                            color: win.muted
                            font.pixelSize: 12
                            horizontalAlignment: Text.AlignLeft
                            elide: Text.ElideRight
                        }

                    }

                        MouseArea {
                            anchors.fill: parent
                            onClicked: win.choose(index)
                            onDoubleClicked: backend.openAt(source)
                        }
                    }

                    // Above the card, so the arrow folds the mesh and the rest of the row still selects it.
                    MouseArea {
                        id: fold
                        z: 2
                        visible: header
                        hoverEnabled: true
                        anchors.left: parent.left
                        anchors.top: parent.top
                        anchors.leftMargin: 8
                        anchors.topMargin: 6
                        width: 44
                        height: 32
                        onClicked: {
                            win.choose(index)
                            backend.devices.setOpen(index, !expanded)
                        }
                    }
                }
            }

            RowLayout {
                Layout.fillWidth: true
                Layout.topMargin: -8
                spacing: 16

                Label {
                    id: clientAddress
                    objectName: "client"
                    visible: text !== ""
                    Layout.fillWidth: true
                    text: backend.clientAddress
                    color: win.muted
                    font.pixelSize: 11
                    horizontalAlignment: Text.AlignLeft
                    elide: Text.ElideRight
                }
                Item {
                    Layout.fillWidth: true
                    visible: clientAddress.text === ""
                }
                Label {
                    objectName: "version"
                    text: Qt.application.version
                    color: win.muted
                    font.pixelSize: 11
                }
            }
        }

    }

    Popup {
        id: help
        objectName: "help"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        padding: 24
        onOpened: helpBody.forceActiveFocus()
        background: Rectangle {
            color: theme.background
            border.color: theme.colors.selection || theme.accent
            radius: theme.radius
        }

        ColumnLayout {
            id: helpBody
            spacing: 8
            focus: true
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Repeater {
                model: [
                    { keys: "Space", action: qsTr("Search again") },
                    { keys: "Return", action: qsTr("Open the web page") },
                    { keys: "Up", action: qsTr("Select the previous device") },
                    { keys: "Down", action: qsTr("Select the next device") },
                    { keys: "Left, Right", action: qsTr("Collapse or expand a mesh") },
                    { keys: "?", action: qsTr("Show or hide the shortcuts") },
                    { keys: "Esc", action: qsTr("Close the shortcuts") },
                    { keys: "Q", action: qsTr("Quit") }
                ]
                delegate: RowLayout {
                    required property var modelData
                    spacing: 24

                    Label {
                        Layout.preferredWidth: 72
                        text: modelData.keys
                        color: theme.accent
                        font.bold: true
                    }
                    Label { text: modelData.action }
                }
            }
        }
    }
}
