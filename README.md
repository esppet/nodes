# Nodes

ASUS Device Discovery for Linux. It finds the routers that answer on this network and opens their web page.

![Nodes](screenshot.png)

Nodes speaks the discovery protocols those routers already use. It lists the ones that answer, marks the main unit of an ASUS mesh, and opens that unit's page. Phones, computers, and printers belong to a network scanner such as Nmap. The search never logs in and never sends a command.

On an ASUS mesh, the main unit is marked Main and the other units sit under it. The arrow, or Left and Right, folds them. A router outside that mesh stays on its own line. The address at the bottom is this computer.

| Routers | Discovery |
| --- | --- |
| ASUS, including AiMesh | UDP 9999. The query leaves from that same port. |
| Netgear, TP-Link, Linksys, D-Link, AVM, Huawei, Zyxel, and most other gateways | UPnP, when the router has it on |
| Ubiquiti, including EdgeRouter | UDP 10001. An EdgeRouter answers a direct probe, not the broadcast. |
| MikroTik | UDP 5678 |

A router stays hidden when discovery is turned off, when only a cloud account can see it, or when it is on another subnet. eero and Google Nest are often in the cloud case. If an ASUS router is missing, allow UDP 9999 from the local network.

| Key | Action |
| --- | --- |
| Space | Search again |
| Return | Open the web page |
| Up, Down | Select a device |
| Left, Right | Collapse or expand a mesh |
| ? | Show or hide the shortcuts |
| Q | Quit |

## Build

```
bin/build
bin/test
cmake --install build --prefix ~/.local
```

The build needs CMake and Qt 6: Core, Gui, Network, Qml, Quick, QuickControls2, and DBus. Nodes is MIT licensed. Theme and language handling started from the Omarchy app templates.
