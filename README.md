# Nodes

Find routers on the local network and open their web page.

![Nodes](screenshot.png)

Nodes asks the local network and lists the routers that answer. On an ASUS mesh, the main unit is marked Main and the others sit under it. The address at the bottom is this computer.

| Routers | Discovery |
| --- | --- |
| ASUS, including AiMesh | UDP 9999 |
| Netgear, TP-Link, Linksys, D-Link, AVM, Huawei, Zyxel, and most other gateways | UPnP, when the router has it on |
| Ubiquiti, including EdgeRouter | UDP 10001. An EdgeRouter answers a direct probe, not the broadcast. |
| MikroTik | UDP 5678 |

A router with discovery turned off does not appear. The search never logs in and never sends a command.

| Key | Action |
| --- | --- |
| Space | Search again |
| Return | Open the web page |
| Up, Down | Select a device |
| Left, Right | Collapse or expand a mesh |
| ? | Show or hide the shortcuts |
| Q | Quit |

ASUS devices reply to UDP port 9999. If one is missing, allow that port from the local network.
