# Nodes

ASUS Device Discovery for Linux. It finds the mesh on this network and opens its web page.

![Nodes](screenshot.png)

Nodes lists the ASUS units that answer, marks the main one, and opens its page. Phones, computers, and printers belong to a network scanner such as Nmap. The search never logs in and never sends a command.

The main unit is marked Main and the other units sit under it. The arrow, or Left and Right, folds them. The address at the bottom is this computer.

ASUS units reply on UDP 9999, and the query leaves from that same port. If one is missing, allow UDP 9999 from the local network. A unit with discovery turned off does not appear.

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
