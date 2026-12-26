# Nodes

ASUS Device Discovery for Linux.

![Nodes](screenshot.png)

Mesh nodes are grouped under the main unit. Left and Right fold the group. A repeater stays on its own row. The address in the corner is this computer.

ASUS units answer on UDP 9999, and the query has to be sent from that port. If one is missing, allow UDP 9999 from the local network. A unit with discovery turned off does not answer. Nodes does not log in.

| Key | Action |
| --- | --- |
| Space | Search again |
| Return | Open the web page |
| Up, Down | Select a device |
| Left, Right | Collapse or expand a mesh |
| ? | Show or hide the shortcuts |
| Esc | Close the shortcuts |
| Q | Quit |

Search and Help are also on the window. `--demo` shows sample devices.

## Build

```
bin/build
bin/test
cmake --install build --prefix ~/.local
```

On Arch Linux install `cmake`, `qt6-base`, `qt6-declarative`, and `qt6-svg`. On Debian or Ubuntu install `cmake`, `g++`, `qt6-base-dev`, `qt6-declarative-dev`, `qt6-svg-dev`, `qml6-module-qtquick`, `qml6-module-qtquick-controls`, and `qml6-module-qtquick-layouts`.

CMake and Qt 6: Core, Gui, Network, Qml, Quick, QuickControls2, DBus. MIT.
