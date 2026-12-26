# Nodes

Nodes is an ASUS Device Discovery tool for Linux.

![Nodes](screenshot.png)

If an ASUS unit doesn't show up, make sure UDP port 9999 is allowed from the local network and that discovery is enabled on the unit. Nodes sends its search from that port, because ASUS units ignore requests from any other port. It never logs in to your devices.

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

You'll need CMake and Qt 6, with the Core, Gui, Network, Qml, Quick, QuickControls2 and DBus modules. Released under the MIT license.
