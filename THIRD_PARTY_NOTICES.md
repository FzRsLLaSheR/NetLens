# Third-party notices

NetLens is licensed under the Apache License 2.0 (see `LICENSE`). It bundles or depends on the following
components, each under its own license.

## Bundled with NetLens

| Component | Use | License |
|---|---|---|
| [WinDivert 2.2](https://github.com/basil00/WinDivert) (`WinDivert.dll`, `WinDivert64.sys`) | Packet diversion and socket events in live mode | LGPL-3.0 (or GPL-2.0), see `netlens/bin/WinDivert-LICENSE.txt` |
| [Inter](https://github.com/rsms/inter) | Interface font | SIL Open Font License 1.1, see `netlens/gui/fonts/Inter-OFL.txt` |
| [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) | Monospaced font | SIL Open Font License 1.1, see `netlens/gui/fonts/JetBrainsMono-OFL.txt` |

WinDivert is used unmodified, as the binaries published by its author, and is loaded at run time. Its source code
is available at <https://github.com/basil00/WinDivert>; you may replace the bundled DLL and driver with your own
build of the same version.

## Python packages (installed with NetLens, included in the Windows executables)

| Package | License |
|---|---|
| [dpkt](https://github.com/kbandla/dpkt) | BSD-3-Clause |
| [PyYAML](https://github.com/yaml/pyyaml) | MIT |
| [pefile](https://github.com/erocarrera/pefile) | MIT |
| [cryptography](https://github.com/pyca/cryptography) | Apache-2.0 or BSD-3-Clause |
| [PySide6 / Qt for Python](https://doc.qt.io/qtforpython/) (GUI only) | LGPL-3.0 |

PySide6 and Qt are used under the LGPL-3.0, unmodified and dynamically linked: the executables carry the Qt and
PySide6 libraries as separate files, unpacked at run time. To use your own build of them, run NetLens from source
(`pip install -e ".[gui]"`) with the PySide6 of your choice. Source code: <https://code.qt.io/>.

## Windows executables

The executables are built with [PyInstaller](https://pyinstaller.org) (GPL-2.0 with the bootloader exception,
which allows distributing the result under any license) and contain the
[Python](https://www.python.org) runtime (Python Software Foundation License).
