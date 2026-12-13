# PyInstaller spec of the GUI (netlens-gui.exe): only the Qt parts NetLens uses, to keep the exe small.
# Used by build_exe.bat:  python -m PyInstaller --noconfirm netlens-gui.spec
import re

from PyInstaller.utils.hooks import collect_data_files

datas = collect_data_files("netlens")
# the MCP server is not run by NetLens: it is copied to the AI machine (AI → Save MCP server for the AI machine)
datas += [("netlens/mcp_server/netlens_mcp.py", "netlens/mcp_server"), ("netlens/mcp_server/README.md", "netlens/mcp_server")]
binaries = []
hiddenimports = ["netlens.live.ca", "netlens.bridge", "cryptography.hazmat.primitives.asymmetric.rsa", "cryptography.x509"]

EXCLUDES = [
    "tkinter", "matplotlib", "numpy", "PIL", "scipy", "pandas", "IPython", "pytest",
    "pygments", "markdown_it", "chardet", "multiprocessing", "unittest", "pydoc", "pydoc_data", "xmlrpc",
    "sqlite3", "_sqlite3", "lib2to3", "setuptools", "pip", "distutils",
    "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtQuickWidgets", "PySide6.QtQuickControls2", "PySide6.QtPdf",
    "PySide6.QtPdfWidgets", "PySide6.QtNetwork", "PySide6.QtOpenGL", "PySide6.QtOpenGLWidgets", "PySide6.QtSql",
    "PySide6.QtTest", "PySide6.QtDBus", "PySide6.QtXml", "PySide6.QtConcurrent", "PySide6.QtPrintSupport",
    "PySide6.QtVirtualKeyboard", "PySide6.QtMultimedia", "PySide6.QtWebEngineCore", "PySide6.QtHelp",
    "PySide6.QtDesigner", "PySide6.QtUiTools", "PySide6.QtSvgWidgets", "PySide6.QtStateMachine",
]

DROP = re.compile(
    r"(opengl32sw|d3dcompiler_\d+|Qt6(Quick|Qml|Pdf|Network|OpenGL|VirtualKeyboard|Wayland|Multimedia|Sql|Test|"
    r"Designer|Help|Xml|Concurrent|PrintSupport|StateMachine|SvgWidgets)\w*)\.(dll|so[.\d]*|pyd)$"
    r"|[\\/]translations[\\/]",
    re.I)
PLUGIN = re.compile(r"[\\/]plugins[\\/]([^\\/]+)[\\/]([^\\/]+)$", re.I)
KEEP_PLUGINS = {
    "platforms": re.compile(r"^(lib)?q(windows|xcb|offscreen|cocoa)", re.I),
    "styles": re.compile(r".", re.I),
    "imageformats": re.compile(r"^(lib)?q(ico|jpeg|gif)", re.I),
}


def keep(dest: str) -> bool:
    if DROP.search(dest):
        return False
    m = PLUGIN.search(dest)
    if m:
        rule = KEEP_PLUGINS.get(m.group(1).lower())
        return bool(rule and rule.search(m.group(2)))
    return True


a = Analysis(["run_netlens_gui.py"], pathex=[], binaries=binaries, datas=datas, hiddenimports=hiddenimports,
             excludes=EXCLUDES, noarchive=False)
a.binaries = [x for x in a.binaries if keep(x[0])]
a.datas = [x for x in a.datas if keep(x[0])]
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name="netlens-gui", icon="assets/netlens.ico",
          console=False, upx=False, strip=False, debug=False, runtime_tmpdir=None)
