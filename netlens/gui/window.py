"""Main window: page list on the left, page on the right; pcap analysis and live sessions in worker threads."""
from __future__ import annotations

import json
import os
import sys
import time
import traceback

from PySide6.QtCore import QObject, QSettings, QSize, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QIcon, QKeySequence, QPainter, QPen, QPixmap
from PySide6.QtWidgets import (QApplication, QCheckBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout,
                               QHBoxLayout, QLabel, QLineEdit, QMainWindow,
                               QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QSplitter, QStackedWidget,
                               QToolBar, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from .. import __version__
from . import pages
from .theme import VERDICT_COLOR, apply_theme
from .widgets import mono_font

IS_WINDOWS = sys.platform == "win32"
ROLE_KEY, ROLE_PAGE, ROLE_ICON = Qt.UserRole, Qt.UserRole + 1, Qt.UserRole + 2


def dot_icon(color: str) -> QIcon:
    pm = QPixmap(14, 14)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    p.setBrush(QColor(color))
    p.setPen(Qt.NoPen)
    p.drawEllipse(2, 2, 10, 10)
    p.end()
    return QIcon(pm)


def _iocs_text(rep: dict) -> str:
    out = []
    for k in ("domains", "ips", "urls", "sha256", "ja3", "ja4", "accounts", "user_agents"):
        out += rep.get("iocs", {}).get(k, [])
    return "\n".join(out)


def app_icon() -> QIcon:
    """A lens over three network nodes."""
    icon = QIcon()
    for size in (16, 24, 32, 48, 64, 128, 256):
        pm = QPixmap(size, size)
        pm.fill(Qt.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.Antialiasing)
        s = size / 64
        p.setPen(QPen(QColor("#539bf5"), 3.2 * s))
        p.drawLine(14 * s, 14 * s, 32 * s, 32 * s)
        p.drawLine(14 * s, 44 * s, 32 * s, 32 * s)
        p.drawLine(32 * s, 32 * s, 12 * s, 30 * s)
        p.setPen(Qt.NoPen)
        p.setBrush(QColor("#2d333b"))
        for x, y in ((14, 14), (14, 44), (12, 30)):
            p.drawEllipse((x - 5) * s, (y - 5) * s, 10 * s, 10 * s)
        p.setBrush(QColor("#539bf5"))
        for x, y in ((14, 14), (14, 44), (12, 30)):
            p.drawEllipse((x - 3) * s, (y - 3) * s, 6 * s, 6 * s)
        p.setPen(QPen(QColor("#e5534b"), 6 * s, Qt.SolidLine, Qt.RoundCap))
        p.drawLine(48 * s, 48 * s, 59 * s, 59 * s)
        p.setPen(QPen(QColor("#f0f3f6"), 4.5 * s))
        p.setBrush(QColor(83, 155, 245, 70))
        p.drawEllipse(26 * s, 26 * s, 26 * s, 26 * s)
        p.end()
        icon.addPixmap(pm)
    return icon


class Worker(QThread):
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, fn, *args):
        super().__init__()
        self.fn, self.args = fn, args

    def run(self):
        try:
            self.done.emit(self.fn(*self.args))
        except Exception as e:
            self.failed.emit(f"{type(e).__name__}: {e}\n\n{traceback.format_exc()}")


class LiveDialog(QDialog):
    def __init__(self, parent, settings: QSettings):
        super().__init__(parent)
        self.setWindowTitle("Start live analysis")
        self.settings = settings
        lay = QVBoxLayout(self)
        lay.addWidget(QLabel("NetLens diverts all the outgoing traffic of this machine to its fake servers "
                             "(nothing reaches the Internet), follows the processes and inspects their memory.\n"
                             "Use it only inside an analysis VM, one sample per session, starting from a clean "
                             "snapshot of the VM."))
        form = QFormLayout()
        self.sample = QLineEdit(settings.value("live/sample", ""))
        pick = QPushButton("Browse…")
        pick.clicked.connect(self._pick)
        row = QHBoxLayout()
        row.addWidget(self.sample, 1)
        row.addWidget(pick)
        form.addRow("Sample to run (optional)", row)
        self.args = QLineEdit(settings.value("live/args", ""))
        self.args.setPlaceholderText("arguments; for a DLL the export to call (default DllRegisterServer)")
        form.addRow("Arguments", self.args)
        self.out = QLineEdit("")
        self.out.setPlaceholderText("Documents\\NetLens\\session_<date> (default)")
        form.addRow("Session folder", self.out)
        lay.addLayout(form)
        self.tls = QCheckBox("Terminate TLS with a fake certificate (see HTTPS of clients that do not check it)")
        self.fix = QCheckBox("Add a default gateway / DNS server if the VM has none (undone at the end)")
        self.trust = QCheckBox("Make Windows trust the fake certificate for this session (decrypts .NET, "
                               "PowerShell, WinHTTP clients; removed at the end)")
        self.mem = QCheckBox("Inspect process memory (hollowing, injected images) and dump what is found")
        self.tls.toggled.connect(self.trust.setEnabled)
        for cb, key in ((self.tls, "tls"), (self.trust, "trust"), (self.fix, "fix"), (self.mem, "mem")):
            cb.setChecked(settings.value(f"live/{key}", True, type=bool))
            lay.addWidget(cb)
        self.trust.setEnabled(self.tls.isChecked())
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.button(QDialogButtonBox.Ok).setText("Start")
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self.resize(640, 0)

    def _pick(self):
        fn, _ = QFileDialog.getOpenFileName(self, "Sample", os.path.dirname(self.sample.text()),
                                            "Programs and scripts (*.exe *.dll *.js *.vbs *.ps1 *.bat *.cmd *.hta "
                                            "*.msi *.wsf *.jse *.vbe);;All files (*)")
        if fn:
            self.sample.setText(os.path.normpath(fn))

    def accept(self):
        s = self.settings
        s.setValue("live/sample", self.sample.text())
        s.setValue("live/args", self.args.text())
        s.setValue("live/tls", self.tls.isChecked())
        s.setValue("live/trust", self.trust.isChecked())
        s.setValue("live/fix", self.fix.isChecked())
        s.setValue("live/mem", self.mem.isChecked())
        super().accept()


class Welcome(QWidget):
    def __init__(self, open_cb, live_cb):
        super().__init__()
        lay = QVBoxLayout(self)
        lay.addStretch(1)
        ic = QLabel()
        ic.setPixmap(app_icon().pixmap(96, 96))
        ic.setAlignment(Qt.AlignCenter)
        lay.addWidget(ic)
        t = QLabel(f"NetLens {__version__}")
        t.setObjectName("pageTitle")
        t.setAlignment(Qt.AlignCenter)
        lay.addWidget(t)
        s = QLabel("Network behaviour analysis for malware triage.\n"
                   "Open a capture, or start a live session in an analysis VM and run a sample.")
        s.setObjectName("muted")
        s.setAlignment(Qt.AlignCenter)
        lay.addWidget(s)
        h = QHBoxLayout()
        h.addStretch(1)
        for text, cb in (("Open capture…", open_cb), ("Start live…", live_cb)):
            b = QPushButton(text)
            b.setFixedWidth(160)
            b.clicked.connect(cb)
            h.addWidget(b)
        h.addStretch(1)
        lay.addLayout(h)
        lay.addStretch(2)


class _NotesSignal(QObject):
    changed = Signal(str)                            # path of a notes file that changed (from any thread)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.settings = QSettings("NetLens", "NetLens")
        self.setWindowTitle(f"NetLens {__version__}")
        self.setWindowIcon(app_icon())
        self.bridge = None
        self.setAcceptDrops(True)
        # every open capture / report / live session: key -> {"report", "analyzer", "label", "path"}
        self.entries: dict[str, dict] = {}
        self.cur_key: str | None = None
        self.live_key: str | None = None
        self.session = None
        self.workers: list[Worker] = []
        self.page_cache: dict[tuple[str, str], QWidget] = {}
        self.live_label = "Live"
        self.refreshing = False
        self.log_seen = 0

        self.nav = QTreeWidget()
        self.nav.setHeaderHidden(True)
        self.nav.setIndentation(14)
        self.nav.setMinimumWidth(200)
        self.nav.setIconSize(QSize(18, 18))
        self.nav.currentItemChanged.connect(self._on_nav)
        self.nav.setContextMenuPolicy(Qt.CustomContextMenu)
        self.nav.customContextMenuRequested.connect(self._nav_menu)
        self.stack = QStackedWidget()
        self.welcome = Welcome(self.open_dialog, self.start_live)
        self.stack.addWidget(self.welcome)
        self.logview = QPlainTextEdit()
        self.logview.setReadOnly(True)
        self.logview.setFont(mono_font())
        self.logview.setMaximumBlockCount(5000)
        right = QSplitter(Qt.Vertical)
        right.addWidget(self.stack)
        right.addWidget(self.logview)
        right.setSizes([700, 160])
        self.logview.setVisible(False)
        split = QSplitter()
        split.addWidget(self.nav)
        split.addWidget(right)
        split.setStretchFactor(1, 1)
        split.setSizes([200, 1100])
        self.setCentralWidget(split)

        self.status = QLabel("Ready")
        self.busy = QProgressBar()
        self.busy.setRange(0, 0)
        self.busy.setMaximumWidth(160)
        self.busy.setVisible(False)
        self.statusBar().addWidget(self.status, 1)
        self.statusBar().addPermanentWidget(self.busy)
        self.timer = QTimer(self)
        self.timer.setInterval(2500)
        self.timer.timeout.connect(self._tick)
        self.bridge = None
        self.bridge_label = QLabel("")
        self.statusBar().addPermanentWidget(self.bridge_label)
        from ..bridge import Notes
        self.notes_signal = _NotesSignal()
        self.notes_signal.changed.connect(self._notes_changed)
        Notes.listeners.append(self.notes_signal.changed.emit)

        self._build_actions()
        self._restore()
        pages.ACTIONS.update(jump=self._jump, scan=self._scan_pid, analyze_dumps=self._analyze_dumps,
                             open_folder=self._open_folder, extract=self.extract_files)

    # --- actions -------------------------------------------------------------------------------------------
    def _build_actions(self):
        self.a_open = QAction("&Open capture…", self, shortcut=QKeySequence.Open, triggered=self.open_dialog)
        self.a_live = QAction("Start &live…", self, shortcut=QKeySequence("Ctrl+L"), triggered=self.start_live)
        self.a_run = QAction("&Run sample…", self, shortcut=QKeySequence("Ctrl+R"), triggered=self.run_sample)
        self.a_stop = QAction("&Stop", self, shortcut=QKeySequence("Ctrl+Shift+S"), triggered=self.stop_live)
        self.a_pause = QAction("&Pause updates", self, checkable=True)
        self.a_cleanup = QAction("&Undo leftover changes…", self, triggered=self.cleanup)
        self.a_json = QAction("Export &JSON…", self, shortcut=QKeySequence.Save, triggered=self.export_json)
        self.a_txt = QAction("Export &text report…", self, triggered=self.export_text)
        self.a_extract = QAction("Save transferred &files…", self, triggered=self.extract_files)
        self.a_folder = QAction("Open session &folder", self, triggered=lambda: self._open_folder(""))
        self.a_close = QAction("&Close", self, shortcut=QKeySequence.Close, triggered=self.close_current)
        self.a_close_all = QAction("Close &all", self, shortcut=QKeySequence("Ctrl+Shift+W"), triggered=self.close_all)
        self.a_quit = QAction("&Quit", self, shortcut=QKeySequence.Quit, triggered=self.close)
        self.a_dark = QAction("&Dark theme", self, checkable=True, triggered=self._set_theme)
        self.a_log = QAction("Live &log", self, checkable=True, triggered=lambda v: self.logview.setVisible(v))
        self.a_about = QAction("&About NetLens", self, triggered=self.about)

        m = self.menuBar().addMenu("&File")
        for a in (self.a_open, None, self.a_json, self.a_txt, self.a_extract, self.a_folder, None, self.a_close,
                  self.a_close_all, self.a_quit):
            m.addSeparator() if a is None else m.addAction(a)
        lv = self.menuBar().addMenu("&Live")
        for a in (self.a_live, self.a_run, self.a_stop, None, self.a_pause, None, self.a_cleanup):
            lv.addSeparator() if a is None else lv.addAction(a)
        v = self.menuBar().addMenu("&View")
        v.addAction(self.a_log)
        v.addAction(self.a_dark)
        self.a_ai_start = QAction("&Start AI bridge…", self, triggered=self.start_bridge)
        self.a_ai_stop = QAction("S&top AI bridge", self, triggered=self.stop_bridge)
        self.a_ai_cfg = QAction("&Configure the AI machine…", self, triggered=self.show_bridge_config)
        self.a_ai_save = QAction("Save &MCP server for the AI machine…", self, triggered=self.save_mcp_server)
        ai = self.menuBar().addMenu("&AI")
        for a in (self.a_ai_start, self.a_ai_stop, None, self.a_ai_cfg, self.a_ai_save):
            ai.addSeparator() if a is None else ai.addAction(a)
        h = self.menuBar().addMenu("&Help")
        h.addAction(self.a_about)

        tb = QToolBar("Main")
        tb.setMovable(False)
        tb.setIconSize(QSize(18, 18))
        tb.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)
        for a in (self.a_open, None, self.a_live, self.a_run, self.a_stop, self.a_pause, None, self.a_json,
                  self.a_folder):
            tb.addSeparator() if a is None else tb.addAction(a)
        self.addToolBar(tb)
        self._update_actions()

    _ICONS = {"a_open": "open", "a_live": "live", "a_run": "run", "a_stop": "stop", "a_pause": "pause",
              "a_json": "save", "a_txt": "html", "a_extract": "files", "a_folder": "folder", "a_close": "close", "a_close_all": "close",
              "a_quit": "quit", "a_dark": "theme", "a_log": "log", "a_about": "about"}

    def _apply_icons(self, dark: bool):
        from . import icons
        for attr, name in self._ICONS.items():
            getattr(self, attr).setIcon(icons.icon(name, dark))
        for i in range(self.nav.topLevelItemCount()):
            top = self.nav.topLevelItem(i)
            for j in range(top.childCount()):
                it = top.child(j)
                it.setIcon(0, icons.icon(it.data(0, ROLE_ICON), dark))

    def _restore(self):
        g = self.settings.value("geometry")
        if g is not None:
            self.restoreGeometry(g)
        else:
            self.resize(1320, 860)
        dark = self.settings.value("dark", True, type=bool)
        self.a_dark.setChecked(dark)
        self._apply_icons(dark)

    def _update_actions(self):
        live = self.session is not None and self.session.running
        self.a_live.setEnabled(not live)
        self.a_cleanup.setEnabled(not live)
        # one sample per session: a second one would mix its processes and traffic with the first
        self.a_run.setEnabled(live and not self.session.samples)
        self.a_stop.setEnabled(live)
        self.a_pause.setEnabled(live)
        has = self.report is not None
        for a in (self.a_json, self.a_txt):
            a.setEnabled(has)
        self.a_extract.setEnabled(self.analyzer is not None)
        self.a_folder.setEnabled(bool(self.session))
        self.a_close.setEnabled(has and not (live and self.cur_key == self.live_key))
        self.a_close_all.setEnabled(bool(self.entries))
        if hasattr(self, "a_ai_start"):
            on = self.bridge is not None
            self.a_ai_start.setEnabled(not on)
            self.a_ai_stop.setEnabled(on)
            self.a_ai_cfg.setEnabled(on)

    def _set_theme(self, dark: bool):
        self.settings.setValue("dark", dark)
        apply_theme(QApplication.instance(), dark)
        self._apply_icons(dark)
        self._rebuild_pages()

    def closeEvent(self, ev):
        if self.session is not None and self.session.running:
            if QMessageBox.question(self, "NetLens", "A live session is running. Stop it and quit?") \
                    != QMessageBox.Yes:
                ev.ignore()
                return
            try:
                self.session.stop()
            except Exception:
                pass
        self.stop_bridge()
        self.settings.setValue("geometry", self.saveGeometry())
        super().closeEvent(ev)

    # --- open reports and pages -----------------------------------------------------------------------------
    @property
    def report(self) -> dict | None:
        e = self.entries.get(self.cur_key) if self.cur_key else None
        return e["report"] if e else None

    @property
    def analyzer(self):
        e = self.entries.get(self.cur_key) if self.cur_key else None
        return e["analyzer"] if e else None

    def _top(self, key: str):
        for i in range(self.nav.topLevelItemCount()):
            if self.nav.topLevelItem(i).data(0, ROLE_KEY) == key:
                return self.nav.topLevelItem(i)
        return None

    def _drop_pages(self, key: str):
        # take the pages out of the cache before deleting them: removing the visible one can make Qt select
        # another item, which builds a page while we are here
        old = [k for k in self.page_cache if k[0] == key]
        widgets = [self.page_cache.pop(k) for k in old]
        if self.stack.currentWidget() in widgets:
            self.stack.setCurrentWidget(self.welcome)
        for w in widgets:
            self.stack.removeWidget(w)
            w.deleteLater()

    def _add_entry(self, key: str, label: str, rep: dict, analyzer=None, path: str = "", select: bool = True):
        """Adds (or refreshes) one capture / session in the tree on the left, with its pages."""
        from . import icons
        rep["_notes_path"] = self._notes_path(key, path, rep)
        self.entries[key] = {"report": rep, "analyzer": analyzer, "label": label, "path": path}
        cur = self.nav.currentItem()
        cur_page = cur.data(0, ROLE_PAGE) if cur is not None and cur.data(0, ROLE_KEY) == key else "overview"
        self._drop_pages(key)
        self.nav.blockSignals(True)
        top = self._top(key)
        new = top is None
        if new:
            top = QTreeWidgetItem()
        top.takeChildren()
        live = key == self.live_key and self.session is not None and self.session.running
        top.setText(0, f"{'● ' if live else ''}{label}   {rep['score']}")
        top.setIcon(0, dot_icon(VERDICT_COLOR.get(rep["verdict"], "#888")))
        top.setToolTip(0, f"{path or label}\n{rep['verdict']} - score {rep['score']}")
        top.setData(0, ROLE_KEY, key)
        top.setData(0, ROLE_PAGE, "overview")
        f = top.font(0)
        f.setBold(True)
        top.setFont(0, f)
        dark = self.a_dark.isChecked()
        target = None
        for pkey, plabel, _fn, ic in pages.PAGES:
            if pkey == "processes" and rep.get("mode") != "live":
                continue
            if pkey == "ai_notes":
                from .ai_page import notes_label
                plabel = notes_label(rep)
            ch = QTreeWidgetItem([plabel])
            ch.setData(0, ROLE_KEY, key)
            ch.setData(0, ROLE_PAGE, pkey)
            ch.setData(0, ROLE_ICON, ic)
            ch.setIcon(0, icons.icon(ic, dark))
            top.addChild(ch)
            if pkey == cur_page:
                target = ch
        if new:
            self.nav.addTopLevelItem(top)
        top.setExpanded(True)
        self.nav.blockSignals(False)
        if select or (cur is not None and cur.data(0, ROLE_KEY) == key):
            self.nav.setCurrentItem(target or top.child(0))
            self._on_nav(self.nav.currentItem(), None)
        self._update_actions()

    def _on_nav(self, cur, _prev):
        if cur is None:
            self.cur_key = None
            self.stack.setCurrentWidget(self.welcome)
            self.setWindowTitle(f"NetLens {__version__}")
            self._update_actions()
            return
        key, pkey = cur.data(0, ROLE_KEY), cur.data(0, ROLE_PAGE) or "overview"
        e = self.entries.get(key)
        if e is None:
            return
        self.cur_key = key
        w = self.page_cache.get((key, pkey))
        if w is None:
            fn = next(p[2] for p in pages.PAGES if p[0] == pkey)
            try:
                w = fn(e["report"])
            except Exception as ex:
                w = QLabel(f"Page error: {ex}\n\n{traceback.format_exc()}")
                w.setTextInteractionFlags(Qt.TextSelectableByMouse)
            self.page_cache[(key, pkey)] = w
            self.stack.addWidget(w)
        self.stack.setCurrentWidget(w)
        rep = e["report"]
        running = bool(self.session and self.session.running)
        # while a sample runs, the title does not carry its name: RATs send the active window title to their C2
        self.setWindowTitle(f"NetLens {__version__}" if running else f"{e['label']} - NetLens {__version__}")
        if not (key == self.live_key and running):
            v = rep["verdict"]
            self.status.setText(f"{e['label']}: {v.upper()} (score {rep['score']})")
            self.status.setStyleSheet(f"color: {VERDICT_COLOR.get(v, '')}")
        self._update_actions()

    def _rebuild_pages(self, select: str | None = None):
        """After a theme change: every page is built again when shown."""
        for key in list(self.entries):
            self._drop_pages(key)
        self._on_nav(self.nav.currentItem(), None)

    def _jump(self, target):
        kind, value = target
        top = self._top(self.cur_key) if self.cur_key else None
        if kind == "process" and top is not None:
            for j in range(top.childCount()):
                if top.child(j).data(0, ROLE_PAGE) == "processes":
                    self.nav.setCurrentItem(top.child(j))
                    pages.select_process(self.page_cache.get((self.cur_key, "processes")), value)

    def _nav_menu(self, pos):
        """Right click on a capture / session: close, export, copy, open the folder."""
        from PySide6.QtWidgets import QMenu
        it = self.nav.itemAt(pos)
        if it is None:
            return
        top = it if it.parent() is None else it.parent()
        key = top.data(0, ROLE_KEY)
        e = self.entries.get(key)
        if e is None:
            return
        self.nav.setCurrentItem(it)
        running = key == self.live_key and self.session is not None and self.session.running
        m = QMenu(self)
        if running:
            m.addAction(self.a_run)
            m.addAction(self.a_stop)
            m.addSeparator()
        m.addAction(self.a_json)
        m.addAction(self.a_txt)
        m.addAction(self.a_extract)
        m.addSeparator()
        clip = QApplication.clipboard()
        if e["path"]:
            m.addAction("Copy path", lambda: clip.setText(e["path"]))
        m.addAction("Copy IOCs", lambda: clip.setText(_iocs_text(e["report"])))
        folder = e["path"] if os.path.isdir(e["path"] or "") else os.path.dirname(e["path"] or "")
        if folder and IS_WINDOWS:
            m.addAction("Open folder", lambda: os.startfile(folder))
        m.addSeparator()
        close = m.addAction("Close", lambda: self._close_key(key))
        close.setEnabled(not running)
        m.addAction(self.a_close_all)
        m.exec(self.nav.viewport().mapToGlobal(pos))

    def close_current(self):
        if self.cur_key:
            self._close_key(self.cur_key)

    def close_all(self):
        for key in list(self.entries):
            if not (key == self.live_key and self.session is not None and self.session.running):
                self._close_key(key)

    def _close_key(self, key: str):
        if key == self.live_key and self.session is not None and self.session.running:
            QMessageBox.information(self, "NetLens", "Stop the live session before closing it.")
            return
        self._drop_pages(key)
        self.entries.pop(key, None)
        top = self._top(key)
        if top is not None:
            self.nav.takeTopLevelItem(self.nav.indexOfTopLevelItem(top))
        if key == self.live_key:
            self.live_key = None
        if self.nav.topLevelItemCount() == 0:
            self.cur_key = None
            self.stack.setCurrentWidget(self.welcome)
            self.status.setText("Ready")
            self.status.setStyleSheet("")
            self.setWindowTitle(f"NetLens {__version__}")
        self._update_actions()

    # --- capture files -------------------------------------------------------------------------------------
    def open_dialog(self):
        fn, _ = QFileDialog.getOpenFileName(self, "Open capture", self.settings.value("last_dir", ""),
                                            "Captures (*.pcap *.pcapng *.cap);;NetLens report (*.json);;All files (*)")
        if fn:
            self.settings.setValue("last_dir", os.path.dirname(fn))
            self.open_path(fn)

    def open_path(self, path: str):
        if path.lower().endswith(".json"):
            try:
                with open(path, encoding="utf-8") as fh:
                    rep = json.load(fh)
                if "actors" not in rep or "verdict" not in rep:
                    raise ValueError("not a NetLens report")
                label = os.path.basename(path)
                if label.lower() == "report.json":         # a session folder: named after the folder
                    label = os.path.basename(os.path.dirname(os.path.abspath(path)))
                self._add_entry(os.path.abspath(path), label, rep, None, path)
            except Exception as e:
                QMessageBox.warning(self, "NetLens", f"Cannot open {path}: {e}")
            return
        from ..cli import analyze
        self._busy(True, f"Analysing {os.path.basename(path)}…")
        w = Worker(analyze, path)
        w.done.connect(lambda r: (self._busy(False), self._add_entry(os.path.abspath(path), os.path.basename(path),
                                                                      r[0], r[1], path)))
        w.failed.connect(lambda m: (self._busy(False), self._error(f"Cannot analyse {path}", m)))
        self._start(w)

    # --- live ----------------------------------------------------------------------------------------------
    def cleanup(self, *_):
        """Removes what a session that did not stop cleanly left: session CA, firewall rule, gateway, DNS."""
        if not IS_WINDOWS:
            return
        from ..live import win
        if not win.is_admin():
            QMessageBox.information(self, "NetLens", "Run NetLens as Administrator to undo its changes.")
            return
        from ..live.netfix import cleanup
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            done = cleanup(lambda m: None)
        finally:
            QApplication.restoreOverrideCursor()
        QMessageBox.information(self, "NetLens", "Nothing left by NetLens." if not done else
                                "Undone:\n- " + "\n- ".join(done))

    def start_live(self, *_):
        if not IS_WINDOWS:
            QMessageBox.information(self, "NetLens", "The live mode works on Windows (analysis VM) only.")
            return
        from ..live import win
        if not win.is_admin():
            if QMessageBox.question(self, "NetLens", "The live mode needs Administrator rights.\n"
                                                     "Restart NetLens as Administrator?") == QMessageBox.Yes:
                if win.relaunch_as_admin(["--live"]):
                    QApplication.instance().quit()
            return
        dlg = LiveDialog(self, self.settings)
        if dlg.exec() != QDialog.Accepted:
            return
        from ..live.session import LiveSession
        try:
            self.session = LiveSession(dlg.out.text().strip() or None, decrypt_tls=dlg.tls.isChecked(),
                                       trust_cert=dlg.trust.isChecked(), fix_network=dlg.fix.isChecked(),
                                       memory_scan=dlg.mem.isChecked())
            self.session.start()
        except Exception as e:
            self._error("Cannot start the live session", f"{e}\n\n{traceback.format_exc()}")
            if self.session:
                self.session.abort()
            self.session = None
            return
        self.log_seen = 0
        self._sig = None
        self.live_key = "live:" + self.session.dir
        self.live_label = "Live " + time.strftime("%H:%M")
        self.logview.clear()
        self.logview.setVisible(True)
        self.a_log.setChecked(True)
        self._update_actions()
        sample = dlg.sample.text().strip()
        if sample:
            args = dlg.args.text()
            started = time.time()

            def when_ready():                        # the sample starts once the fake network check is done
                if self.session is None:
                    return
                if self.session.net_ready.is_set() or time.time() - started > 40:
                    self._run(sample, args)
                else:
                    QTimer.singleShot(250, when_ready)
            QTimer.singleShot(500, when_ready)
        self.timer.start()
        self._tick()

    def run_sample(self):
        if not self.session:
            return
        fn, _ = QFileDialog.getOpenFileName(self, "Run sample", self.settings.value("live/sample", ""),
                                            "Programs and scripts (*.exe *.dll *.js *.vbs *.ps1 *.bat *.cmd *.hta "
                                            "*.msi *.wsf);;All files (*)")
        if fn:
            self._run(os.path.normpath(fn), "")

    def _run(self, path: str, args: str):
        if self.session.samples:
            QMessageBox.information(self, "NetLens", "One sample per session: stop this session and start a new "
                                                     "one (after restoring the VM snapshot) for another sample.")
            return
        try:
            self.session.run_sample(path, args)
            self._update_actions()
            # the session takes the name of the sample it runs
            if self.live_label.startswith("Live "):
                self.live_label = f"{os.path.basename(path)} (live)"
                e = self.entries.get(self.live_key)
                if e:
                    e["label"] = self.live_label
                    top = self._top(self.live_key)
                    if top is not None:
                        top.setText(0, f"● {self.live_label}   {e['report']['score']}")
        except Exception as e:
            self._error(f"Cannot start {path}", str(e))

    def _tick(self):
        s = self.session
        if s is None:
            return
        lines = s.log_lines
        for t, m in lines[self.log_seen:]:
            self.logview.appendPlainText(f"{time.strftime('%H:%M:%S', time.localtime(t))}  {m}")
        self.log_seen = len(lines)
        if not s.running or self.refreshing or self.a_pause.isChecked():
            return
        self.refreshing = True
        w = Worker(s.analyze)
        w.done.connect(self._live_report)
        w.failed.connect(lambda m: (setattr(self, "refreshing", False), self.logview.appendPlainText(m)))
        self._start(w)

    def _live_report(self, rep):
        self.refreshing = False
        if self.a_pause.isChecked():
            return
        # pages are rebuilt only when something new happened (so a selection is not lost every few seconds)
        sig = (len(rep["flows"]), len(rep["dns"]), len(rep["http"]), len(rep.get("processes") or []), rep["score"],
               sum(len(p["findings"]) for p in rep.get("processes") or []), len(rep["actors"]))
        an = self.session.last_analyzer if self.session else None
        if self.session is not None:
            rep["_notes_path"] = os.path.join(self.session.dir, "ai_notes.json")
        key = self.live_key
        if key is None:
            return
        if sig != getattr(self, "_sig", None) or key not in self.entries:
            self._sig = sig
            self._add_entry(key, self.live_label, rep, an,
                            self.session.dir, select=key not in self.entries)
        else:
            self.entries[key].update(report=rep, analyzer=an)
        st = rep.get("stats") or {}
        self.status.setText(f"LIVE  {rep['capture']['packets']} packets, {len(rep['flows'])} connections, "
                            f"{len(rep.get('processes') or [])} processes - {rep['verdict'].upper()} "
                            f"(score {rep['score']})  [diverted {st.get('diverted', 0)}]")

    def stop_live(self):
        if not self.session:
            return
        self.timer.stop()
        self._busy(True, "Stopping: final memory scan and report…")
        w = Worker(self.session.stop)

        def done(rep):
            self._busy(False)
            self._tick()
            if rep and self.live_key:
                self._add_entry(self.live_key, self.live_label, rep, self.session.last_analyzer, self.session.dir,
                                select=False)
            self._update_actions()
            self.statusBar().showMessage(f"Session saved in {self.session.dir} - copy it out of the VM, then restore "
                                         f"the clean snapshot before the next sample", 30000)
        w.done.connect(done)
        w.failed.connect(lambda m: (self._busy(False), self._error("Stop failed", m), self._update_actions()))
        self._start(w)

    def _scan_pid(self, pid: int):
        if not (self.session and self.session.running):
            QMessageBox.information(self, "NetLens", "Memory can be scanned only during a live session.")
            return
        self._busy(True, f"Scanning memory of pid {pid}…")
        w = Worker(self.session.scan_now, pid)
        w.done.connect(lambda f: (self._busy(False), self.statusBar().showMessage(
            f"pid {pid}: {len(f)} memory finding(s)", 8000), self._tick()))
        w.failed.connect(lambda m: (self._busy(False), self._error("Scan failed", m)))
        self._start(w)

    def _analyze_dumps(self, proc: dict | None):
        if not proc:
            return
        from .. import peinfo
        txt = []
        for f in proc["findings"]:
            if not f.get("dump"):
                continue
            try:
                r = peinfo.summary(f["dump"])
            except OSError as e:
                txt.append(f"{f['dump']}: {e}")
                continue
            txt.append(f"{f['dump']}\n  {r['size']:,} bytes  sha256 {r['sha256']}")
            if r.get("machine"):
                txt.append(f"  {r['machine']} {r['type']}{' .NET' if r['dotnet'] else ''}, compiled {r['compile_time']}, "
                           f"image base {r['image_base']}, entry {r['entry_point']}\n  sections: {' '.join(r['sections'])}")
            elif r.get("error"):
                txt.append(f"  not a readable PE: {r['error']}")
        QMessageBox.information(self, "Memory dumps", "\n\n".join(txt) or "No dump")

    # --- export --------------------------------------------------------------------------------------------
    def export_json(self):
        if not self.report:
            return
        fn, _ = QFileDialog.getSaveFileName(self, "Export JSON", "netlens_report.json", "JSON (*.json)")
        if fn:
            rep = {k: v for k, v in self.report.items() if k != "_notes_path"}
            from ..bridge import Notes
            notes = Notes.get(self.report.get("_notes_path", ""))
            if notes:
                rep["ai_notes"] = notes
            with open(fn, "w", encoding="utf-8") as fh:
                json.dump(rep, fh, indent=2, default=str)

    # --- AI bridge ---------------------------------------------------------------------------------------

    def _notes_path(self, key: str, path: str, rep: dict) -> str:
        """Where the AI notes of an entry live: the session folder, or the user's data folder for a capture."""
        if key == self.live_key and self.session is not None:
            return os.path.join(self.session.dir, "ai_notes.json")
        if path.lower().endswith(".json"):
            return os.path.join(os.path.dirname(os.path.abspath(path)), "ai_notes.json")
        if os.path.isdir(path):
            return os.path.join(path, "ai_notes.json")
        if path:
            old = self.entries.get(key, {}).get("report", {}).get("_notes_path")
            if old:
                return old
            from ..bridge import capture_notes_path
            return capture_notes_path(path)
        return ""

    def _bridge_sources(self) -> dict:
        """What the AI bridge serves (called from its thread): the live session, the open entries, saved sessions."""
        from ..bridge import events_of, saved_sessions
        out, dirs = {}, set()
        s = self.session
        for key, e in list(self.entries.items()):
            rep = e["report"]
            if key == self.live_key and s is not None and s.running:
                out["live"] = {"label": self.live_label, "report": s.last_report or rep, "dir": s.dir,
                               "notes": rep.get("_notes_path", ""), "live": s.running,
                               "events": (lambda s=s: events_of(s.last_analyzer))}
                dirs.add(os.path.normcase(os.path.abspath(s.dir)))
                continue
            if key == self.live_key and s is not None:   # finished live session: same id as its saved folder
                an = s.last_analyzer
                out[s.dir] = {"label": os.path.basename(s.dir), "report": s.last_report or rep, "dir": s.dir,
                              "notes": rep.get("_notes_path", ""), "live": False,
                              "events": (lambda an=an: events_of(an))}
                dirs.add(os.path.normcase(os.path.abspath(s.dir)))
                continue
            folder = os.path.dirname(os.path.abspath(e["path"])) if e["path"].lower().endswith(".json") else ""
            an = e.get("analyzer")
            if folder:
                dirs.add(os.path.normcase(folder))
            from ..bridge import _load_events
            out[key] = {"label": e["label"], "report": rep, "dir": folder, "notes": rep.get("_notes_path", ""),
                        "live": False,
                        "events": (lambda an=an, folder=folder: events_of(an) if an else _load_events(folder))}
        for d, v in saved_sessions().items():
            if os.path.normcase(os.path.abspath(d)) not in dirs:
                out[d] = v
        return out

    def start_bridge(self):
        from ..bridge import Bridge, local_addresses
        from .ai_page import BridgeDialog
        if self.bridge is not None:
            self.show_bridge_config()
            return
        dlg = BridgeDialog(self, self.settings, local_addresses())
        if dlg.exec() != QDialog.Accepted:
            return
        try:
            b = Bridge(self._bridge_sources, dlg.host.currentText().strip(), dlg.port.value(), dlg.token.text().strip(),
                       dlg.client.text().strip())
            b.start()
        except (OSError, ValueError) as e:
            QMessageBox.warning(self, "NetLens", f"Cannot start the AI bridge: {e}")
            return
        self.bridge = b
        self.bridge_label.setText(f"AI bridge: {b.url} → {b.allowed_client}")
        if self.session is not None:
            self.session.log(f"AI bridge on {b.url}: its traffic with {b.allowed_client} is not diverted")
        self._update_actions()
        self.show_bridge_config()

    def stop_bridge(self):
        if self.bridge is not None:
            self.bridge.stop()
            self.bridge = None
            self.bridge_label.setText("")
            self._update_actions()

    def show_bridge_config(self):
        from .ai_page import ClientConfigDialog
        if self.bridge is None:
            QMessageBox.information(self, "NetLens", "Start the AI bridge first (AI → Start AI bridge).")
            return
        ClientConfigDialog(self, self.bridge.url, self.bridge.token).exec()

    def save_mcp_server(self):
        import shutil
        from .ai_page import mcp_script_path
        out = QFileDialog.getExistingDirectory(self, "Folder to copy to the AI machine")
        if not out:
            return
        src = mcp_script_path()
        shutil.copy2(src, os.path.join(out, "netlens_mcp.py"))
        readme = os.path.join(os.path.dirname(src), "README.md")
        if os.path.exists(readme):
            shutil.copy2(readme, os.path.join(out, "README.md"))
        if self.bridge is not None:
            with open(os.path.join(out, "netlens-mcp.json"), "w", encoding="utf-8") as fh:
                json.dump(self.bridge.client_config(), fh, indent=2)
        self.status.setText(f"MCP server saved to {out}" + ("" if self.bridge else
                                                             " (start the AI bridge to also write netlens-mcp.json)"))

    def _notes_changed(self, path: str):
        for key, e in list(self.entries.items()):
            if e["report"].get("_notes_path") != path:
                continue
            w = self.page_cache.pop((key, "ai_notes"), None)
            showing = w is not None and self.stack.currentWidget() is w
            top = self._top(key)
            if top is not None:
                from .ai_page import notes_label
                for j in range(top.childCount()):
                    if top.child(j).data(0, ROLE_PAGE) == "ai_notes":
                        top.child(j).setText(0, notes_label(e["report"]))
            if showing:
                self._on_nav(self.nav.currentItem(), None)
            if w is not None:
                self.stack.removeWidget(w)
                w.deleteLater()
            self.status.setText(f"AI notes of {e['label']} updated")

    def export_text(self):
        if not self.report:
            return
        from ..report import render_text
        fn, _ = QFileDialog.getSaveFileName(self, "Export text report", "netlens_report.txt", "Text (*.txt)")
        if fn:
            with open(fn, "w", encoding="utf-8") as fh:
                fh.write(render_text(self.report, verbose=True))

    def extract_files(self):
        if self.analyzer is None:
            return
        d = QFileDialog.getExistingDirectory(self, "Folder for the transferred files")
        if d:
            from ..cli import extract
            n = extract(self.analyzer, d)
            self.statusBar().showMessage(f"{n} file(s) written to {d} (as .bin)", 10000)

    def _open_folder(self, sub: str = ""):
        if not self.session:
            return
        path = os.path.join(self.session.dir, sub) if sub else self.session.dir
        os.makedirs(path, exist_ok=True)
        if IS_WINDOWS:
            os.startfile(path)

    # --- misc ----------------------------------------------------------------------------------------------
    def _start(self, w: Worker):
        self.workers.append(w)
        w.finished.connect(lambda: self.workers.remove(w) if w in self.workers else None)
        w.start()

    def _busy(self, on: bool, msg: str = ""):
        self.busy.setVisible(on)
        if msg:
            self.status.setText(msg)
            self.status.setStyleSheet("")

    def _error(self, text: str, detail: str):
        box = QMessageBox(QMessageBox.Warning, "NetLens", text, parent=self)
        box.setInformativeText(detail.split("\n\n")[0][:500])
        box.setDetailedText(detail)
        box.exec()

    def about(self):
        QMessageBox.about(self, "About NetLens",
                          f"<b>NetLens {__version__}</b><br>Network behaviour analysis for malware triage: "
                          f"captures, fake network, process tree, memory inspection, rules and IOCs.<br><br>"
                          f"Made by <b>FzRsLLaSheR</b><br><br>"
                          f"Uses WinDivert (LGPL-3.0) for the live mode, dpkt, PySide6 (LGPL-3.0), cryptography, "
                          f"pefile and PyYAML.<br>Fonts: Inter and JetBrains Mono (SIL Open Font License).<br>"
                          f"Licenses: THIRD_PARTY_NOTICES.md in the repository.")

    def dragEnterEvent(self, ev):
        if ev.mimeData().hasUrls():
            ev.acceptProposedAction()

    def dropEvent(self, ev):
        urls = [u.toLocalFile() for u in ev.mimeData().urls() if u.isLocalFile()]
        for u in urls:
            self.open_path(u)
