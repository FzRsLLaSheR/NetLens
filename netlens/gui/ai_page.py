"""AI Notes page, and the dialogs of the AI bridge (start, client configuration)."""
from __future__ import annotations

import json
import os

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor, QGuiApplication
from PySide6.QtWidgets import (QComboBox, QDialog, QDialogButtonBox, QFormLayout, QHBoxLayout, QInputDialog, QLabel,
                               QLineEdit, QListWidget, QListWidgetItem, QMessageBox, QPlainTextEdit, QPushButton,
                               QSpinBox, QSplitter, QTabWidget, QTextBrowser, QVBoxLayout, QWidget)

from ..bridge import Notes
from .theme import SEVERITY
from .widgets import mono_font, title


def notes_label(rep: dict) -> str:
    n = len(Notes.get(rep.get("_notes_path", "")))
    return f"AI Notes ({n})" if n else "AI Notes"


def ai_notes(rep: dict) -> QWidget:
    path = rep.get("_notes_path", "")
    notes = Notes.get(path)
    lst = QListWidget()
    view = QTextBrowser()
    for n in notes:
        it = QListWidgetItem(f"{n['title']}\n{n['author']} · {n['time'].replace('T', ' ')} · {n['severity']}")
        it.setData(Qt.UserRole, n["id"])
        col = SEVERITY.get(n["severity"]) if isinstance(SEVERITY, dict) else None
        if col and n["severity"] not in ("info", "low"):
            it.setForeground(QBrush(QColor(col)))
        lst.addItem(it)

    def show(row: int):
        if 0 <= row < len(notes):
            n = notes[row]
            view.setMarkdown(f"## {n['title']}\n\n*{n['author']} · {n['time'].replace('T', ' ')} · "
                             f"severity: {n['severity']}*\n\n{n['text']}")
        else:
            view.setMarkdown("No notes yet.\n\nStart the **AI bridge** (AI menu) and ask the assistant to review this "
                             "session: what the sample does and which detections are confirmed. Its conclusions "
                             "appear here, saved in the session folder. You can also add your own.")
    lst.currentRowChanged.connect(show)

    def add():
        if not path:
            QMessageBox.information(view, "NetLens", "This report has no folder to keep notes in.")
            return
        text, ok = QInputDialog.getMultiLineText(view, "Add note", "Note (Markdown):")
        if ok and text.strip():
            first, _, rest = text.strip().partition("\n")
            Notes.add(path, first[:120], rest.strip() or first, "info", author="analyst")

    def delete():
        it = lst.currentItem()
        if it is not None and path:
            Notes.delete(path, int(it.data(Qt.UserRole)))

    def copy_all():
        QGuiApplication.clipboard().setText("\n\n".join(f"## {n['title']} ({n['author']}, {n['severity']})\n\n{n['text']}"
                                                        for n in notes))
    btns = QHBoxLayout()
    for label, fn in (("Add note…", add), ("Delete", delete), ("Copy all", copy_all)):
        b = QPushButton(label)
        b.clicked.connect(fn)
        btns.addWidget(b)
    btns.addStretch(1)
    split = QSplitter()
    split.addWidget(lst)
    split.addWidget(view)
    split.setSizes([280, 720])
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(12, 10, 12, 10)
    lay.addWidget(title("AI Notes", "What the AI assistant (through the AI bridge) or you wrote about this session. "
                                    "Saved in the session folder (ai_notes.json), so they travel with it."))
    lay.addLayout(btns)
    lay.addWidget(split, 1)
    if notes:
        lst.setCurrentRow(len(notes) - 1)
    else:
        show(-1)
    return w


class BridgeDialog(QDialog):
    def __init__(self, parent, settings, addresses: list[str]):
        super().__init__(parent)
        self.setWindowTitle("Start AI bridge")
        self.settings = settings
        lay = QVBoxLayout(self)
        info = QLabel("The AI bridge lets an AI assistant on <b>another machine</b> (where your AI accounts and API "
                      "keys are) read the NetLens sessions and the rules in use, and write AI notes. It is "
                      "<b>read-only</b>. During a live session its traffic with the AI machine is the only one not "
                      "sent to the fake network; only the AI machine's address may connect.")
        info.setWordWrap(True)
        lay.addWidget(info)
        form = QFormLayout()
        self.host = QComboBox()
        self.host.setEditable(True)
        self.host.addItems(addresses)
        if settings.value("ai/host", ""):
            self.host.setCurrentText(settings.value("ai/host", ""))
        self.port = QSpinBox()
        self.port.setRange(1024, 65535)
        self.port.setValue(int(settings.value("ai/port", 47012)))
        self.client = QLineEdit(settings.value("ai/client", ""))
        self.client.setPlaceholderText("address of the AI machine on this network (required)")
        self.token = QLineEdit(settings.value("ai/token", "") or "")
        self.token.setFont(mono_font())
        if not self.token.text():
            self._regen()
        regen = QPushButton("New token")
        regen.clicked.connect(self._regen)
        row = QHBoxLayout()
        row.addWidget(self.token, 1)
        row.addWidget(regen)
        form.addRow("Listen on", self.host)
        form.addRow("Port", self.port)
        form.addRow("AI machine", self.client)
        form.addRow("Token", row)
        lay.addLayout(form)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.button(QDialogButtonBox.Ok).setText("Start")
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self.setMinimumWidth(640)
        self.adjustSize()

    def _regen(self):
        from ..bridge import new_token
        self.token.setText(new_token())

    def accept(self):
        import ipaddress
        try:
            ipaddress.ip_address(self.client.text().strip())
        except ValueError:
            QMessageBox.warning(self, "NetLens", "Enter the IP address of the AI machine: only it may use the bridge.")
            return
        if self.host.currentText().strip() in ("0.0.0.0", ""):
            QMessageBox.warning(self, "NetLens", "Choose the address of the network shared with the AI machine.")
            return
        s = self.settings
        s.setValue("ai/host", self.host.currentText().strip())
        s.setValue("ai/port", self.port.value())
        s.setValue("ai/client", self.client.text().strip())
        s.setValue("ai/token", self.token.text().strip())
        super().accept()


class ClientConfigDialog(QDialog):
    def __init__(self, parent, url: str, token: str):
        super().__init__(parent)
        self.setWindowTitle("AI bridge: configure the AI machine")
        lay = QVBoxLayout(self)
        lay.addWidget(QLabel(f"AI bridge running on <b>{url}</b>. On the AI machine, next to <code>netlens_mcp.py</code>, "
                             f"create <code>netlens-mcp.json</code> with this content, then add the MCP server to "
                             f"Claude Desktop or Claude Code:"))
        cfg = json.dumps({"url": url, "token": token}, indent=2)
        py, script = r"C:\NetLens-MCP\.venv\Scripts\python.exe", r"C:\NetLens-MCP\netlens_mcp.py"
        desktop = json.dumps({"mcpServers": {"netlens": {"command": py, "args": [script]}}}, indent=2)
        code = f'claude mcp add --scope user --transport stdio netlens -- {py} {script}'
        tabs = QTabWidget()
        for name, text, hint in (
                ("netlens-mcp.json", cfg, "Next to netlens_mcp.py on the AI machine. The token is a password."),
                ("Claude Desktop", desktop, "Add the \"netlens\" entry to mcpServers in claude_desktop_config.json "
                                            "(next to \"pelens\" if you have it), then restart Claude Desktop."),
                ("Claude Code", code, "Run once on the AI machine, then /mcp in Claude Code to check it is connected.")):
            page = QWidget()
            pl = QVBoxLayout(page)
            h = QLabel(hint)
            h.setWordWrap(True)
            pl.addWidget(h)
            ed = QPlainTextEdit(text)
            ed.setReadOnly(True)
            ed.setFont(mono_font())
            pl.addWidget(ed, 1)
            b = QPushButton("Copy")
            b.clicked.connect(lambda _=False, t=text: QGuiApplication.clipboard().setText(t))
            pl.addWidget(b, 0, Qt.AlignLeft)
            tabs.addTab(page, name)
        lay.addWidget(tabs, 1)
        bb = QDialogButtonBox(QDialogButtonBox.Close)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self.resize(700, 420)


def mcp_script_path() -> str:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(here, "mcp_server", "netlens_mcp.py")
