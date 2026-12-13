"""The pages of the report: each function builds a widget from the report dict."""
from __future__ import annotations

import html
import os

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor, QGuiApplication
from PySide6.QtWidgets import (QFileDialog, QFrame, QHBoxLayout, QLabel, QPlainTextEdit, QPushButton,
                               QScrollArea, QSplitter, QTextBrowser, QTreeWidgetItem, QVBoxLayout, QWidget)

from .theme import ROLE_COLOR, SEVERITY, VERDICT_COLOR, score_color
from .widgets import Cell, ScoreGauge, card, make_table, make_tree, mono_font, title

# hooks set by the window
ACTIONS: dict = {}


def _page(*widgets, stretch_last: bool = True) -> QWidget:
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(14, 12, 14, 12)
    for i, x in enumerate(widgets):
        lay.addWidget(x, 1 if stretch_last and i == len(widgets) - 1 else 0)
    return w


def _scroll(inner: QWidget) -> QScrollArea:
    sa = QScrollArea()
    sa.setWidgetResizable(True)
    sa.setFrameShape(QFrame.NoFrame)
    sa.setWidget(inner)
    return sa


def _label(text: str, rich: bool = True, muted: bool = False) -> QLabel:
    l = QLabel(text)
    l.setWordWrap(True)
    l.setTextFormat(Qt.RichText if rich else Qt.PlainText)
    l.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.LinksAccessibleByMouse)
    if muted:
        l.setObjectName("muted")
    return l


def _esc(s) -> str:
    return html.escape(str(s if s is not None else ""))


def _vcell(verdict: str) -> Cell:
    return Cell(verdict, color=VERDICT_COLOR.get(verdict), bold=verdict in ("malicious", "suspicious"))


def _size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def _detail() -> QTextBrowser:
    t = QTextBrowser()
    t.setOpenLinks(False)
    t.setFont(mono_font())
    return t


def _split(top: QWidget, bottom: QWidget, sizes=(420, 260)) -> QSplitter:
    s = QSplitter(Qt.Vertical)
    s.addWidget(top)
    s.addWidget(bottom)
    s.setSizes(list(sizes))
    return s


# --- overview ----------------------------------------------------------------------------------------------

def overview(rep: dict) -> QWidget:
    inner = QWidget()
    lay = QVBoxLayout(inner)
    lay.setContentsMargins(14, 12, 14, 12)
    live = rep.get("mode") == "live"
    sub = f"{rep['capture']['start']} - {rep['capture']['end']} UTC"
    lay.addWidget(title("Live session" if live else rep.get("source", "Capture"), sub))

    top = QHBoxLayout()
    g = ScoreGauge(min(rep["score"], 100), rep["verdict"])
    g.score_text = rep["score"]
    top.addWidget(g, 0, Qt.AlignTop)
    info = QVBoxLayout()
    tree = rep.get("tree") or {}
    fams = tree.get("families") if live and tree else None
    fams = fams or (rep["actors"][0]["families"] if rep["actors"] else [])
    v = rep["verdict"]
    info.addWidget(_label(f'<span style="font-size:17pt;font-weight:600;color:{VERDICT_COLOR.get(v)}">'
                          f'{v.upper()}</span>&nbsp;&nbsp;<span style="font-size:12pt">score {rep["score"]}</span>'))
    if fams:
        info.addWidget(_label(f"<b>Looks like:</b> {_esc(', '.join(fams))}"))
    who = ""
    if live and rep.get("processes"):
        p0 = rep["processes"][0]
        if p0["score"]:
            inj = f" &mdash; injected by {_esc(', '.join(p0['injected_by']))}" if p0["injected_by"] else ""
            who = f"<b>Most suspicious process:</b> {_esc(p0['label'])} ({p0['verdict']}, {p0['score']}){inj}"
    elif rep["actors"]:
        a0 = rep["actors"][0]
        who = f"<b>Most suspicious host:</b> {_esc(a0['actor'])} ({a0['verdict']}, {a0['score']})"
    if who:
        info.addWidget(_label(who))
    for smp in rep.get("samples") or []:
        info.addWidget(_label(f"<b>Sample:</b> {_esc(smp['path'])} (pid {smp['pid']})"))
    for t in rep.get("tasks") or []:
        info.addWidget(_label(f"<b>Scheduled task</b> \"{_esc(t['name'])}\": {_esc(t['command'])} "
                              f"{_esc(t['arguments'])} <i>({_esc(', '.join(t['triggers']) or 'triggers unknown')})</i>"))
    for n in rep.get("notes") or []:
        info.addWidget(_label(f"<span style='color:{SEVERITY['medium']}'>&#9888;</span> {_esc(n)}"))
    behaviors = (tree.get("behaviors") if live and tree else None) or \
        [b for a in rep["actors"][:3] for b in a["behaviors"]]
    seen = []
    for b in behaviors:
        if b not in seen:
            seen.append(b)
    if seen:
        info.addWidget(_label("<b>What it does</b><ul style='margin-top:2px'>"
                              + "".join(f"<li>{_esc(b)}</li>" for b in seen[:14]) + "</ul>"))
    info.addStretch(1)
    top.addLayout(info, 1)
    lay.addLayout(top)

    # numbers
    c = rep["capture"]
    nums = [("Duration", f"{c['duration_s']} s"), ("Packets", c["packets"]), ("Connections", len(rep.get("flows", []))),
            ("DNS answers", len(rep.get("dns", []))), ("HTTP requests", len(rep.get("http", [])))]
    if live:
        nums.append(("Processes", len(rep.get("processes", []))))
    row = QHBoxLayout()
    for k, val in nums:
        f = card()
        fl = QVBoxLayout(f)
        fl.setContentsMargins(12, 8, 12, 8)
        a = QLabel(str(val))
        a.setStyleSheet("font-size:15pt;font-weight:600")
        fl.addWidget(a)
        fl.addWidget(_label(k, rich=False, muted=True))
        row.addWidget(f)
    lay.addLayout(row)

    # suspects
    if live and rep.get("processes"):
        rows, tg = [], []
        for p in rep["processes"][:12]:
            if not (p["score"] or p["in_tree"]):
                continue
            mem = sum(1 for f in p["findings"] if f["kind"] != "unbacked_exec")
            rows.append([Cell(p["label"], bold=p["root"]), Cell(p["score"], key=p["score"], color=score_color(p["score"])),
                         _vcell(p["verdict"]), ", ".join(p["injected_by"]), mem or "", p["connections"],
                         ", ".join(p["families"])])
            tg.append(("process", p["pid"]))
        if rows:
            lay.addWidget(_label("<b>Processes</b>"))
            t = make_table(["Process", "Score", "Verdict", "Injected by", "Memory", "Conns", "Looks like"], rows,
                           stretch=6, right_cols=(1, 4, 5), targets=tg, on_activate=ACTIONS.get("jump"))
            t.setMinimumHeight(min(60 + 24 * len(rows), 300))
            lay.addWidget(t)
    dests = []
    for a in rep["actors"]:
        for d in a["destinations"]:
            if not d["known_good"] and d["score"] >= 15 and not d["dest"].endswith(")"):
                dests.append((d, a["actor"]))
    dests.sort(key=lambda x: -x[0]["score"])
    if dests:
        lay.addWidget(_label("<b>Destinations that matter</b>"))
        rows = [[Cell(d["dest"], mono=True), Cell(d["score"], key=d["score"], color=score_color(d["score"])),
                 Cell(" / ".join(d["roles"]), color=ROLE_COLOR.get(d["roles"][0]) if d["roles"] else None),
                 ", ".join(i for i in d["ips"][:3] if i != d["dest"]), actor, d["first_seen"][11:]]
                for d, actor in dests[:15]]
        t = make_table(["Destination", "Score", "Role", "IP", "Who", "First seen"], rows, stretch=0, right_cols=(1,))
        t.setMinimumHeight(min(60 + 24 * len(rows), 380))
        lay.addWidget(t)
    lay.addStretch(1)
    return _scroll(inner)


# --- processes (live) -----------------------------------------------------------------------------------------

def processes(rep: dict) -> QWidget:
    procs = rep.get("processes") or []
    tree = make_tree(["Process", "PID", "Score", "Verdict", "Conns", "Memory", "Injected by", "Path"])
    by_pid = {p["pid"]: p for p in procs}
    items = {}
    for p in sorted(procs, key=lambda p: p["pid"]):
        mem = sum(1 for f in p["findings"] if f["kind"] != "unbacked_exec")
        it = QTreeWidgetItem([p["label"], str(p["pid"]), str(p["score"]), p["verdict"], str(p["connections"]),
                              str(mem or ""), ", ".join(p["injected_by"]), p["path"]])
        it.setData(0, Qt.UserRole, p["pid"])
        col = QColor(VERDICT_COLOR.get(p["verdict"], "#888"))
        for c in (2, 3):
            it.setForeground(c, QBrush(col))
        if p["root"]:
            f = it.font(0)
            f.setBold(True)
            it.setFont(0, f)
        items[p["pid"]] = it
    for pid, it in items.items():
        parent = items.get(by_pid[pid]["ppid"])
        if parent is not None and parent is not it:
            parent.addChild(it)
        else:
            tree.addTopLevelItem(it)
    tree.expandAll()
    for c in range(7):
        tree.resizeColumnToContents(c)
    detail = QTextBrowser()
    detail.setOpenLinks(False)
    btns = QHBoxLayout()
    scan = QPushButton("Scan memory now")
    dump = QPushButton("Show dump info")
    folder = QPushButton("Open dumps folder")
    for b in (scan, dump, folder):
        btns.addWidget(b)
    btns.addStretch(1)
    state = {"pid": None}

    def show(cur, _prev=None):
        if cur is None:
            return
        pid = cur.data(0, Qt.UserRole)
        p = by_pid.get(pid)
        state["pid"] = pid
        if not p:
            return
        h = [f"<h3>{_esc(p['label'])} &mdash; <span style='color:{VERDICT_COLOR.get(p['verdict'])}'>"
             f"{p['verdict']} ({p['score']})</span></h3>",
             f"<b>Path</b> {_esc(p['path'])}<br><b>Command line</b> {_esc(p['cmdline'])}<br>"
             f"<b>Parent</b> {_esc(p['parent'])} ({p['ppid']})<br><b>Started</b> {p['start']} "
             f"{'&nbsp; <b>Ended</b> ' + p['end'] if p['end'] else ''}"
             f"{'&nbsp; <b>Exit code</b> ' + _esc(p['exit_code']) if p.get('exit_code') else ''}<br>"]
        if p["injected_by"]:
            h.append(f"<b style='color:{SEVERITY['critical']}'>Injected by</b> {_esc(', '.join(p['injected_by']))}<br>")
        if p.get("link"):
            h.append(f"<b style='color:{SEVERITY['high']}'>Linked to the sample</b>: {_esc(p['link'])}<br>")
        if p["behaviors"]:
            h.append("<b>What it does</b><ul>" + "".join(f"<li>{_esc(b)}</li>" for b in p["behaviors"]) + "</ul>")
        if p["destinations"]:
            h.append(f"<b>Talks to</b> {_esc(', '.join(p['destinations'][:20]))}<br>")
        for f in p["findings"]:
            col = SEVERITY.get(f["severity"], "#888")
            h.append(f"<p><b style='color:{col}'>{_esc(f['kind'])}</b> {_esc(f['detail'])}")
            if f.get("dump"):
                h.append(f"<br>dump: {_esc(f['dump'])} ({f.get('size', 0):,} bytes) sha256 {f.get('sha256', '')}")
            an = f.get("analysis") or {}
            if an.get("machine"):
                h.append(f"<br>PE: {_esc(an['machine'])} {_esc(an['type'])}{' .NET' if an.get('dotnet') else ''}, "
                         f"compiled {_esc(an['compile_time'])}, entry {an['entry_point']}, sections "
                         f"{_esc(' '.join(an['sections']))}")
            h.append("</p>")
        detail.setHtml("".join(h))
        dump.setEnabled(any(f.get("dump") for f in p["findings"]))

    tree.currentItemChanged.connect(show)
    scan.setEnabled(bool(ACTIONS.get("scan")))
    scan.clicked.connect(lambda: state["pid"] and ACTIONS["scan"](state["pid"]))
    dump.clicked.connect(lambda: state["pid"] and ACTIONS.get("analyze_dumps") and
                         ACTIONS["analyze_dumps"](by_pid.get(state["pid"])))
    folder.clicked.connect(lambda: ACTIONS.get("open_folder") and ACTIONS["open_folder"]("dumps"))
    bottom = QWidget()
    bl = QVBoxLayout(bottom)
    bl.setContentsMargins(0, 0, 0, 0)
    bl.addLayout(btns)
    bl.addWidget(detail)
    if procs:
        first = max(items.items(), key=lambda kv: by_pid[kv[0]]["score"])[1]
        tree.setCurrentItem(first)
    return _page(title("Processes", "The samples, what they started and what they injected into. "
                                    "Bold: the sample you started."), _split(tree, bottom))


def select_process(page: QWidget, pid: int) -> None:
    from PySide6.QtWidgets import QTreeWidget
    t = page.findChild(QTreeWidget)
    if t is None:
        return
    for it in _walk(t):
        if it.data(0, Qt.UserRole) == pid:
            t.setCurrentItem(it)
            t.scrollToItem(it)
            return


def _walk(tree):
    stack = [tree.topLevelItem(i) for i in range(tree.topLevelItemCount())]
    while stack:
        it = stack.pop()
        yield it
        stack.extend(it.child(i) for i in range(it.childCount()))


# --- connections ------------------------------------------------------------------------------------------

def connections(rep: dict) -> QWidget:
    fl = rep.get("flows", [])
    rows = []
    for f in fl:
        proto = f["protocol"] + (" (decrypted)" if f["decrypted"] else "") + (" (cert refused)" if f["tls_refused"] else "")
        who = f["actor"] + (" (via DNS)" if f.get("attributed_by") == "dns" else "")
        rows.append([Cell(f["time"][11:], key=f["time"]), who, Cell(f["dest"], mono=True),
                     Cell(f"{f['ip']}:{f['port']}", mono=True), proto,
                     Cell(_size(f["bytes_up"]), key=f["bytes_up"]), Cell(_size(f["bytes_down"]), key=f["bytes_down"]),
                     Cell(f["duration"], key=f["duration"]),
                     Cell(f["score"] or "", key=f["score"], color=score_color(f["score"]) if f["score"] else None)])
    detail = _detail()
    t = make_table(["Time", "Who", "Destination", "Address", "Protocol", "Up", "Down", "Seconds", "Score"], rows,
                   stretch=2, right_cols=(5, 6, 7, 8), targets=list(range(len(fl))))

    def show():
        r = t.currentRow()
        if r < 0:
            return
        idx = t.item(r, 0).data(Qt.UserRole + 2)
        f = fl[idx]
        txt = [f"{f['actor']}  {f['client']} -> {f['ip']}:{f['port']}  {f['dest']}",
               f"{f['protocol']}  {f['packets']} packets, {f['bytes_up']} B up, {f['bytes_down']} B down, "
               f"{f['duration']} s"]
        if f["sni"]:
            txt.append(f"SNI {f['sni']}  JA3 {f['ja3']}  JA4 {f['ja4']}")
        if f["tls_refused"]:
            txt.append("The client refused the fake certificate: it validates TLS (content not visible)")
        if f["decrypted"]:
            txt.append("TLS terminated by NetLens: the content below is decrypted")
        txt += ["", "--- client -> server " + "-" * 60, f["preview_up"], "",
                "--- server -> client " + "-" * 60, f["preview_down"]]
        detail.setPlainText("\n".join(txt))

    t.itemSelectionChanged.connect(show)
    return _page(title("Connections", f"{len(fl)} flows. Select one to see its first bytes."), _split(t, detail))


def dns(rep: dict) -> QWidget:
    rows = [[Cell(d["time"][11:], key=d["time"]), d["actor"], Cell(d["name"], mono=True), d["qtype"],
             Cell(", ".join(d["answers"][:6]), mono=True), "NXDOMAIN" if d["rcode"] == 3 else ""]
            for d in rep.get("dns", [])]
    t = make_table(["Time", "Who", "Name", "Type", "Answers", ""], rows, stretch=4)
    return _page(title("DNS", "In live mode every name gets a fake address of 198.18.0.0/15; "
                              "\"Who\" is the process that then connected to it."), t)


def http_page(rep: dict) -> QWidget:
    hs = rep.get("http", [])
    rows = [[Cell(h["time"][11:], key=h["time"]), h["actor"], h["method"], Cell(h["url"], mono=True),
             Cell(h["status"] or "", key=h["status"]), h["type"], Cell(h["req_len"], key=h["req_len"]),
             Cell(h["resp_len"], key=h["resp_len"]), h["ua"]] for h in hs]
    t = make_table(["Time", "Who", "Method", "URL", "Status", "Type", "Sent", "Received", "User-Agent"], rows,
                   stretch=3, right_cols=(4, 6, 7), targets=list(range(len(hs))))
    detail = _detail()

    def show():
        r = t.currentRow()
        if r < 0:
            return
        h = hs[t.item(r, 0).data(Qt.UserRole + 2)]
        txt = [h["request"], "Headers: " + ", ".join(h["headers"]), ""]
        if h["body"]:
            txt += ["--- body " + "-" * 60, h["body"], ""]
        for d in h["decoded"]:
            txt += ["--- decoded value " + "-" * 50, d, ""]
        if h["response"]:
            txt += ["--- response " + "-" * 56, h["response"]]
        detail.setPlainText("\n".join(txt))

    t.itemSelectionChanged.connect(show)
    return _page(title("HTTP", f"{len(hs)} requests (also those decrypted from TLS)."), _split(t, detail))


# --- detections ------------------------------------------------------------------------------------------

def detections(rep: dict) -> QWidget:
    tree = make_tree(["Rule", "Score", "Severity", "Role", "ATT&CK", "Count"])
    for a in rep["actors"]:
        top = QTreeWidgetItem([a["actor"], str(a["score"]), a["verdict"], "", "", ""])
        f = top.font(0)
        f.setBold(True)
        top.setFont(0, f)
        top.setForeground(2, QBrush(QColor(VERDICT_COLOR.get(a["verdict"], "#888"))))
        tree.addTopLevelItem(top)
        for r in a["rules"]:
            it = QTreeWidgetItem([r["name"], str(r["score"]), r["severity"], r["role"], ", ".join(r["attack"]),
                                  str(r["count"])])
            it.setForeground(2, QBrush(QColor(SEVERITY.get(r["severity"], "#888"))))
            it.setToolTip(0, f"{r['id']}" + (f"\n{r['behavior']}" if r["behavior"] else "")
                          + (f"\nFamily hint: {r['family']}" if r["family"] else ""))
            top.addChild(it)
            for e in r["evidence"]:
                ev = QTreeWidgetItem([f"{e['time'][11:]}  {e['summary']}"])
                ev.setFont(0, mono_font())
                it.addChild(ev)
        top.setExpanded(a["score"] >= 15)
    tree.resizeColumnToContents(0)
    tree.setColumnWidth(0, min(tree.columnWidth(0), 620))
    return _page(title("Detections", "Rules matched per host / process, with the events that matched them."), tree)


def timeline(rep: dict) -> QWidget:
    ev = []
    for a in rep["actors"]:
        for e in a["timeline"]:
            ev.append((e["time"], a["actor"], e["role"], e["summary"]))
    ev.sort()
    rows = [[Cell(t[11:], key=t), who, Cell(role, color=ROLE_COLOR.get(role)), Cell(s, mono=True)]
            for t, who, role, s in ev]
    tb = make_table(["Time", "Who", "Role", "Event"], rows, stretch=3)
    return _page(title("Timeline", "Everything that matched a rule, in order."), tb)


def iocs(rep: dict) -> QWidget:
    i = rep["iocs"]
    lines = []
    names = {"domains": "Domains", "ips": "IP addresses", "urls": "URLs", "sha256": "SHA-256 (sample, dropped programs, transferred files, memory dumps)",
             "ja3": "JA3", "ja4": "JA4", "accounts": "Accounts (FTP / SMTP)", "user_agents": "User agents",
             "persistence": "Persistence (scheduled tasks)", "implant_config": "Implant configuration (from memory)", "pdb": "PDB paths (from memory)",
             "http_headers": "Custom HTTP headers sent to the C2",
             "services": "Legitimate services abused (context, not IOCs)"}
    for k, label in names.items():
        if i.get(k):
            lines.append(f"# {label}")
            lines += i[k]
            lines.append("")
    listed = " ".join(i.get("sha256") or [])
    for p in rep.get("processes") or []:
        for f in p["findings"]:
            if f.get("sha256") and f["sha256"] not in listed:
                lines.append(f"# memory dump {p['label']} {f['kind']}")
                lines.append(f"{f['sha256']}  {os.path.basename(f['dump'])}")
    ed = QPlainTextEdit("\n".join(lines) or "No IOCs")
    ed.setReadOnly(True)
    ed.setFont(mono_font())
    b = QPushButton("Copy all")
    b.clicked.connect(lambda: QGuiApplication.clipboard().setText(ed.toPlainText()))
    s = QPushButton("Save as text…")

    def save():
        fn, _ = QFileDialog.getSaveFileName(ed, "Save IOCs", "iocs.txt", "Text (*.txt)")
        if fn:
            with open(fn, "w", encoding="utf-8") as fh:
                fh.write(ed.toPlainText())
    s.clicked.connect(save)
    row = QWidget()
    rl = QHBoxLayout(row)
    rl.setContentsMargins(0, 0, 0, 0)
    rl.addWidget(b)
    rl.addWidget(s)
    rl.addStretch(1)
    return _page(title("IOCs", "Indicators from the destinations and files that matched rules. Well-known "
                               "services (IP lookup, file hosting…) are listed apart."), row, ed)


def files(rep: dict) -> QWidget:
    arts = rep.get("artifacts", [])
    rows = [[a["kind"], Cell(a["name"], mono=True), a["type"], Cell(_size(a["size"]), key=a["size"]),
             Cell(a["sha256"], mono=True), a["source"], a["actor"]] for a in arts]
    t = make_table(["Kind", "Name", "Type", "Size", "SHA-256", "From / to", "Who"], rows, stretch=5,
                   right_cols=(3,))
    dec = rep.get("decoded", [])
    rows2 = [[d["where"], d["source"], Cell(d["preview"], mono=True)] for d in dec]
    t2 = make_table(["Where", "Connection", "Decoded value"], rows2, stretch=2)
    b = QPushButton("Save all files (.bin)…")
    b.setEnabled(bool(ACTIONS.get("extract")))
    b.clicked.connect(lambda: ACTIONS["extract"]())
    row = QWidget()
    rl = QHBoxLayout(row)
    rl.setContentsMargins(0, 0, 0, 0)
    rl.addWidget(b)
    rl.addStretch(1)
    return _page(title("Files and decoded data", "Files that crossed the network (downloads, uploads, FTP) and "
                                                 "values decoded from base64 / hex / URL encoding. Saved files get "
                                                 ".bin so they are not opened by mistake."),
                 row, _split(t, t2, (300, 300)))


def antivm_page(rep: dict) -> QWidget:
    av = rep.get("antivm") or {}
    found = {True: Cell("present on this VM", color=SEVERITY["critical"], bold=True), False: "not found", None: ""}
    rows = [[Cell(c["time"][11:], key=c["time"]), c["process"], c["kind"], Cell(c["target"], mono=True),
             c["product"], c["check"],
             ("exists on any PC" if c.get("found") else "") if c["product"] == "generic" else found.get(c.get("found"), ""),
             c["count"]] for c in av.get("checks") or []]
    rows += [["", x["where"], "string", Cell(x["text"], mono=True), x["product"], "string in the code", "", 1]
             for x in av.get("strings") or []]
    t = make_table(["Time", "Who", "Kind", "What it looked at", "Product", "Check", "On this VM", "Times"], rows,
                   stretch=3)
    exp = av.get("exposure") or []
    ex = make_table(["Check", "What this VM shows", "Product"],
                    [[x["check"], Cell(x["value"], mono=True), x["product"]] for x in exp], stretch=1)
    sub = ("Registry keys, files, devices and WMI classes the sample looked at to recognise a virtual machine or a "
           "sandbox, and the strings of such checks in its file and memory. Below: what the usual checks find on "
           "this VM (NetLens reports it, it does not hide it). Not visible: CPUID / RDTSC timing, process and window "
           "lists, MAC address read by the program, SMBIOS tables, mouse and screen checks.")
    return _page(title("Anti-VM", sub), _split(t, ex, (380, 200)))


PAGES = [
    ("overview", "Overview", overview, "overview"),
    ("processes", "Processes", processes, "process"),
    ("connections", "Connections", connections, "network"),
    ("dns", "DNS", dns, "dns"),
    ("http", "HTTP", http_page, "http"),
    ("detections", "Detections", detections, "findings"),
    ("timeline", "Timeline", timeline, "timeline"),
    ("antivm", "Anti-VM", antivm_page, "antivm"),
    ("iocs", "IOCs", iocs, "ioc"),
    ("files", "Files", files, "files"),
    ("ai_notes", "AI Notes", lambda rep: __import__("netlens.gui.ai_page", fromlist=["ai_notes"]).ai_notes(rep),
     "ai_notes"),
]
