"""Who is who on the machine: process tree (ETW, or polling if ETW is unavailable), threads created from another
process (injection), and which process owns which local port (WinDivert SOCKET layer)."""
from __future__ import annotations

import hashlib
import ntpath
import os
import threading
import time
from dataclasses import dataclass, field

from . import win

# processes that create threads in others as part of normal Windows life
SYSTEM_CREATORS = {"system", "csrss.exe", "smss.exe", "wininit.exe", "services.exe", "lsass.exe", "svchost.exe",
                   "wmiprvse.exe", "msmpeng.exe", "searchindexer.exe", "taskmgr.exe", "werfault.exe",
                   "wermgr.exe", "dwm.exe", "conhost.exe", "explorer.exe", "procexp64.exe", "procexp.exe",
                   "procmon64.exe", "procmon.exe", "x64dbg.exe", "x32dbg.exe", "vmtoolsd.exe", "ctfmon.exe",
                   "runtimebroker.exe", "sihost.exe", "taskhostw.exe", "audiodg.exe", "fontdrvhost.exe",
                   "securityhealthservice.exe", "mpdefendercoreservice.exe", "smartscreen.exe",
                   "ngen.exe", "ngentask.exe", "mscorsvw.exe"}   # .NET native image service (runs on its own)


# never part of the sample's tree (and not scanned): Windows starts them when a process crashes
NOT_IN_TREE = {"werfault.exe", "wermgr.exe", "werfaultsecure.exe"}


EXIT_CODES = {
    0xC0000005: "access violation, crash", 0xC0000409: "stack buffer overrun / fail-fast, crash",
    0xC000001D: "illegal instruction, crash", 0xC0000374: "heap corruption, crash",
    0xC0000135: "DLL not found", 0xC0000139: "entry point not found", 0xC000007B: "bad image format",
    0xC0000142: "DLL initialization failed", 0xE0434352: ".NET unhandled exception, crash",
    0xC0000094: "integer divide by zero, crash", 0xC00000FD: "stack overflow, crash",
    0x40010004: "killed (debugger / terminated)", 0xC000013A: "Ctrl+C", 0x80131506: ".NET runtime fatal error",
}


def _system_path(path: str) -> bool:
    """A Windows component where it belongs (a copy with the same name elsewhere is not trusted)."""
    if not path:
        return True
    p = path.lower()
    roots = [os.environ.get("SystemRoot", r"C:\Windows"), os.environ.get("ProgramFiles", r"C:\Program Files"),
             os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
             os.environ.get("ProgramData", r"C:\ProgramData") + r"\Microsoft\Windows Defender"]
    return any(p.startswith(r.lower() + "\\") for r in roots)


def exit_text(code: int | None) -> str:
    if code is None or code == "":
        return ""
    if not isinstance(code, int):
        return str(code)                             # already described (report read back from disk)
    s = f"0x{code:X}" if code > 0xFFFF else str(code)
    return f"{s} ({EXIT_CODES[code]})" if code in EXIT_CODES else s


@dataclass
class ProcInfo:
    pid: int
    ppid: int = 0
    name: str = ""
    path: str = ""
    cmdline: str = ""
    start: float = 0.0
    end: float = 0.0
    seen_start: bool = False                       # started while NetLens was watching
    threads: int = 0
    in_tree: bool = False                          # the sample or one of its descendants (or injected by them)
    injected_by: set = field(default_factory=set)
    remote_threads: list = field(default_factory=list)   # (time, creator pid, tid, start address)
    findings: list = field(default_factory=list)          # memory findings (dicts)
    scanned: float = 0.0
    announced: bool = False
    copy_of_sample: bool = False
    link: str = ""                                 # why it belongs to the sample's tree, when not by parentage
    exit_code: int | None = None

    def to_dict(self) -> dict:
        return {"pid": self.pid, "ppid": self.ppid, "name": self.name, "path": self.path, "cmdline": self.cmdline,
                "start": self.start, "end": self.end, "in_tree": self.in_tree,
                "injected_by": sorted(self.injected_by), "remote_threads": self.remote_threads,
                "findings": self.findings, "copy_of_sample": self.copy_of_sample, "link": self.link,
                "exit_code": self.exit_code}


class ProcessTable:
    def __init__(self, log=print, own_pid: int | None = None):
        self.procs: dict[int, ProcInfo] = {}
        self.history: list[ProcInfo] = []            # ended processes whose pid Windows gave to a new one
        self.lock = threading.RLock()
        self.log = log
        self.own_pid = own_pid or os.getpid()
        # the one-file exe runs as two processes (a small launcher and the program): both are NetLens
        self.own_pids = {self.own_pid}
        try:
            import sys
            ppid = os.getppid()
            parent_path, _ = win.process_info(ppid)
            if parent_path and os.path.normcase(parent_path) == os.path.normcase(sys.executable):
                self.own_pids.add(ppid)
        except Exception:
            pass
        self.roots: set[int] = set()               # pids of the launched samples
        self.root_hashes: set[str] = set()         # sha256 of the launched samples (to recognise their copies)
        self.events: list[tuple[float, str, int, str]] = []   # (time, kind, pid, text) for the live log
        self.on_new = None                         # callable(pid, reason): a process worth an immediate look
        self.dns_queries: list[tuple[float, int, str]] = []   # (time, pid, name) from the DNS client ETW events
        self.tasks: list[dict] = []                # scheduled tasks created by the sample (read back)
        self._task_names: set[str] = set()
        self.session_start = 0.0
        self.etw = None
        self.mode = ""
        self._poll_thread: threading.Thread | None = None
        self._running = False

    # --- start / stop -------------------------------------------------------------------------------------
    def start(self) -> None:
        self._running = True
        self.session_start = time.time()
        self._snapshot_existing()
        try:
            from .etw import DNS_CLIENT, EtwSession, KW_PROCESS, KW_THREAD
            self.etw = EtwSession(self._on_etw, KW_PROCESS | KW_THREAD, log=self.log,
                                  extra=[(DNS_CLIENT, 0xFFFFFFFFFFFFFFFF, self._on_dns)])
            self.etw.start()
            self.mode = "etw"
            try:                                     # second session: process starts with their command line
                from .etw import EVENT_TRACE_FLAG_PROCESS
                self.etw_kernel = EtwSession(self._on_kernel, 0, log=self.log, name="NetLens-KernelLogger",
                                             system_flags=EVENT_TRACE_FLAG_PROCESS)
                self.etw_kernel.start()
            except Exception as e:
                self.log(f"Command lines of short-lived processes unavailable ({e})")
                self.etw_kernel = None
        except Exception as e:
            self.log(f"ETW not available ({e}): falling back to polling (short-lived processes may be missed)")
            self.etw = None
            self.mode = "poll"
        # polling also runs with ETW, slowly: it fills names/paths that ETW missed
        self._poll_thread = threading.Thread(target=self._poll, daemon=True, name="proc-poll")
        self._poll_thread.start()
        threading.Thread(target=self._watch_tasks_dir, daemon=True, name="tasks").start()

    def stop(self) -> None:
        self._running = False
        if self.etw:
            self.etw.stop()
        if getattr(self, "etw_kernel", None):
            self.etw_kernel.stop()

    def _on_dns(self, eid, hpid, props):
        """Microsoft-Windows-DNS-Client: 3006 = query asked by a program (logged in that program)."""
        if eid in (3006, 3008, 3020) and props.get("QueryName"):
            name = str(props["QueryName"]).lower().rstrip(".")
            with self.lock:
                if not self.dns_queries or self.dns_queries[-1][1:] != (hpid, name):
                    self.dns_queries.append((time.time(), hpid, name))

    def _on_kernel(self, eid, version, hpid, htid, ts, props, data, ptr):
        from .etw import parse_kernel_process
        d = parse_kernel_process(data, version, ptr, props)
        if d["pid"]:
            p = self._new_process(d["pid"], d["ppid"], "", time.time(), cmdline=d["cmdline"],
                                  name=ntpath.basename(d["image"]))
            if p.in_tree and "schtasks" in (p.name or "").lower():
                self._watch_task(p)

    # --- data -------------------------------------------------------------------------------------------
    def _snapshot_existing(self) -> None:
        snap = win.process_snapshot()
        with self.lock:
            for pid, (ppid, name) in snap.items():
                if pid not in self.procs:
                    p = self.procs[pid] = ProcInfo(pid, ppid, name, start=0.0)
                    p.threads = 1
                    if pid > 4:
                        self._fill(p)                # path and command line of what was already running

    def preexisting_user_programs(self) -> list[ProcInfo]:
        """Programs that were already running from a user folder (AppData, Temp, ProgramData, Downloads...) when
        the session started: in a clean analysis VM there are none; otherwise an earlier sample is still alive."""
        import re as _re
        out = []
        with self.lock:
            for p in self.procs.values():
                if p.seen_start or p.pid in self.own_pids or not p.path:
                    continue
                if _re.search(r"\\(Users|ProgramData|Temp)\\", p.path, _re.I) and \
                        not _re.search(r"\\AppData\\Local\\(Microsoft|Programs)\\", p.path, _re.I):
                    out.append(p)
        return sorted(out, key=lambda p: p.pid)

    def _fill(self, p: ProcInfo) -> None:
        if not p.path or not p.cmdline or not p.name:
            path, cmd = win.process_info(p.pid)
            if path:                                 # the live process is the most reliable source
                p.path = path
                p.name = ntpath.basename(path)
            p.cmdline = p.cmdline or cmd

    def add_root(self, pid: int) -> None:
        with self.lock:
            self.roots.add(pid)
            p = self.procs.get(pid)
            if p is None:
                p = self.procs[pid] = ProcInfo(pid, start=time.time(), seen_start=True)
            self._fill(p)
            p.in_tree = True
            p.copy_of_sample, p.link = False, ""
            h = _sha256(p.path)
            if h:
                self.root_hashes.add(h)
            # children started before add_root was called (a fast loader) belong to the tree too
            for c in self.procs.values():
                if c.ppid == pid and c.seen_start:
                    c.in_tree = True
                    if self.on_new:
                        self.on_new(c.pid, "new")
        if self.on_new:
            self.on_new(pid, "new")

    def _new_process(self, pid: int, ppid: int, image: str, t: float, cmdline: str = "",
                     name: str = "") -> ProcInfo:
        """image: full path (Kernel-Process) or empty; name: exe name only (kernel logger, toolhelp)."""
        with self.lock:
            old = self.procs.get(pid)
            # the same start can arrive from three sources (two ETW sessions, polling), up to a few seconds apart
            if old is not None and old.seen_start and (old.end == 0.0 or abs(t - old.start) < 5):
                p = old                              # already known (first thread, or the other ETW session)
                p.ppid = p.ppid or ppid
                if image and not p.path:
                    p.path, p.name = win.device_to_dos(image), ntpath.basename(image)
                p.name = p.name or name
                p.cmdline = p.cmdline or cmdline
                self._fill(p)
                if p.announced:
                    return p
            else:
                if old is not None and pid in self.roots and old.end:
                    self.roots.discard(pid)          # the sample has ended and Windows reused its pid
                if old is not None and old.announced:
                    old.end = old.end or t
                    self.history.append(old)
                p = ProcInfo(pid, ppid, ntpath.basename(image) if image else name, win.device_to_dos(image), start=t,
                             seen_start=True, cmdline=cmdline)
                self._fill(p)
            p.announced = True
            parent = self.procs.get(ppid)
            if p.name.lower() in NOT_IN_TREE:
                pass                                 # crash reporting started for one of the sample processes
            elif parent is not None and parent.in_tree:
                p.in_tree = True
            elif self.roots:
                self._link(p)
            self.procs[pid] = p
            parent_name = parent.name if parent else str(ppid)
            self.events.append((t, "process", pid, f"{p.name} ({pid}) started by {parent_name} ({ppid}): "
                                                   f"{p.cmdline[:300]}"))
            if p.in_tree and p.name.lower() == "explorer.exe":
                # "explorer.exe file.lnk": the running shell opens the file, so what starts next has the shell
                # as parent, not the sample
                self._shell_open_until = t + 15
            if p.in_tree and p.name.lower() != "conhost.exe":    # every console program gets one: noise
                self.log(f"{p.name} ({pid}) started by {parent_name} ({ppid}): {p.cmdline[:300]}"
                         + (f"  [{p.link}]" if p.link else ""))
                if "schtasks" in p.name.lower() and p.cmdline:
                    self._watch_task(p)
                if self.on_new:
                    self.on_new(pid, "new")
            return p

    def _on_etw(self, eid, version, hpid, htid, ts, props, data, ptr):
        now = time.time()
        if eid == 1:
            from .etw import parse_process_start
            d = parse_process_start(data, version, props)
            ppid = d["ppid"]
            if ppid not in self.procs and hpid in self.procs:
                ppid = hpid                          # the event is logged in the context of the creator
            self._new_process(d["pid"], ppid, d["image"], now)
        elif eid == 2:
            pid = int.from_bytes(data[0:4], "little")
            code = props.get("ExitCode") if isinstance(props, dict) else None
            if code is None and version >= 2 and len(data) >= 32:
                code = int.from_bytes(data[28:32], "little")     # ProcessID, SeqNum(8), CreateTime, ExitTime, ExitCode
            with self.lock:
                p = self.procs.get(pid)
                if p is not None and not p.end:
                    p.end = now
                    if isinstance(code, int):
                        p.exit_code = code & 0xFFFFFFFF
                    if p.in_tree and p.name.lower() != "conhost.exe":
                        self.log(f"{p.name} ({pid}) exited" + (f" with code {exit_text(p.exit_code)}"
                                                                if p.exit_code is not None else ""))
        elif eid == 3:
            from .etw import parse_thread_start
            d = parse_thread_start(data, ptr, props)
            self._thread_start(hpid, d["pid"], d["tid"], d["win32_start"] or d["start"], now)

    def _thread_start(self, creator: int, target: int, tid: int, start: int, t: float) -> None:
        with self.lock:
            tp = self.procs.get(target)
            if tp is None:
                # thread event before the process start event: a process that is being created right now
                ppid, name = win.process_snapshot().get(target, (0, ""))
                tp = self.procs[target] = ProcInfo(target, ppid, name, start=t, seen_start=True)
                self._fill(tp)
            tp.threads += 1
            # NetLens creates the first thread of the samples it starts; a thread created INSIDE NetLens is
            # another matter (malware also injects into it) and is kept
            if creator == target or creator in (0, 4) or creator in self.own_pids or target in (0, 4):
                return
            first_thread = tp.threads == 1 and tp.seen_start
            if first_thread and (tp.ppid == creator or not tp.ppid):
                return                               # CreateProcess: the parent creates the first thread
            cp = self.procs.get(creator)
            if cp is None:
                cp = self.procs[creator] = ProcInfo(creator)
                self._fill(cp)
            if cp.name.lower() in SYSTEM_CREATORS and not cp.in_tree and _system_path(cp.path):
                return
            tp.remote_threads.append((t, creator, tid, start))
            tp.injected_by.add(creator)
            if cp.in_tree:
                tp.in_tree = True
            self.events.append((t, "inject", target, f"{cp.name} ({creator}) created a thread in {tp.name} "
                                                     f"({target}) at 0x{start:x}"))
            if cp.in_tree or tp.in_tree:
                self.log(f"INJECTION {cp.name} ({creator}) created a thread in {tp.name} ({target}) at 0x{start:x}")
            if self.on_new:
                self.on_new(target, "thread")

    def _poll(self) -> None:
        while self._running:
            time.sleep(0.25 if self.mode == "poll" else 2.0)
            taken = time.time()
            snap = win.process_snapshot()
            now = time.time()
            with self.lock:
                for pid, (ppid, name) in snap.items():
                    p = self.procs.get(pid)
                    if p is None or (p.end and p.ppid != ppid):
                        p = self._new_process(pid, ppid, "", now, name=name)
                    elif not p.name:
                        p.name = name
                    if p.seen_start and (not p.path or not p.cmdline):
                        self._fill(p)
                for pid, p in self.procs.items():
                    # a process created by ETW after the snapshot was taken is not in it: it has not ended
                    if pid not in snap and not p.end and p.start < taken - 0.5:
                        p.end = now

    # --- queries ----------------------------------------------------------------------------------------
    def get(self, pid: int) -> ProcInfo | None:
        with self.lock:
            return self.procs.get(pid)

    def tree_pids(self) -> set[int]:
        """The samples, their descendants and the processes they injected into."""
        with self.lock:
            changed = True
            while changed:
                changed = False
                for p in self.procs.values():
                    if p.in_tree:
                        continue
                    parent = self.procs.get(p.ppid)
                    if p.pid in self.roots or (parent is not None and parent.in_tree and p.seen_start
                                               and p.start >= (parent.start or 0)) \
                            or any(self.procs.get(c) and self.procs[c].in_tree for c in p.injected_by):
                        p.in_tree = True
                        changed = True
            return {p.pid for p in self.procs.values() if p.in_tree}

    def snapshot(self) -> dict[int, dict]:
        with self.lock:
            out = {}
            for pid, p in list(self.procs.items()):
                d = p.to_dict()
                d["findings"] = [dict(f) for f in p.findings]
                d["remote_threads"] = list(p.remote_threads)
                out[pid] = d
            return out

    def history_snapshot(self) -> list[dict]:
        with self.lock:
            return [dict(p.to_dict(), findings=[dict(f) for f in p.findings]) for p in self.history]


    def _link(self, p: ProcInfo) -> None:
        """A process that is not a descendant can still be the sample: started through WMI or by a scheduled task
        it created, a copy of it started again by Windows, a file it created or named in a command line."""
        path = (p.path or "").lower()
        if p.pid in self.roots:
            return
        parent = self.procs.get(p.ppid)
        if parent is not None and parent.name.lower() == "wmiprvse.exe" and self._sample_active():
            p.in_tree, p.link = True, "started through WMI while the sample was running"
            return
        if parent is not None and parent.name.lower() == "explorer.exe" and \
                (p.start or time.time()) <= getattr(self, "_shell_open_until", 0):
            p.in_tree, p.link = True, "opened through the shell by the sample (explorer.exe <file>)"
            return
        for t in self.tasks:
            cmd = os.path.expandvars((t.get("command") or "").strip('"')).lower()
            if cmd and path and (path == cmd or path.endswith("\\" + ntpath.basename(cmd))):
                p.in_tree, p.link = True, f"started by the scheduled task {t['name']} created by the sample"
                return
        if not path or path.startswith(os.environ.get("SystemRoot", r"C:\Windows").lower()):
            return
        if any((self.procs.get(r) and (self.procs[r].path or "").lower() == path) for r in self.roots):
            p.in_tree, p.link = True, "same file as the sample"
            return
        h = _sha256(p.path)
        if h and h in self.root_hashes:
            p.in_tree, p.copy_of_sample, p.link = True, True, "copy of the sample"
            return
        for q in self.procs.values():
            if q.in_tree and q.cmdline and path in q.cmdline.lower():
                p.in_tree, p.link = True, f"file named by {q.name} ({q.pid})"
                return
        try:                                         # the program file itself appeared during the session
            if self.session_start and os.path.getctime(p.path) >= self.session_start - 1:
                p.in_tree, p.link = True, "program file created during the session"
        except OSError:
            pass

    def _sample_active(self, grace: float = 120.0) -> bool:
        """A process of the sample is alive, or ended less than `grace` seconds ago."""
        now = time.time()
        return any(q.in_tree and (not q.end or now - q.end < grace) for q in self.procs.values())

    # --- scheduled tasks created by the sample -----------------------------------------------------------
    def _watch_task(self, p: ProcInfo) -> None:
        import re as _re
        m = _re.search(r'/tn\s+("([^"]+)"|(\S+))', p.cmdline or "", _re.I)
        if not m or not _re.search(r"/create", p.cmdline, _re.I):
            return
        name = m.group(2) or m.group(3)
        if name in self._task_names:
            return
        self._task_names.add(name)
        threading.Thread(target=self._read_task, args=(name, p.pid), daemon=True).start()

    def _read_task(self, name: str, pid: int) -> None:
        """Reads back the task the sample created: what it runs and when (the XML file is often deleted)."""
        import subprocess
        time.sleep(3)
        try:
            out = subprocess.run(["schtasks", "/query", "/tn", name, "/xml", "ONE"], capture_output=True,
                                 text=True, timeout=15, creationflags=0x08000000).stdout
        except Exception:
            return
        t = parse_task_xml(out, name)
        if t is None:
            return
        t["by_pid"] = pid
        self._add_task(t)

    def _add_task(self, t: dict) -> None:
        with self.lock:
            if any(x["name"] == t["name"] and x["command"] == t["command"] for x in self.tasks):
                return
            self.tasks.append(t)
        self.log(f"Scheduled task '{t['name']}' runs: {t['command']} {t['arguments']}".rstrip()
                 + f"  (triggers: {', '.join(t['triggers']) or '?'})" + (f"  [{t['how']}]" if t.get("how") else ""))

    # --- tasks registered without schtasks.exe (Task Scheduler COM API, PowerShell, WMI...) ----------------
    TASKS_DIR = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Tasks")

    def _task_files(self) -> dict[str, float]:
        out = {}
        for root, _dirs, files in os.walk(self.TASKS_DIR):
            for fn in files:
                path = os.path.join(root, fn)
                try:
                    out[path] = os.path.getmtime(path)
                except OSError:
                    pass
        return out

    def _watch_tasks_dir(self) -> None:
        """New or changed task files while the session runs: whatever registered them, they are read back."""
        try:
            known = self._task_files()
        except Exception:
            return
        while self._running:
            time.sleep(3)
            try:
                now = self._task_files()
            except Exception:
                continue
            for path, mtime in now.items():
                if known.get(path) == mtime:
                    continue
                try:
                    raw = open(path, "rb").read()
                except OSError:
                    continue
                text = raw.decode("utf-16", "replace") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else \
                    raw.decode("utf-8", "replace")
                name = os.path.relpath(path, self.TASKS_DIR)
                t = parse_task_xml(text, name)
                if t is None or not t["command"]:
                    continue
                # tasks of installed software (Edge, Office, Defender updates) are not the sample's doing
                cmd = os.path.expandvars(t["command"].strip('"')).lower()
                if _installed_path(cmd):
                    continue
                t["how"] = "registered " + ("during the session" if path not in known else "(changed)")
                self._add_task(t)
            known = now


def _installed_path(path: str) -> bool:
    roots = [os.environ.get("SystemRoot", r"C:\Windows"), os.environ.get("ProgramFiles", r"C:\Program Files"),
             os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]
    p = path.lower()
    return any(p.startswith(r.lower() + "\\") for r in roots) and "\\temp\\" not in p


def parse_task_xml(out: str, name: str) -> dict | None:
    """What a task runs and when, from its XML."""
    import re as _re
    if "<Task" not in out:
        return None
    get = lambda tag: (_re.search(rf"<{tag}>(.*?)</{tag}>", out, _re.S) or [None, ""])[1].strip()
    triggers = _re.findall(r"<(LogonTrigger|BootTrigger|TimeTrigger|CalendarTrigger|IdleTrigger|"
                           r"RegistrationTrigger|SessionStateChangeTrigger|EventTrigger)\b", out)
    interval = get("Interval")
    return {"name": name, "command": get("Command"), "arguments": get("Arguments"),
            "triggers": sorted(set(triggers)) + ([f"every {interval}"] if interval else []),
            "run_level": get("RunLevel"), "by_pid": None, "time": time.time()}


def _sha256(path: str, limit: int = 64 << 20) -> str:
    try:
        if not path or os.path.getsize(path) > limit:
            return ""
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


class SocketMonitor:
    """Local port -> process, from the WinDivert SOCKET layer (connect and bind events, no packet touched)."""

    def __init__(self, log=print):
        self.map: dict[tuple[str, int], list[tuple[float, int]]] = {}
        self.lock = threading.Lock()
        self.log = log
        self.handle = None
        self.thread: threading.Thread | None = None
        self.running = False

    def start(self) -> None:
        from . import windivert as wd
        self.handle = wd.Handle("event == CONNECT or event == BIND", wd.LAYER_SOCKET,
                                priority=1, flags=wd.FLAG_SNIFF | wd.FLAG_RECV_ONLY)
        self.running = True
        self.thread = threading.Thread(target=self._loop, daemon=True, name="sockets")
        self.thread.start()

    def _loop(self) -> None:
        while self.running:
            r = self.handle.recv() if self.handle else None
            if r is None:
                if not self.running:
                    break
                continue
            _, a = r
            s = a.u.Socket
            proto = {6: "tcp", 17: "udp"}.get(s.Protocol)
            if proto and s.LocalPort:
                with self.lock:
                    self.map.setdefault((proto, s.LocalPort), []).append((time.time(), s.ProcessId))

    def stop(self) -> None:
        self.running = False
        if self.handle:
            self.handle.close()

    def pid_for(self, proto: str, port: int, t: float) -> int | None:
        with self.lock:
            entries = self.map.get((proto, port))
            if not entries:
                return None
            # only an event right before the connection counts: ephemeral ports are reused, and an old bind of
            # the same port by another program must never be taken for the owner
            best, gap = None, 1e9
            for when, pid in entries:
                d = t - when
                if -2.0 <= d <= 10.0 and abs(d) < gap:
                    best, gap = pid, abs(d)
            return best
