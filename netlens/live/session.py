"""A live analysis session: fake network + process tracking + memory inspection + periodic analysis.

    s = LiveSession(out_dir)
    s.start()                 # needs Administrator
    s.run_sample(r"C:\\samples\\loader.exe")
    rep = s.analyze()         # any time: the report of what happened so far
    s.stop()                  # restores the network settings, writes report.json and capture.pcap
"""
from __future__ import annotations

import datetime as dt
import heapq
import ipaddress
import json
import ntpath
import os
import subprocess
import threading
import time

import dpkt

from .. import flows as flows_mod
from ..analyzer import Analyzer
from ..flows import Capture, Process
from ..report import build
from ..rules import RuleSet

FAKE_NET = "198.18.0.0/15"
SELFCHECK_NAME = "check.netlens-selftest.com"
SCAN_EVERY = 6.0
# a new process of the sample is scanned right away and again a few times: hollowing happens in the first
# milliseconds, and a hollowed process may live only a few seconds
QUICK_SCANS = (0.1, 0.4, 1.0, 2.0, 4.0, 8.0, 15.0)


def default_dir() -> str:
    base = os.path.join(os.path.expanduser("~"), "Documents", "NetLens")
    return os.path.join(base, dt.datetime.now().strftime("session_%Y%m%d_%H%M%S"))


def _installed(path: str) -> bool:
    """Installed software or Windows itself (the usual hosts of injected code), not a user folder."""
    if not path:
        return True
    p = path.lower()
    roots = [os.environ.get("SystemRoot", r"C:\Windows"), os.environ.get("ProgramFiles", r"C:\Program Files"),
             os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]
    return any(p.startswith(r.lower() + "\\") for r in roots)


def proc_at(procs: dict, history: list | None, pid: int, t: float) -> dict:
    """The process that had `pid` at time `t` (Windows reuses pids quickly)."""
    cur = procs.get(pid, {})
    if not history or not cur or not cur.get("start") or t >= cur["start"] - 1:
        return cur
    older = [h for h in history if h["pid"] == pid and (h.get("start") or 0) - 1 <= t]
    return max(older, key=lambda h: h.get("start") or 0) if older else cur


class LiveSession:
    def __init__(self, out_dir: str | None = None, *, decrypt_tls: bool = True, fix_network: bool = True,
                 memory_scan: bool = True, trust_cert: bool = True, rule_files: list[str] | None = None, log_cb=None):
        self.dir = out_dir or default_dir()
        os.makedirs(self.dir, exist_ok=True)
        self.decrypt_tls, self.fix_network, self.memory_scan = decrypt_tls, fix_network, memory_scan
        self.trust_cert = trust_cert and decrypt_tls
        self.ca = None
        self.net_ready = threading.Event()
        self.preexisting: list[tuple[int, str, str]] = []
        self.vm_exposure: list[dict] = []          # what a sample can see of the VM (checked at the start)
        self.rules = RuleSet(None if not rule_files else [RuleSet.default_path()] + rule_files)
        self.log_lines: list[tuple[float, str]] = []
        self.log_cb = log_cb
        self.lock = threading.RLock()
        self.capture = Capture()
        self.started = 0.0
        self.running = False
        self.samples: list[dict] = []
        self.last_report: dict | None = None
        self.last_analyzer = None
        self._pcap_fh = None
        self.diverter = self.store = self.tcp = self.dns_srv = self.udp = self.dns = None
        self.procs = self.sockets = self.scanner = self.netfix = None
        self._scan_thread: threading.Thread | None = None
        self._queue: list[tuple[float, int]] = []
        self._queue_lock = threading.Lock()

    def log(self, msg: str) -> None:
        t = time.time()
        self.log_lines.append((t, msg))
        try:
            with open(os.path.join(self.dir, "session.log"), "a", encoding="utf-8") as fh:
                fh.write(f"{dt.datetime.fromtimestamp(t):%H:%M:%S}  {msg}\n")
        except OSError:
            pass
        if self.log_cb:
            try:
                self.log_cb(t, msg)
            except Exception:
                pass

    # --- start / stop -----------------------------------------------------------------------------------
    def start(self) -> None:
        from . import diverter, memscan, netfix, procmon, servers, win
        if not win.is_admin():
            raise PermissionError("The live mode needs Administrator rights")
        flows_mod.FAKE_NETS[:] = [ipaddress.ip_network(FAKE_NET)]

        def thread_error(a):
            import traceback
            self.log(f"error in {getattr(a.thread, 'name', '?')}: {a.exc_type.__name__}: {a.exc_value}\n"
                     + "".join(traceback.format_tb(a.exc_traceback))[-1500:])
        threading.excepthook = thread_error
        self.netfix = netfix.NetFix(self.log)
        if self.fix_network:
            self.netfix.apply()
        else:
            self.netfix.apply(fix_gateway=False, fix_dns=False)
        self.store = servers.Store(self.log)
        nat_proxy = _NatProxy()
        self.dns = servers.FakeDns(FAKE_NET)
        if self.trust_cert:
            self.ca = self._make_ca()
        self.tcp = servers.TcpServer(0, self.store, nat_proxy, self.dns, self.log, self.decrypt_tls, ca=self.ca)
        self.dns_srv = servers.UdpServer(0, self.store, nat_proxy, self.dns)
        self.udp = servers.UdpServer(0, self.store, nat_proxy, None)
        self._pcap_fh = open(os.path.join(self.dir, "capture.pcap"), "wb")
        writer = dpkt.pcap.Writer(self._pcap_fh, linktype=101)
        self.diverter = diverter.Diverter(self.tcp.port, self.udp.port, self.dns_srv.port, writer, self.log,
                                          own_ports={self.tcp.port, self.udp.port, self.dns_srv.port})
        nat_proxy.nat = self.diverter.nat
        for srv in (self.tcp, self.dns_srv, self.udp):
            srv.start()
        self.procs = procmon.ProcessTable(self.log)
        self.procs.on_new = self._schedule
        self.procs.start()
        self.sockets = procmon.SocketMonitor(self.log)
        try:
            self.sockets.start()
        except OSError as e:
            self.log(f"Process attribution of connections unavailable: {e}")
            self.sockets = None
        self.diverter.start()
        self.scanner = memscan.MemScanner(os.path.join(self.dir, "dumps"), self._analyze_dump, self.log)
        self.started = time.time()
        self.running = True
        if self.memory_scan:
            self._scan_thread = threading.Thread(target=self._scan_loop, daemon=True, name="memscan")
            self._scan_thread.start()
        self.log(f"Fake network up (TCP {self.tcp.port}, DNS {self.dns_srv.port}, UDP {self.udp.port}); "
                 f"process tracking: {self.procs.mode}; output: {self.dir}")
        try:
            self._other_netlens()
        except Exception:
            pass
        try:
            self.preexisting = [(p.pid, p.name, p.path) for p in self.procs.preexisting_user_programs()]
        except Exception:
            self.preexisting = []
        if self.preexisting:
            self.log("WARNING: programs running from user folders before the session started (left by an earlier "
                     "sample? restore a clean snapshot): " + "; ".join(f"{n} ({pid}) {path}"
                                                                      for pid, n, path in self.preexisting))
            for pid, _n, _path in self.preexisting:      # a look at their memory too
                self._schedule(pid, "preexisting")
        threading.Thread(target=self._vm_exposure, daemon=True, name="vmcheck").start()
        self.net_ready = threading.Event()

        def check():
            try:
                self._check_network()
            finally:
                self.net_ready.set()
        threading.Thread(target=check, daemon=True, name="netcheck").start()

    def _make_ca(self):
        from . import ca as ca_mod
        if not ca_mod.available():
            self.log("TLS: the 'cryptography' package is missing: using the built-in certificate (not trusted)")
            return None
        try:
            c = ca_mod.SessionCA(self.log)
            c.install()
            return c
        except Exception as e:
            self.log(f"TLS: session CA not created ({e}): using the built-in certificate")
            return None

    def _drop_ca(self) -> None:
        if self.ca is not None:
            try:
                self.ca.uninstall()
            except Exception as e:
                self.log(f"TLS: removing the session CA: {e}")

    def abort(self) -> None:
        """After a failed start: undo whatever was already set up."""
        self.running = False
        for part in (self.diverter, self.sockets, self.tcp, self.dns_srv, self.udp, self.procs):
            try:
                if part:
                    part.stop()
            except Exception:
                pass
        if self.netfix:
            self.netfix.restore()
        self._drop_ca()

    def stop(self) -> dict | None:
        if not self.running:
            return self.last_report
        self.running = False
        if self.memory_scan and self.scanner:
            self.log("Final memory scan…")
            self._scan_once(force=True)
        for part in (self.diverter, self.sockets):
            try:
                if part:
                    part.stop()
            except Exception as e:
                self.log(f"stop: {e}")
        for srv in (self.tcp, self.dns_srv, self.udp):
            if srv:
                srv.stop()
        if self.procs:
            self.procs.stop()
        if self.netfix:
            self.netfix.restore()
        self._drop_ca()
        rep = self.analyze()
        if self._pcap_fh:
            with self.diverter.pcap_lock:
                self._pcap_fh.close()
        self.save(rep)
        self.log("Session stopped, network settings restored")
        return rep

    def save(self, rep: dict) -> None:
        with open(os.path.join(self.dir, "report.json"), "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=2, default=str)
        from ..report import render_text
        with open(os.path.join(self.dir, "report.txt"), "w", encoding="utf-8") as fh:
            fh.write(render_text(rep))
        if self.last_analyzer is not None:               # every event with its fields: material for new rules
            try:
                with open(os.path.join(self.dir, "events.json"), "w", encoding="utf-8") as fh:
                    json.dump([{"type": e.type, "time": e.time, "actor": e.actor, "dest": e.dest,
                                "summary": e.summary, "fields": e.fields} for e in self.last_analyzer.events],
                              fh, indent=1, default=str)
            except (OSError, TypeError, ValueError):
                pass

    def _vm_exposure(self) -> None:
        """The common anti-VM checks, run once on this VM: reported, never hidden."""
        try:
            from . import vmcheck
            names = [p.name for p in list(self.procs.procs.values())] if self.procs else []
            self.vm_exposure = vmcheck.check(names)
        except Exception as e:
            self.log(f"VM exposure check failed: {type(e).__name__}: {e}")
            return
        if self.vm_exposure:
            self.log("VM exposure (what anti-VM checks can find here, NetLens hides nothing): "
                     + "; ".join(f"{x['check']} {x['value']} ({x['product']})" for x in self.vm_exposure[:20]))
        else:
            self.log("VM exposure: none of the common anti-VM artifacts found on this machine")

    # --- samples ----------------------------------------------------------------------------------------
    def run_sample(self, path: str, args: str = "") -> int:
        """Starts the sample with the program that fits its type; returns the pid of the started process."""
        if self.samples:
            raise RuntimeError("one sample per session: start a new session for another sample")
        ready = getattr(self, "net_ready", None)
        if ready is not None and not ready.is_set():
            self.log("Waiting for the fake network check before starting the sample…")
            ready.wait(40)                           # the sample must not run before the network works
        path = os.path.abspath(path)
        ext = os.path.splitext(path)[1].lower()
        sysdir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
        if ext == ".dll":
            export = args.strip() or "DllRegisterServer"
            cmd = f'"{os.path.join(sysdir, "rundll32.exe")}" "{path}",{export}'
        elif ext in (".js", ".jse", ".vbs", ".vbe", ".wsf"):
            cmd = f'"{os.path.join(sysdir, "wscript.exe")}" "{path}" {args}'
        elif ext == ".ps1":
            cmd = (f'"{os.path.join(sysdir, "WindowsPowerShell", "v1.0", "powershell.exe")}" -NoProfile '
                   f'-ExecutionPolicy Bypass -File "{path}" {args}')
        elif ext in (".bat", ".cmd"):
            cmd = f'"{os.path.join(sysdir, "cmd.exe")}" /c "{path}" {args}'
        elif ext == ".hta":
            cmd = f'"{os.path.join(sysdir, "mshta.exe")}" "{path}"'
        elif ext == ".msi":
            cmd = f'"{os.path.join(sysdir, "msiexec.exe")}" /i "{path}" /qn'
        else:
            cmd = f'"{path}" {args}'
        p = subprocess.Popen(cmd, cwd=os.path.dirname(path), close_fds=True)
        self.procs.add_root(p.pid)
        self.samples.append({"path": path, "pid": p.pid, "cmdline": cmd, "time": time.time(),
                             "antivm_strings": _antivm_strings(path)})
        self.log(f"Started {ntpath.basename(path)} (pid {p.pid}): {cmd}")
        return p.pid

    # --- memory -------------------------------------------------------------------------------------------
    def _analyze_dump(self, path: str) -> dict:
        from .. import peinfo
        return peinfo.summary(path)

    def _check_network(self) -> None:
        """NetLens checks its own fake network: a name lookup must come back from the fake DNS, and a TCP
        connection must reach the fake servers. When TCP does not get out (a default route through an adapter
        that is down, a VPN client blocking traffic...) it adds a gateway on the VM adapter and tries again."""
        import socket
        res = {}

        def look():
            try:
                res["ip"] = socket.gethostbyname(SELFCHECK_NAME)
            except OSError as e:
                res["err"] = str(e)
        t = threading.Thread(target=look, daemon=True)
        t.start()
        t.join(12)
        ip = res.get("ip", "")
        dns_ok = bool(ip) and ipaddress.ip_address(ip) in ipaddress.ip_network(FAKE_NET)
        tcp_ok = self._tcp_check()
        if not tcp_ok and self.fix_network and self.netfix is not None and self.running:
            self.log(f"Fake network check: TCP connections do not reach NetLens (default routes: "
                     f"{self.netfix.describe_routes()}); adding a gateway on the VM adapter")
            if self.netfix.force_gateway():
                tcp_ok = self._tcp_check()
        if dns_ok and tcp_ok:
            self.log("Fake network check: OK (DNS and TCP answered by NetLens)")
            return
        what = []
        if not dns_ok:
            what.append("DNS (" + (res.get("err") or ip or "no answer") + ")")
        if not tcp_ok:
            what.append("TCP")
        self.log(f"WARNING: fake network check failed: {' and '.join(what)}: the sample's traffic may not be "
                 f"seen. Check that the VM network adapter is connected and has no VPN / firewall client "
                 f"blocking traffic; restore a snapshot taken without NetLens running. Default routes: "
                 f"{self.netfix.describe_routes() if self.netfix else '?'}")

    def _tcp_check(self, tries: int = 2) -> bool:
        import socket
        from ..flows import SELFCHECK_IP
        for _ in range(tries):
            try:
                with socket.create_connection((SELFCHECK_IP, 80), timeout=4) as c:
                    c.settimeout(4)
                    c.sendall(b"GET /netlens-check HTTP/1.0\r\nHost: check.netlens-selftest.com\r\n\r\n")
                    if c.recv(16).startswith(b"HTTP/"):
                        return True
            except OSError:
                pass
            time.sleep(0.5)
        return False

    def _other_netlens(self) -> None:
        """Another NetLens still diverting traffic (for example restored with a snapshot taken during a session)
        takes the packets before this one."""
        from . import win
        own = self.procs.own_pids if self.procs else set()
        others = [f"{name} ({pid})" for pid, (_pp, name) in win.process_snapshot().items()
                  if name.lower().startswith("netlens") and pid not in own]
        if others:
            self.log(f"WARNING: another NetLens is running ({', '.join(others)}): close it, or the two sessions "
                     f"will take each other's traffic")

    def _schedule(self, pid: int, reason: str = "") -> None:
        if not self.memory_scan:
            return
        now = time.time()
        with self._queue_lock:
            for d in QUICK_SCANS:
                heapq.heappush(self._queue, (now + d, pid))

    def _scan_loop(self) -> None:
        last_full = time.time()
        while self.running:
            time.sleep(0.05)
            due = []
            with self._queue_lock:
                now = time.time()
                while self._queue and self._queue[0][0] <= now:
                    due.append(heapq.heappop(self._queue)[1])
            for pid in dict.fromkeys(due):
                self._scan_pid(pid)
            if self.running and time.time() - last_full >= SCAN_EVERY:
                last_full = time.time()
                self._scan_once()

    def _scan_pid(self, pid: int) -> None:
        from .procmon import NOT_IN_TREE
        p = self.procs.get(pid)
        if p is None or p.end or pid == os.getpid() or p.name.lower() in NOT_IN_TREE:
            return
        p.scanned = time.time()
        try:
            found = self.scanner.scan(pid, p.name, in_tree=p.in_tree)
        except Exception as e:
            self.log(f"memory scan of {p.name} ({pid}) failed: {e}")
            return
        self._add_findings(p, found)

    def _scan_targets(self) -> set[int]:
        """Processes worth a look: the samples' tree, injection targets, processes that used the network."""
        tree = self.procs.tree_pids()
        targets = set(tree)
        with self.procs.lock:
            for p in self.procs.procs.values():
                if p.injected_by or (p.seen_start and p.start >= self.started and not p.end):
                    targets.add(p.pid)
        if self.sockets:
            with self.sockets.lock:
                for entries in self.sockets.map.values():
                    for when, pid in entries:
                        if when >= self.started:
                            targets.add(pid)
        targets.discard(os.getpid())
        # the NetLens launcher (one-file exe) is a target too: malware such as FormBook injects into it
        targets |= self.procs.own_pids - {os.getpid()}
        targets.discard(0)
        targets.discard(4)
        return targets

    def _scan_once(self, force: bool = False) -> None:
        from .procmon import NOT_IN_TREE
        now = time.time()
        for pid in self._scan_targets():
            p = self.procs.get(pid)
            if p is None or p.end or (not force and now - p.scanned < 20) or p.name.lower() in NOT_IN_TREE:
                continue
            p.scanned = now
            try:
                found = self.scanner.scan(pid, p.name, in_tree=p.in_tree)
            except Exception as e:
                self.log(f"memory scan of {p.name} ({pid}) failed: {e}")
                continue
            self._add_findings(p, found)

    def _add_findings(self, p, found: list[dict]) -> None:
        known = {(f["kind"], f["address"]) for f in p.findings}
        first = min((self.procs.get(r).start for r in self.procs.roots if self.procs.get(r)), default=0)
        for f in found:
            if (f["kind"], f["address"]) not in known:
                p.findings.append(f)
                # a process born after the sample that carries injected code: the sample's doing (FormBook-style
                # chains inject through explorer into a random system program)
                serious = f["kind"] in ("hollowing", "image_mismatch", "image_modified", "pe_in_memory",
                                        "unbacked_thread")
                if serious and not p.in_tree and p.pid in self.procs.own_pids and first:
                    p.in_tree, p.link = True, "NetLens process with code injected by the sample"
                    self.log(f"WARNING: the sample injected code into NetLens itself ({p.name} {p.pid})")
                elif serious and not p.in_tree and first and p.seen_start and p.start >= first:
                    p.in_tree, p.link = True, "injected code, started after the sample"
                elif serious and not p.in_tree and first and not p.seen_start and not _installed(p.path):
                    # running from a user folder since before the session: a leftover of an earlier sample, not a
                    # program this sample injected into
                    if not getattr(p, "leftover_logged", False):
                        p.leftover_logged = True
                        self.log(f"{p.name} ({p.pid}) was already running before the session from {p.path} and "
                                 f"holds code not loaded from a file: probably left by an earlier sample, NOT "
                                 f"linked to this one (restore the snapshot between samples)")
                elif serious and not p.in_tree and first and f["kind"] in ("pe_in_memory", "unbacked_thread"):
                    # a program that was already running (explorer, a tray tool...) receives code while the
                    # sample runs: FormBook-style families talk to their C2 from such a process
                    p.in_tree, p.link = True, "running program injected while the sample was running"
                    self.log(f"{p.name} ({p.pid}) was already running and now holds injected code: linked to the "
                             f"sample")
                if f["kind"] != "unbacked_exec":
                    self.log(f"MEMORY {p.name} ({p.pid}): {f['detail']}"
                             + (f" -> dump {os.path.basename(f['dump'])}" if f.get("dump") else ""))
                    p.in_tree = p.in_tree or bool(p.injected_by)

    def scan_now(self, pid: int) -> list[dict]:
        """On-demand scan of any process (from the GUI)."""
        p = self.procs.get(pid) if self.procs else None
        found = self.scanner.scan(pid, p.name if p else "", in_tree=bool(p and p.in_tree))
        if p is not None:
            known = {(f["kind"], f["address"]) for f in p.findings}
            p.findings.extend(f for f in found if (f["kind"], f["address"]) not in known)
        return found

    # --- analysis -----------------------------------------------------------------------------------------
    def _drain(self) -> None:
        q = self.diverter.packets if self.diverter else None
        while q:
            t, raw = q.popleft()
            try:
                ip = dpkt.ip.IP(raw)
            except Exception:
                continue
            self.capture.add_packet(t, ip)
        self.capture.finish()

    def analyze(self) -> dict:
        with self.lock:
            self._drain()
            procs = self.procs.snapshot() if self.procs else {}
            history = self.procs.history_snapshot() if hasattr(self.procs, "history_snapshot") else []
            tree = self.procs.tree_pids() if self.procs else set()
            roots = set(self.procs.roots) if self.procs else set()
            # names resolved by the fake DNS without a DNS packet (DNS over HTTPS) still name the flows
            for f in self.capture.order:
                if not f.hostname and self.dns is not None:
                    f.hostname = self.dns.by_ip.get(f.server[0], "")
            self._attribute(procs, history)
            self._attach_server_sessions()
            # NetLens never connects anywhere by itself: traffic from one of its processes is injected code
            if roots:
                own = self.procs.own_pids
                for f in self.capture.order:
                    if f.process is not None and f.process.pid in own and f.process.pid not in tree:
                        tree.add(f.process.pid)
                        procs.get(f.process.pid, {})["link"] = "NetLens process with code injected by the sample"
                        procs.get(f.process.pid, {})["in_tree"] = True
            dnsq = list(self.procs.dns_queries) if self.procs else []
            an = Analyzer(self.capture, live={"processes": procs, "tree": tree, "roots": roots, "dns_queries": dnsq,
                                                    "history": history,
                                                    "tasks": list(self.procs.tasks) if self.procs else [],
                                                    "preexisting": list(self.preexisting),
                                                    "probes": [dict(x) for x in getattr(self.procs, "probes", [])],
                                                    "vm_exposure": list(self.vm_exposure),
                                                    "samples": self.samples})
            events = an.run()
            hits = self.rules.evaluate(events)
            rep = build(an, self.rules, hits, os.path.basename(self.dir), live={
                "processes": procs, "tree": tree, "roots": roots, "samples": self.samples, "history": history,
                "log": self.log_lines[-500:], "dir": self.dir,
                "sessions": self._session_summaries(),
                "stats": dict(self.diverter.counts) if self.diverter else {},
                "process_mode": self.procs.mode if self.procs else "",
                "own_pids": sorted(self.procs.own_pids) if self.procs else [],
                "tasks": list(self.procs.tasks) if self.procs else [],
                "preexisting": list(self.preexisting),
                "probes": [dict(x) for x in getattr(self.procs, "probes", [])],
                "vm_exposure": list(self.vm_exposure)})
            self.last_report = rep
            self.last_analyzer = an
            return rep

    def _attribute(self, procs: dict, history: list | None = None) -> None:
        """Owner of each connection: the socket event of its local port; failing that, the program that asked
        the DNS name of its destination (DNS client ETW events)."""
        dnsq = list(self.procs.dns_queries) if self.procs else []
        for f in self.capture.order:
            if f.process is not None:
                if f.process.name.startswith("pid "):      # attributed before the process name was known
                    p = proc_at(procs, history, f.process.pid, f.start)
                    if p.get("name"):
                        parent = procs.get(p.get("ppid"), {})
                        f.process = Process(f.process.pid, p["name"], p.get("path", ""), p.get("cmdline", ""),
                                            p.get("ppid"), parent.get("name", ""))
                continue
            pid = self.sockets.pid_for(f.proto, f.client[1], f.start) if self.sockets else None
            how = "socket"
            if pid is None and f.server[1] != 53:
                name = self.dns.by_ip.get(f.server[0]) if getattr(self, "dns", None) else None
                if name:
                    asked = [(f.start - w, p) for w, p, q in dnsq if q == name and -1 <= f.start - w <= 60
                             and (procs.get(p, {}).get("name") or "").lower() != "svchost.exe"]
                    if asked:
                        pid, how = min(asked)[1], "dns"
            if pid is None:
                continue
            f.info["attributed_by"] = how
            p = proc_at(procs, history, pid, f.start)      # the pid may have been reused since
            parent = procs.get(p.get("ppid"), {})
            f.process = Process(pid, p.get("name", "") or f"pid {pid}", p.get("path", ""), p.get("cmdline", ""),
                                p.get("ppid"), parent.get("name", ""))

    def _attach_server_sessions(self) -> None:
        by_key = {}
        for s in self.store.snapshot() if self.store else []:
            by_key[(s.proto, s.client_port, s.server[0], s.server[1])] = s
        for f in self.capture.order:
            s = by_key.get((f.proto, f.client[1], f.server[0], f.server[1]))
            if s is None:
                continue
            f.info["server_kind"] = s.kind
            if s.tls:
                f.info["tls_refused"] = bool(s.tls_error)
                if s.up and not s.tls_error:
                    f.info["inner_up"] = bytes(s.up)
                    f.info["inner_down"] = bytes(s.down)
                if s.sni:
                    f.info["sni"] = s.sni

    def _session_summaries(self) -> list[dict]:
        out = []
        for s in self.store.snapshot() if self.store else []:
            out.append({"id": s.id, "proto": s.proto, "client_port": s.client_port, "server": list(s.server),
                        "kind": s.kind, "tls": s.tls, "sni": s.sni, "tls_error": s.tls_error,
                        "bytes_up": len(s.up), "bytes_down": len(s.down), "start": s.start,
                        "files": [{"name": n, "size": len(d)} for n, d in s.files]})
        return out


class _NatProxy:
    """The servers start before the diverter: they reach its NAT table through this."""
    nat = None

    def original(self, proto, port):
        return self.nat.original(proto, port) if self.nat else None


def _antivm_strings(path: str) -> list:
    """Anti-VM / anti-analysis strings in the sample file itself (read, never run)."""
    try:
        from .. import antivm
        with open(path, "rb") as fh:
            return antivm.strings_in(fh.read(32 << 20))
    except Exception:
        return []
