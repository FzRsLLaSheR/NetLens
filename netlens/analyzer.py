"""From flows to events: every DNS answer, connection, HTTP exchange, TLS hello, FTP/SMTP session, unknown TCP
stream and beacon becomes an event with flat fields that the rules can match."""
from __future__ import annotations

import hashlib
import ipaddress
import math
import ntpath
import os
import re
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from statistics import mean, pstdev

from . import decode
from .flows import Capture, Flow, is_public
from .protocols import http, mail_ftp, raw, tls, xworm

TWO_LEVEL = {"co.uk", "com.au", "co.jp", "com.br", "co.in", "com.cn", "com.tr", "co.za", "com.mx", "org.uk",
             "net.au", "com.ar", "co.kr", "com.sg", "com.hk", "com.ua", "co.id", "com.pl", "com.vn"}


@dataclass
class Event:
    type: str
    time: float
    actor: str
    summary: str
    fields: dict
    flow: Flow | None = None
    dest: str = ""                                    # what the event talks to (host name or IP)
    data: dict = field(default_factory=dict)          # payloads kept for the report (not matched)


@dataclass
class Artifact:
    """Something transferred on the wire: downloaded file, uploaded data, decoded value."""
    kind: str                                         # "download" | "upload" | "decoded"
    name: str
    data: bytes
    source: str
    time: float
    actor: str
    sha256: str = ""
    type: str = ""

    def __post_init__(self):
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        self.type = decode.pe_kind(self.data) or decode.magic(self.data) or decode.text_type(self.data) or (
            "text" if decode.is_text(self.data[:4096]) else "binary")


def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        return False


def reg_domain(name: str) -> str:
    parts = name.strip(".").lower().split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def label_entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


LOCAL_SUFFIXES = {"localdomain", "local", "lan", "home", "internal", "intranet", "corp", "localhost", "arpa",
                  "workgroup", "domain", "router"}


def dga_score(name: str) -> float:
    """0..1: how random the registered label looks (long, high entropy, few vowels, digits mixed in)."""
    n = name.lower().rstrip(".")
    parts = n.split(".")
    if "." not in n or parts[-1] in LOCAL_SUFFIXES or (len(parts) == 2 and parts[0] == parts[1]):
        return 0.0              # a single label + the local DNS suffix: Windows/browser probes of random names
    label = reg_domain(name).split(".")[0]
    if len(label) < 8:
        return 0.0
    ent = label_entropy(label) / 4.2
    vowels = sum(c in "aeiou" for c in label) / len(label)
    digits = sum(c.isdigit() for c in label) / len(label)
    consonant_run = max((len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxz]+", label)), default=0)
    score = 0.4 * min(ent, 1) + 0.25 * (vowels < 0.25) + 0.15 * (digits > 0.15) + 0.2 * (consonant_run >= 5)
    return round(min(score, 1.0), 2)


class Analyzer:
    def __init__(self, cap: Capture, local_nets: list[str] | None = None, live: dict | None = None):
        """live: {"processes": {pid: dict}, "tree": set of pids, "roots": set} in live mode."""
        self.cap = cap
        self.live = live or {}
        self.procs: dict[int, dict] = self.live.get("processes", {})
        self.events: list[Event] = []
        self.artifacts: list[Artifact] = []
        self.local_nets = [ipaddress.ip_network(n) for n in (local_nets or [])]
        self.resolved: set[str] = set()               # IPs that some DNS answer gave out
        self.names_by_actor: dict[str, set[str]] = defaultdict(set)

    # --- who is who -------------------------------------------------------------------------
    def actor(self, flow: Flow) -> str:
        if flow.process is not None:
            return proc_label(flow.process.name, flow.process.pid)
        return flow.client[0]

    def proc_fields(self, pid: int | None, name: str | None = None) -> dict:
        p = self.procs.get(pid) if pid is not None else None
        if p and name and (p.get("name") or "").lower() != name.lower():
            # Windows gave the pid to another process later: use the one that made this connection
            p = next((h for h in reversed(self.live.get("history") or [])
                      if h["pid"] == pid and (h.get("name") or "").lower() == name.lower()), p)
        if not p:
            return {}
        parent = self.procs.get(p.get("ppid"), {})
        return {"pid": pid, "process": (p.get("name") or "").lower(), "process_path": p.get("path", ""),
                "cmdline": p.get("cmdline", ""), "parent": (parent.get("name") or "").lower(),
                "parent_path": parent.get("path", ""),
                "in_tree": pid in self.live.get("tree", set()) or (p is not self.procs.get(pid) and bool(p.get("in_tree"))),
                "is_root": pid in self.live.get("roots", set()),
                "parent_in_tree": p.get("ppid") in self.live.get("tree", set()),
                "copy_of_sample": p.get("copy_of_sample", False), "link": p.get("link", ""),
                "same_image_as_parent": bool(p.get("path")) and (p.get("path") or "").lower() == (parent.get("path") or "").lower()}

    def is_local(self, ip: str) -> bool:
        if self.local_nets:
            return any(ipaddress.ip_address(ip) in n for n in self.local_nets)
        return not is_public(ip)

    # --- main -------------------------------------------------------------------------------
    def run(self) -> list[Event]:
        for rec in self.cap.dns:
            self._dns(rec)
        for flow in self.cap.order:
            if not self.is_local(flow.client[0]) or flow.server[1] in (53, 5353, 137, 138, 1900, 67, 68, 123, 5355):
                continue
            if flow.proto == "tcp":
                self._tcp(flow)
            else:
                self._udp(flow)
        self._ftp_names()
        if self.live:
            self._dns_owners()
            self._processes()
            self._runpe_and_copies()
            self._evasion()
        self._beacons()
        self._failed_bursts()
        self._fanout()
        self.events.sort(key=lambda e: e.time)
        return self.events

    def emit(self, type_, flow, summary, dest="", time=None, data=None, **fields):
        actor = self.actor(flow) if flow else fields.pop("actor", "")
        if flow is not None and flow.process is not None:
            for k, v in self.proc_fields(flow.process.pid, flow.process.name).items():
                fields.setdefault(k, v)
        ev = Event(type_, time if time is not None else (flow.start if flow else 0.0), actor, summary, fields, flow,
                   dest, data or {})
        self.events.append(ev)
        return ev

    # --- DNS --------------------------------------------------------------------------------
    def _dns(self, rec):
        ips = [a for a in rec.answers if not a.startswith(("CNAME", "TXT"))]
        self.resolved.update(ips)
        name = rec.name
        labels = name.split(".")
        ev = Event("dns", rec.time, rec.client, f"DNS {rec.qtype} {name} -> {', '.join(rec.answers[:4]) or 'rcode ' + str(rec.rcode)}",
                   {"name": name, "domain": reg_domain(name), "tld": labels[-1] if labels else "", "qtype": rec.qtype,
                    "answers": rec.answers, "rcode": rec.rcode, "nxdomain": rec.rcode == 3,
                    "dga": dga_score(name), "labels": len(labels),
                    "longest_label": max((len(x) for x in labels), default=0),
                    "txt": " ".join(a[4:] for a in rec.answers if a.startswith("TXT"))}, None, name)
        if self.local_nets and not any(ipaddress.ip_address(rec.client) in n for n in self.local_nets):
            return
        self.names_by_actor[rec.client].add(name)
        self.events.append(ev)

    def _dns_owners(self):
        """Live: the DNS client service asks the names; the owner is the process that connects to the answer."""
        first: dict[str, Flow] = {}
        for f in self.cap.order:
            if f.process is not None and f.server[1] != 53:
                first.setdefault(f.server[0], f)
        for ev in self.events:
            if ev.type != "dns" or ev.fields.get("doh"):
                continue
            asker = self._dns_asker(ev.fields["name"], ev.time)
            if asker is not None and (self.procs.get(asker, {}).get("name") or "").lower() != "svchost.exe":
                # the DNS client events name the program that asked: direct evidence, preferred
                ev.actor = proc_label(self.procs.get(asker, {}).get("name", ""), asker)
                for k, v in self.proc_fields(asker).items():
                    ev.fields.setdefault(k, v)
                continue
            owner = next((first[a] for a in ev.fields["answers"] if a in first), None)
            if owner is not None:
                ev.actor = self.actor(owner)
                for k, v in self.proc_fields(owner.process.pid, owner.process.name).items():
                    ev.fields.setdefault(k, v)
                continue
            # the DNS client ETW events say which program asked the name (even when no connection followed)
            pid = self._dns_asker(ev.fields["name"], ev.time)
            if pid is not None:
                ev.actor = proc_label(self.procs.get(pid, {}).get("name", ""), pid)
                for k, v in self.proc_fields(pid).items():
                    ev.fields.setdefault(k, v)
            else:
                ev.actor = "DNS (no connection followed)"

    def _dns_asker(self, name: str, t: float) -> int | None:
        best = None
        for when, pid, q in self.live.get("dns_queries", []):
            if q == name and abs(when - t) < 10:
                p = self.procs.get(pid, {})
                if (p.get("name") or "").lower() == "svchost.exe" and best is not None:
                    continue
                best = pid
                if when >= t - 1:
                    break
        return best

    def _processes(self):
        """Live: process creations, threads created from other processes, memory findings."""
        tree = self.live.get("tree", set())
        roots = sorted(self.live.get("roots", set()))
        for t in self.live.get("tasks") or []:
            # a task registered while the sample ran (by schtasks or straight through the Task Scheduler API)
            pid = t.get("by_pid") if t.get("by_pid") in self.procs else self._task_creator(t, tree, roots)
            if pid in self.procs and (self.procs[pid].get("name") or "").lower() == "schtasks.exe" \
                    and self.procs[pid].get("ppid") in tree:
                pid = self.procs[pid]["ppid"]        # schtasks only carries out what its parent asked for
            label = proc_label(self.procs.get(pid, {}).get("name", ""), pid) if pid is not None else ""
            self.emit("task", None, f"Scheduled task {t['name']}: {t['command']} {t.get('arguments', '')}".rstrip()
                      + f" ({', '.join(t.get('triggers') or []) or 'no trigger'})", "", time=t.get("time", 0),
                      actor=label, task=t["name"], task_command=t["command"], triggers=t.get("triggers") or [],
                      via_api=t.get("by_pid") is None, **self.proc_fields(pid))
        for pid, p in self.procs.items():
            label = proc_label(p.get("name", ""), pid)
            fields = self.proc_fields(pid)
            if p.get("start") and (pid in tree or p.get("injected_by")):
                parent = self.procs.get(p.get("ppid"), {})
                plabel = proc_label(parent.get("name", "?"), p.get("ppid"))
                # what a process starts is charged to the parent when the parent belongs to the sample
                owner = plabel if p.get("ppid") in tree else label
                self.emit("process", None, f"{plabel} started {label}: {p.get('cmdline', '')[:300]}", "",
                          time=p["start"], actor=owner, child=label, **fields)
            for t, creator, tid, start in p.get("remote_threads", []):
                cp = self.procs.get(creator, {})
                clabel = proc_label(cp.get("name", "?"), creator)
                self.emit("inject", None, f"{clabel} created thread {tid} in {label} at 0x{start:x}", "",
                          time=t, actor=label, kind="remote_thread", injector=clabel,
                          injector_in_tree=creator in tree, target=label, **fields)
                self.emit("inject", None, f"{clabel} created a thread in {label} (injection)", "", time=t,
                          actor=clabel, kind="remote_thread_creator", injector=clabel, target=label,
                          **self.proc_fields(creator))
            injectors = list(p.get("injected_by", []))
            parent = self.procs.get(p.get("ppid"), {})
            hollowed = any(fd["kind"] in ("hollowing", "image_mismatch", "image_modified")
                           for fd in p.get("findings", []))
            if hollowed and not injectors and p.get("start") and p.get("ppid") in tree:
                # the image of a process is replaced by whoever created it suspended: its parent
                injectors = [p["ppid"]]
                p["injected_by"] = injectors             # the report shows it too
            self_copy = bool(parent.get("path")) and (parent.get("path") or "").lower() == (p.get("path") or "").lower()
            root_paths = {(self.procs.get(r, {}).get("path") or "").lower() for r in self.live.get("roots", set())}
            # code found in the sample's own process (not put there by another one): unpacking, not injection
            own_image = not injectors and not p.get("remote_threads") and \
                (pid in self.live.get("roots", set()) or (p.get("path") or "").lower() in root_paths - {""}
                 or bool(p.get("copy_of_sample")))
            for fd in p.get("findings", []):
                if fd["kind"] == "unbacked_exec" and pid not in tree:
                    continue
                an = fd.get("analysis") or {}
                extra = f" - {an.get('machine', '')} {an.get('type', '')}{' .NET' if an.get('dotnet') else ''}" \
                    if an.get("machine") else ""
                if an.get("pdb"):
                    extra += f", PDB {an['pdb']}"
                if an.get("packer_traits"):
                    extra += f", packed ({', '.join(an['packer_traits'])})"
                if an.get("embedded"):
                    extra += f", carries {', '.join(an['embedded'])}"
                how = ""
                if fd["kind"] in ("hollowing", "image_mismatch", "image_modified") and injectors:
                    plabel = proc_label(self.procs.get(injectors[0], {}).get("name", "?"), injectors[0])
                    how = (f" (a copy of its own program started suspended by {plabel} and replaced in memory)"
                           if self_copy and injectors[0] == p.get("ppid") else f" (by {plabel})")
                detail = fd["detail"]
                if own_image and fd["kind"] in ("unbacked_thread", "pe_in_memory"):
                    detail = detail.replace("(injected code)", "(the sample's own unpacked code)")
                self.emit("memory", None, f"{label}: {detail}{how}{extra}", "", time=fd.get("time", 0),
                          actor=label, kind=fd["kind"], severity=fd["severity"], dump=fd.get("dump", ""),
                          sha256=fd.get("sha256", ""), filename=("memory dump " + ntpath.basename(fd["dump"])) if fd.get("dump") else "",
                          config_family=(fd.get("config") or {}).get("family", ""),
                          config=(fd.get("config") or {}).get("summary", ""),
                          self_copy=self_copy and fd["kind"] == "hollowing",
                          pdb=an.get("pdb", ""), packer_traits=an.get("packer_traits") or [],
                          embedded=an.get("embedded") or [],
                          own_image=own_image and fd["kind"] not in ("hollowing", "image_mismatch", "image_modified"),
                          antivm_products=sorted({x[0] for x in fd.get("antivm_strings") or []
                                                  if x[0] != "debugger checks"}),
                          antivm_text=" | ".join(f"{x[0]}: {x[1]}" for x in (fd.get("antivm_strings") or [])[:30]),
                          injected_by=[proc_label(self.procs.get(c, {}).get("name", "?"), c)
                                       for c in injectors], **fields)

    def _evasion(self):
        """Anti-VM / anti-sandbox checks of the sample: the keys, files and WMI classes it looked at (ETW), the
        strings of such checks in the sample file, and whether it then stopped without any network activity."""
        from . import antivm
        tree = self.live.get("tree", set())
        roots = sorted(self.live.get("roots", set()))
        probes = self.live.get("probes") or []
        exposure = self.live.get("vm_exposure") or []
        present = {x["value"].lower() for x in exposure}
        hw = [x for x in exposure if x["check"] in ("hardware string", "MAC address")]
        checks, seen_vm = [], []
        for pr in probes:
            pid = pr.get("pid")
            label = proc_label(pr.get("process", "?"), pid)
            fields = self.proc_fields(pid)
            if pr["kind"] == "wmi":
                ns, _, query = pr["target"].partition(": ")
                pr = dict(pr)
                pr["product"], pr["what"] = antivm.wmi(query) or ("other", "")
                self.emit("wmi", None, f"{label} WMI query ({ns}): {query}" + (f"  [x{pr['count']}]" if pr["count"] > 1 else ""),
                          "", time=pr["time"], actor=label, namespace=ns, query=query, purpose=pr["product"],
                          wmi_class=pr["what"], count=pr["count"], **fields)
                if pr["product"] in ("hardware profiling", "VM vendor names"):
                    checks.append(pr)
                    if hw and pr["product"] == "VM vendor names" or (hw and re.search(
                            r"win32_(computersystem|bios|baseboard|diskdrive|videocontroller|networkadapter)", query, re.I)):
                        seen_vm.append(f"WMI {pr['what']} (this VM shows: {', '.join(x['value'] for x in hw[:3])})")
                continue
            found = pr.get("found")
            if found is None and pr["kind"] == "file":
                found = pr["target"].lower() in present or any(pr["target"].lower().endswith(v.split(":", 1)[-1])
                                                                for v in present if v[1:3] == ":\\")
            state = {True: "present on this VM", False: "not found on this VM", None: ""}[found] \
                if pr["product"] != "generic" else ""
            self.emit("probe", None, f"{label} checked {pr['kind']} {pr['target']} ({pr['product']}: {pr['what']})"
                      + (f" - {state}" if state else ""), "", time=pr["time"], actor=label, kind=pr["kind"],
                      target=pr["target"], product=pr["product"], check=pr["what"], found=found,
                      generic=pr["product"] == "generic", count=pr["count"], **fields)
            checks.append(pr)
            if found and pr["product"] != "generic":
                seen_vm.append(f"{pr['kind']} {pr['target']}")
        sample_strings = []
        for smp in self.live.get("samples") or []:
            st = [x for x in smp.get("antivm_strings") or []]
            if st and smp.get("pid") in self.procs:
                label = proc_label(self.procs[smp["pid"]].get("name", ""), smp["pid"])
                prods = sorted({x[0] for x in st if x[0] != "debugger checks"})
                sample_strings += st
                self.emit("static", None, f"{label}: anti-VM / anti-analysis strings in the sample file: "
                          + ", ".join(f"{a}: {b}" for a, b in st[:12]), "", time=smp.get("time", 0), actor=label,
                          antivm_products=prods, antivm_text=" | ".join(f"{a}: {b}" for a, b in st[:30]),
                          **self.proc_fields(smp["pid"]))
        if not roots:
            return
        tp = [self.procs[p] for p in tree if p in self.procs]
        net = any(f.process is not None and f.process.pid in tree and f.server[1] not in (53, 5353)
                  for f in self.cap.order)
        quiet = bool(tp) and all(p.get("end") for p in tp) and not net
        real = [c for c in checks if antivm.is_antivm(c["product"])]
        generic = [c for c in checks if c["product"] == "generic"]
        n = len(real) + (len(generic) if len(generic) >= 2 or real else 0)
        if not n and not quiet:
            return
        root = roots[0]
        label = proc_label(self.procs.get(root, {}).get("name", ""), root)
        end = max((p.get("end") or 0) for p in tp) if tp else 0
        products = sorted({c["product"] for c in real if c["product"] in antivm.SEVERE or c["product"] == "analysis tools"}
                          | {x[0] for x in sample_strings if x[0] in antivm.SEVERE})
        self.emit("evasion", None, f"{label}: {n} anti-VM / anti-sandbox check(s) seen"
                  + (f" ({', '.join(products)})" if products else "")
                  + ("; then the sample stopped without any network activity" if quiet else ""), "",
                  time=end or (checks[-1]["time"] if checks else 0), actor=label, vm_checks=n, products=products,
                  quiet_exit=quiet, seen_vm=seen_vm, exposure=[f"{x['check']}: {x['value']}" for x in exposure],
                  **self.proc_fields(root))

    def _implant_keys(self) -> list[str]:
        """Traffic keys from the implant configurations read in memory (XWorm...)."""
        keys = []
        for p in self.procs.values():
            for fd in p.get("findings", []):
                k = ((fd.get("config") or {}).get("config") or {}).get("key")
                if k and k not in keys:
                    keys.append(k)
        return keys

    def _xworm(self, f, up: bytes, down: bytes):
        res = xworm.decrypt_stream(up, down, self._implant_keys())
        if not res:
            return
        f.info["decrypted"] = f"XWorm (key {res['key']})"
        sep, seen = res["separator"], {}
        for direction, msgs in (("out", res["up"]), ("in", res["down"])):
            for m in msgs:
                cmd = xworm.command(m, sep)
                seen.setdefault((direction, cmd), [m, 0])[1] += 1
        for (direction, cmd), (m, n) in list(seen.items())[:30]:
            text = m.decode("utf-8", "replace").replace(sep, " | ") if sep else m.decode("utf-8", "replace")
            self._decoded(f, "XWorm C2", (text + (f"   [x{n}]" if n > 1 else "")).encode(),
                          how=f"AES-ECB, key {res['key']}", direction=direction)
            self.events[-1].fields.update(c2_family="XWorm", c2_command=cmd, c2_key=res["key"], c2_separator=sep,
                                          c2_count=n)

    def _runpe_and_copies(self):
        """Hollowing retried (children of the same program that die at once next to the one that was hollowed),
        and the copies of the sample on disk, charged once to the process that installed them."""
        tree = self.live.get("tree", set())
        roots = sorted(self.live.get("roots", set()))
        kids: dict[int, list] = defaultdict(list)
        for pid, p in self.procs.items():
            if pid in tree and p.get("start"):
                kids[p.get("ppid")].append((p["start"], pid, p))
        for ppid, ch in kids.items():
            parent = self.procs.get(ppid, {})
            same = sorted(c for c in ch if (c[2].get("path") or "").lower() == (parent.get("path") or "").lower()
                          or not c[2].get("path"))
            hollow = [c for c in same if any(fd["kind"] in ("hollowing", "image_mismatch", "image_modified")
                                             for fd in c[2].get("findings", []))]
            failed = [c for c in same if c[2].get("exit_code") in (0xFFFFFFFF, -1) and c[2].get("end")
                      and c[2]["end"] - c[0] <= 3 and not c[2].get("findings")]
            if not hollow or not failed:
                continue
            near = [f for f in failed if any(abs(h[0] - f[0]) <= 10 for h in hollow)]
            if not near:
                continue
            plabel = proc_label(parent.get("name", "?"), ppid)
            for f in near:
                f[2]["link"] = (f[2].get("link") or "") + ("; " if f[2].get("link") else "") + \
                    "failed hollowing attempt (killed right after creation)"
            names = ", ".join(proc_label(f[2].get("name", "?"), f[1]) for f in near)
            hl = proc_label(hollow[0][2].get("name", "?"), hollow[0][1])
            self.emit("inject", None, f"{plabel} retried hollowing: {names} killed right after creation (exit "
                                      f"0xFFFFFFFF), then {hl} hollowed", "", time=near[0][0], actor=plabel,
                      kind="hollowing_retry", attempts=len(near) + 1, target=hl, **self.proc_fields(ppid))
        # copies of the sample
        copies: dict[str, list] = defaultdict(list)
        for pid, p in self.procs.items():
            if pid in tree and p.get("copy_of_sample") and p.get("path"):
                copies[p["path"].lower()].append((p.get("start") or 0, pid, p))
        tasks = self.live.get("tasks") or []
        for path, runs in copies.items():
            runs.sort()
            installer = None
            for t in tasks:
                cmd = os.path.expandvars((t.get("command") or "").strip('"')).lower() if os.name == "nt" else \
                    (t.get("command") or "").strip('"').lower()
                if cmd == path:
                    installer = self._task_creator(t, tree, roots) if t.get("by_pid") not in self.procs else t["by_pid"]
                    if installer in self.procs and (self.procs[installer].get("name") or "").lower() == "schtasks.exe":
                        installer = self.procs[installer].get("ppid")
            if installer is None:
                installer = roots[0] if roots else runs[0][1]
            ilabel = proc_label(self.procs.get(installer, {}).get("name", "?"), installer)
            p = runs[0][2]
            self.emit("copy", None, f"{ilabel} copied the sample to {p['path']} (started {len(runs)} time(s))", "",
                      time=runs[0][0], actor=ilabel, copy_path=p["path"], runs=len(runs),
                      sha256=p.get("sha256", ""), filename=p["path"], **self.proc_fields(installer))

    def _task_creator(self, t: dict, tree: set, roots: list):
        """Who registered a task seen only as a new task file: the schtasks of the tree that named it, else the
        sample."""
        name = (t.get("name") or "").lower()
        for pid, p in sorted(self.procs.items()):
            cmd = (p.get("cmdline") or "").lower()
            if pid in tree and (p.get("name") or "").lower() == "schtasks.exe" and "/create" in cmd \
                    and name and name in cmd:
                return pid
        return roots[0] if roots else None

    # --- TCP --------------------------------------------------------------------------------
    def _tcp(self, f: Flow):
        up, down = f.up.data, f.down.data
        dst_ip, port = f.server
        base = {"ip": dst_ip, "port": port, "host": f.hostname, "public": is_public(dst_ip),
                "resolved": dst_ip in self.resolved, "bytes_up": f.bytes_up, "bytes_down": f.bytes_down,
                "duration": round(f.end - f.start, 1), "established": bool(up or down) or not f.rst_seen}
        if not up and not down:
            if f.syn_seen and f.packets <= 6:
                self.emit("conn_failed", f, f"TCP connect to {f.label} failed", f.hostname or dst_ip,
                          **base, protocol="")
            return
        if f.bytes_up + f.bytes_down <= 8 and not f.syn_seen:
            return                                    # keep-alive bytes of a connection opened before the capture
        if not f.syn_seen and (tls.is_record(up) or tls.is_record(down)):
            f.protocol = "tls"                        # TLS already running when the capture started
            f.info["midstream"] = True
            self.emit("conn", f, f"TLS (already open) {f.label} ({f.bytes_up} B up, {f.bytes_down} B down)",
                      f.hostname or dst_ip, **base, protocol="tls", sni="", http_host="", midstream=True)
            return
        if http.looks_like_request(up):
            f.protocol = "http"
            self._http(f, base)
        elif tls.is_tls(up):
            f.protocol = "tls"
            self._tls(f, base)
        elif mail_ftp.is_ftp(down):
            f.protocol = "ftp"
            self._ftp(f, base)
        elif mail_ftp.is_smtp(down, up):
            f.protocol = "smtp"
            self._smtp(f, base)
        elif port == 20 or (port > 1024 and dst_ip in self._ftp_servers() and bool(down) != bool(up)):
            f.protocol = "data"
            self._data(f, base)
            return
        else:
            f.protocol = "unknown"
            prof = raw.profile(f)
            if prof["framing"] == "ascii-length-nul":
                prof["repeated_blocks"] = xworm.repeated_blocks(xworm.frames(up) + xworm.frames(down))
            f.info.update(prof)
            self.emit("raw", f, f"TCP {f.label}: {f.bytes_up} B up / {f.bytes_down} B down, "
                                f"entropy {prof['entropy_up']}/{prof['entropy_down']}"
                                + (f", framing {prof['framing']}" if prof["framing"] else "")
                                + (f", delimiters {' '.join(prof['delimiters'])}" if prof["delimiters"] else "")
                                + (f", fields: {' | '.join(prof['fields'][:12])}" if prof["fields"] else ""),
                      f.hostname or dst_ip, **base, **prof, text=" | ".join(prof["fields"]))
            for blob in decode.find_b64_blobs(up, 10):
                self._decoded(f, "raw stream", blob)
            if prof["framing"] == "ascii-length-nul":
                self._xworm(f, up, down)
        self.emit("conn", f, f"{f.protocol.upper()} {f.label} ({f.bytes_up} B up, {f.bytes_down} B down)",
                  f.hostname or f.info.get("sni") or f.info.get("host") or dst_ip, **base,
                  protocol=f.protocol, sni=f.info.get("sni", ""), http_host=f.info.get("host", ""))

    def _ftp_servers(self) -> set[str]:
        """Servers with an FTP control session: their one-way connections are FTP data channels."""
        if not hasattr(self, "_ftp_ips"):
            self._ftp_ips = {g.server[0] for g in self.cap.order if g.proto == "tcp" and g.server[1] == 21}
        return self._ftp_ips

    def _data(self, f, base):
        """FTP passive data channels and other unframed transfers: kept as artifacts."""
        if f.down.data:
            self.artifacts.append(Artifact("download", f"tcp-{f.server[1]}-{f.id}", f.down.data[:decode_limit()],
                                           f.label, f.start, self.actor(f)))
        if f.up.data:
            self.artifacts.append(Artifact("upload", f"tcp-{f.server[1]}-{f.id}", f.up.data[:decode_limit()],
                                           f.label, f.start, self.actor(f)))
            self.emit("upload", f, f"Raw data upload to {f.label} ({f.bytes_up} B): {decode.preview(f.up.data, 80)}",
                      f.hostname or f.server[0], **base, channel="raw", content_type=self.artifacts[-1].type,
                      text=decode.preview(f.up.data, 2000))

    def _http(self, f, base):
        for ex in http.parse(f.up.data, f.down.data):
            when = f.time_at(ex.request.offset)
            host = (ex.host or f.server[0]).split(":")[0].lower()
            f.info.setdefault("host", host)
            u = urllib.parse.urlsplit(ex.url)
            req, resp = ex.request, ex.response
            body = resp.body if resp else b""
            fname = ""
            if resp:
                cd = resp.h("content-disposition")
                m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)', cd, re.I)
                if m:
                    fname = urllib.parse.unquote(m.group(1))
            if not fname:
                fname = urllib.parse.unquote(u.path.rsplit("/", 1)[-1])
            ext = fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
            kind = decode.pe_kind(body) or decode.magic(body) or decode.text_type(body)
            fields = dict(base, method=ex.method, http_host=host, host_is_ip=is_ip(host), uri=ex.uri, path=u.path,
                          query=u.query, url=ex.url, ua=req.h("user-agent"), referer=req.h("referer"),
                          status=ex.status, ctype=resp.h("content-type") if resp else "",
                          req_ctype=req.h("content-type"), req_len=req.body_len,
                          resp_len=resp.body_len if resp else 0, resp_type=kind, filename=fname, ext=ext,
                          headers=list(req.headers), header_count=len(req.headers),
                          custom_headers=[f"{k}: {v[:200]}" for k, v in req.headers.items() if k not in STD_HEADERS
                                          and not k.startswith(("sec-", "proxy-"))][:20],
                          has_accept=bool(req.h("accept")), cookie=req.h("cookie"),
                          form_names=[p["name"] for p in req.multipart],
                          form_files=[p["filename"] for p in req.multipart if p["filename"]],
                          req_body=decode.preview(req.body, 400) if req.body else "")
            # what the client sent: form fields, url-encoded bodies and query values, decoded when encoded
            decoded = []
            values = [(p["name"] or p["filename"], p["value"]) for p in req.multipart]
            if not req.multipart and req.body and re.match(rb"^[\w.\-\[\]%]+=", req.body[:200]) \
                    and decode.printable_ratio(req.body[:512]) > 0.95:
                values += [(k, v.encode("latin-1")) for k, v in
                           urllib.parse.parse_qsl(req.body.decode("latin-1"), keep_blank_values=True)]
            elif req.body and not req.multipart:
                values.append(("body", req.body))
            values += [(k, v.encode("latin-1")) for k, v in urllib.parse.parse_qsl(u.query)]
            for name, value in values:
                d = decode.decode_value(value[:1 << 20])
                if d:
                    decoded.append((name, d[0], d[1]))
                    self._decoded(f, f"{ex.method} {u.path} [{name}]", d[1], d[0], when)
            # what the server answered: C2 configs and tasks often come back base64-encoded
            fields["resp_decoded"] = ""
            if body and not kind and len(body) < 1 << 20:
                d = decode.decode_value(body)
                if d:
                    fields["resp_decoded"] = decode.preview(d[1], 4000)
                    self._decoded(f, f"response to {ex.method} {u.path}", d[1], d[0], when, "in")
            fields["resp_text"] = decode.preview(body, 2000) if body and decode.is_text(body[:2000]) else ""
            fields["body_b64_random"] = _b64_random(req.body)
            fields["body_ec_key"] = _ec_pubkey(req.body)
            fields["resp_ec_key"] = bool(body) and _ec_pubkey(body)
            fields["decoded"] = [decode.preview(d[2], 300) for d in decoded]
            fields["decoded_names"] = [d[0] for d in decoded]
            fields["decoded_text"] = " ".join(decode.preview(d[2], 4000) for d in decoded)
            fields["body_text"] = decode.preview(req.body, 4000) if req.body else ""
            for p in req.multipart:
                if p["filename"] or len(p["value"]) > 1024:
                    self.artifacts.append(Artifact("upload", p["filename"] or p["name"], p["value"],
                                                   ex.url, f.start, self.actor(f)))
            summary = f"{ex.method} {ex.url}" + (f" -> {ex.status}" if ex.status else "") + (
                f" [{kind} {len(body)} B]" if kind else "")
            ws = "websocket" in req.h("upgrade").lower() and ex.status == 101
            fields["websocket"] = "websocket" in req.h("upgrade").lower()
            self.emit("http", f, summary, host, time=when, data={"request": req.start, "decoded": decoded}, **fields)
            if ws:
                self._websocket(f, fields, host, when, f.up.data[req.end:], f.down.data[resp.end:])
            if u.path.endswith(("/dns-query", "/resolve")):
                self._doh(f, req, u, host, when)
            if body and ex.status in (200, 206) and (kind in ("pe", "exe", "dll", "zip", "rar", "7z", "gzip", "cab",
                                                              "ole", "pdf", "rtf", "lnk", "chm", "elf", "powershell",
                                                              "script", "batch")
                                                     or ext in ("exe", "dll", "zip", "rar", "7z", "msi", "js", "vbs",
                                                                "ps1", "bat", "cmd", "hta", "lnk", "iso", "img", "jar")):
                art = Artifact("download", fname or "download", body, ex.url, f.start, self.actor(f))
                self.artifacts.append(art)
                self.emit("download", f, f"Download {fname or u.path} from {host}: {art.type}, {len(body)} B",
                          host, time=when, **dict(fields, file_type=art.type, size=len(body), sha256=art.sha256,
                                       pe_strings=" ".join(decode.strings(body, 8, 300)) if art.type in ("exe", "dll") else ""))
            if ex.method in ("POST", "PUT") and req.body_len:
                text = fields["decoded_text"] + " " + fields["body_text"] + " " + " ".join(fields["form_files"])
                self.emit("upload", f, f"{ex.method} {req.body_len} B to {ex.url}"
                          + (f" (fields: {', '.join(fields['form_names'][:8])})" if fields["form_names"] else ""),
                          host, time=when, **dict(fields, channel="http", text=text, content_type=decode.magic(req.body)))

    def _websocket(self, f, fields, host, when, up, down):
        sent, recv = http.ws_frames(up), http.ws_frames(down)
        data = b"".join(sent)
        text = " | ".join(decode.preview(x, 300) for x in sent[:20] if x)
        self.emit("websocket", f, f"WebSocket {fields['url']}: {len(sent)} frames sent ({len(data)} B), "
                                  f"{len(recv)} received: {decode.preview(data, 120)}", host, time=when,
                  **dict(fields, frames_up=len(sent), frames_down=len(recv), text=text,
                         entropy_up=round(decode.entropy(data[:65536]), 2)))
        for blob in decode.find_b64_blobs(data, 10):
            self._decoded(f, "WebSocket", blob, when=when)

    def _doh(self, f, req, u, host, when):
        """DNS over HTTPS: the name asked is a DNS lookup the system resolver never saw."""
        import base64 as b64
        wire = req.body if req.body else b""
        qs = urllib.parse.parse_qs(u.query)
        if not wire and "dns" in qs:
            v = qs["dns"][0]
            try:
                wire = b64.urlsafe_b64decode(v + "=" * (-len(v) % 4))
            except Exception:
                wire = b""
        name = (qs.get("name") or [""])[0].lower().rstrip(".")
        if wire and not name:
            try:
                import dpkt
                name = dpkt.dns.DNS(wire).qd[0].name.lower()
            except Exception:
                name = ""
        if not name:
            return
        labels = name.split(".")
        self.emit("dns", f, f"DNS over HTTPS ({host}) {name}", name, time=when,
                  name=name, domain=reg_domain(name), tld=labels[-1], qtype="A", answers=[], rcode=0,
                  nxdomain=False, dga=dga_score(name), labels=len(labels),
                  longest_label=max(len(x) for x in labels), txt="", doh=True, doh_server=host)

    def _tls(self, f, base):
        if f.info.get("inner_up") and not f.info.get("inside_tls"):
            self._inner(f)
        ch = tls.client_hello(f.up.data) or {}
        sh = tls.server_hello(f.down.data) or {}
        f.info.update({"sni": ch.get("sni", ""), "ja3": ch.get("ja3", ""), "ja4": ch.get("ja4", ""),
                       "ja3s": sh.get("ja3s", "")})
        cert = sh.get("cert_names", {}) if not self.live else {}   # live: the certificate is NetLens's own
        self.emit("tls", f, f"TLS {ch.get('sni') or f.server[0]} ja3={ch.get('ja3', '')[:12]} ja4={ch.get('ja4', '')}",
                  ch.get("sni") or f.hostname or f.server[0],
                  **dict(base, sni=ch.get("sni", ""), sni_is_ip=is_ip(ch.get("sni", "")) if ch.get("sni") else False,
                         no_sni=not ch.get("sni"), ja3=ch.get("ja3", ""), ja4=ch.get("ja4", ""),
                         ja3s=sh.get("ja3s", ""), alpn=ch.get("alpn", []), cert_subject=cert.get("subject", ""),
                         cert_issuer=cert.get("issuer", ""), self_signed=cert.get("self_signed", False),
                         sni_domain=reg_domain(ch.get("sni", "")) if ch.get("sni") else ""))

    def _inner(self, f: Flow):
        """Live: the fake TLS server saw the traffic in clear; analyse it like a plain connection."""
        g = Flow(f.id, "tcp", f.client, f.server, f.start, f.end)
        g.up.add(0, f.info["inner_up"])
        g.down.add(0, f.info.get("inner_down", b""))
        g.events = [(t, n) for t, n in f.events]
        g.syn_seen = True
        g.hostname = f.hostname or f.info.get("sni", "")
        g.process = f.process
        g.info["inside_tls"] = True
        n0 = len(self.events)
        self._tcp(g)
        for ev in self.events[n0:]:
            ev.fields["inside_tls"] = True
            if ev.fields.get("url", "").startswith("http://"):
                ev.fields["url"] = "https://" + ev.fields["url"][7:]
            ev.summary = ev.summary.replace("http://", "https://") + "  [TLS decrypted]"
            if ev.type == "conn":
                ev.type = "conn_inner"

    def _ftp(self, f, base):
        info = mail_ftp.ftp(f.up.data)
        f.info.update(info)
        self.emit("ftp", f, f"FTP {f.label} user={info['user']!r} files={[n for _, n in info['files']]}",
                  f.hostname or f.server[0], **dict(base, user=info["user"], password=info["password"],
                                                   commands=info["commands"],
                                                   uploads=[n for d, n in info["files"] if d == "upload"],
                                                   downloads=[n for d, n in info["files"] if d == "download"]))

    def _smtp(self, f, base):
        info = mail_ftp.smtp(f.up.data)
        f.info.update({k: v for k, v in info.items() if k != "body"})
        text = decode.preview(info["body"], 4000)
        for blob in decode.find_b64_blobs(info["body"], 10):
            self._decoded(f, "SMTP body", blob)
            text += " " + decode.preview(blob, 2000)
        self.emit("smtp", f, f"SMTP {f.label} from={info['from']} to={info['to']} subject={info['subject']!r}"
                  + (" (STARTTLS)" if info["starttls"] else ""), f.hostname or f.server[0],
                  **dict(base, user=info["user"], password=info["password"], mail_from=info["from"], rcpt=info["to"],
                         subject=info["subject"], attachments=info["attachments"], starttls=info["starttls"],
                         text=text))

    def _ftp_names(self):
        """FTP data channels carry no name: give them the STOR/RETR names of the control session, in order."""
        for ev in [e for e in self.events if e.type == "ftp"]:
            ip = ev.fields["ip"]
            for direction, names in (("upload", ev.fields["uploads"]), ("download", ev.fields["downloads"])):
                arts = sorted((a for a in self.artifacts if a.kind == direction and a.source.endswith(")")
                               and f"({ip}:" in a.source or (a.kind == direction and a.source.startswith(ip + ":"))),
                              key=lambda a: a.time)
                for art, name in zip(arts, names):
                    art.name = name
                ups = sorted((e for e in self.events if e.type == "upload" and e.fields.get("channel") == "raw"
                              and e.fields.get("ip") == ip), key=lambda e: e.time)
                if direction == "upload":
                    for e, name in zip(ups, names):
                        e.fields["filename"] = name
                        e.summary = f"FTP upload {name} to {e.dest} ({e.fields['bytes_up']} B): " \
                                    f"{decode.preview(e.flow.up.data, 80)}"

    def _udp(self, f: Flow):
        up = b"".join(d for _, c, d in f.datagrams if c)
        if not up:
            return
        self.emit("udp", f, f"UDP {f.label}: {len(f.datagrams)} datagrams, {f.bytes_up} B up",
                  f.hostname or f.server[0], ip=f.server[0], port=f.server[1], public=is_public(f.server[0]),
                  resolved=f.server[0] in self.resolved, bytes_up=f.bytes_up, bytes_down=f.bytes_down,
                  datagrams=len(f.datagrams), first_up=decode.preview(up, 48))

    def _decoded(self, f, where, data, how="base64", when=None, direction="out"):
        when = when if when is not None else f.start
        self.artifacts.append(Artifact("decoded", where, data, f.label, when, self.actor(f)))
        self.emit("decoded", f, f"Decoded {how} in {where}: {decode.preview(data, 120)}", f.hostname or f.server[0],
                  time=when, where=where, direction=direction, encoding=how, text=decode.preview(data, 4000), size=len(data),
                  file_type=decode.magic(data), ip=f.server[0], port=f.server[1], host=f.hostname)

    # --- behaviour over time -----------------------------------------------------------------
    def _beacons(self):
        """Repeated connections (or requests) to the same destination at a regular interval."""
        groups = defaultdict(list)
        for ev in self.events:
            if ev.type in ("http", "conn", "tls") and ev.flow is not None:
                if ev.type == "conn" and ev.fields.get("protocol") == "http":
                    continue
                key = (ev.actor, ev.dest, ev.flow.server[1], ev.type)
                groups[key].append(ev)
        for (actor, dest, port, kind), evs in groups.items():
            times = sorted({round(e.time, 3) for e in evs})
            if len(times) < 5:
                continue
            gaps = [b - a for a, b in zip(times, times[1:])]
            # drop short bursts (several requests of the same page load)
            gaps = [g for g in gaps if g >= 1.0]
            if len(gaps) < 4:
                continue
            m = mean(gaps)
            cv = pstdev(gaps) / m if m else 1
            if m >= 3 and cv < 0.35:
                ref = evs[0]
                self.emit("beacon", ref.flow, f"Beacon to {dest}:{port}: {len(times)} times every ~{m:.0f}s "
                                              f"(jitter {cv:.0%})", dest, time=times[0],
                          **dict(ref.fields, count=len(times), interval=round(m, 1), jitter=round(cv, 2), via=kind))
        # long-lived connections with a periodic heartbeat
        for ev in list(self.events):
            if ev.type == "raw" and ev.fields.get("heartbeat"):
                self.emit("beacon", ev.flow, f"Heartbeat on {ev.dest}:{ev.flow.server[1]} every "
                                             f"~{ev.fields['heartbeat']}s over {ev.fields['duration']}s",
                          ev.dest, **dict(ev.fields, count=ev.fields["msgs_up"], interval=ev.fields["heartbeat"],
                                          jitter=0.0, via="heartbeat"))

    def _failed_bursts(self):
        groups = defaultdict(list)
        for ev in self.events:
            if ev.type == "conn_failed":
                groups[(ev.actor, ev.fields["ip"], ev.fields["port"])].append(ev)
        for (actor, ip, port), evs in groups.items():
            if len(evs) >= 3:
                self.emit("retry", evs[0].flow, f"{len(evs)} failed connections to {evs[0].dest}:{port}",
                          evs[0].dest, **dict(evs[0].fields, count=len(evs)))


    def _fanout(self):
        """The same URL path on many different hosts (XLoader / Formbook decoy C2 lists), and bursts of
        names that do not resolve (domain generation, dead C2 lists)."""
        paths = defaultdict(lambda: defaultdict(list))
        for ev in self.events:
            if ev.type == "http":
                p = ev.fields.get("path", "")
                # a short random-looking first segment ("/ae5u/"): CMS paths shared by many sites are skipped
                if re.match(r"^/[A-Za-z0-9]{3,10}/?$", p) and not re.match(r"^/(api|v\d|en|us|home|login|search|ocsp|static|assets|images?|img|js|css)/?$", p, re.I):
                    paths[(ev.actor, p)][ev.dest].append(ev)
        for (actor, p), hosts in paths.items():
            if len(hosts) >= 4:
                first = min((e for evs in hosts.values() for e in evs), key=lambda e: e.time)
                self.emit("fanout", first.flow, f"Same path {p} requested on {len(hosts)} hosts: "
                                                f"{', '.join(sorted(hosts)[:6])}", first.dest, time=first.time,
                          **dict(first.fields, hosts=sorted(hosts), count=len(hosts), kind="http-path"))
        # live: a process of the sample that hammers several domains in turn (fallback C2 list)
        if self.live:
            per = defaultdict(lambda: defaultdict(list))
            for ev in self.events:
                if ev.type in ("tls", "conn", "conn_failed") and ev.fields.get("in_tree") and ev.dest \
                        and not is_ip(ev.dest) and ev.fields.get("protocol", "tls") != "dns":
                    per[ev.actor][reg_domain(ev.dest)].append(ev)
            for actor, doms in per.items():
                rotated = {d: evs for d, evs in doms.items() if len({e.flow.id for e in evs if e.flow}) >= 2}
                if len(rotated) >= 3:
                    first = min((e for evs in rotated.values() for e in evs), key=lambda e: e.time)
                    self.emit("fanout", None, f"{actor} tried {len(rotated)} domains in turn: "
                                              f"{', '.join(sorted(rotated)[:8])}", "", time=first.time, actor=actor,
                              hosts=sorted(rotated), count=len(rotated), kind="domain-rotation",
                              **self.proc_fields(first.fields.get("pid")))
        # one program, one server, many different browser User-Agents: picked at random to blend in
        uas = defaultdict(lambda: defaultdict(list))
        for ev in self.events:
            if ev.type == "http" and ev.fields.get("ua"):
                uas[(ev.actor, ev.dest)][ev.fields["ua"]].append(ev)
        for (actor, dest), by_ua in uas.items():
            if len(by_ua) >= 3:
                first = min((e for evs in by_ua.values() for e in evs), key=lambda e: e.time)
                self.emit("fanout", first.flow, f"{actor} used {len(by_ua)} different User-Agents with {dest}",
                          dest, time=first.time, **dict(first.fields, hosts=[dest], count=len(by_ua),
                                                         kind="ua-rotation", user_agents=sorted(by_ua)[:10]))
        nx = defaultdict(list)
        for ev in self.events:
            if ev.type == "dns" and ev.fields.get("nxdomain"):
                nx[ev.actor].append(ev)
        for actor, evs in nx.items():
            names = sorted({e.fields["name"] for e in evs})
            if len(names) >= 5:
                span = evs[-1].time - evs[0].time
                self.emit("fanout", None, f"{len(names)} names did not resolve in {span:.0f}s: {', '.join(names[:6])}",
                          "", time=evs[0].time, actor=actor, hosts=names, count=len(names), kind="nxdomain",
                          span=round(span, 1))


# request headers every HTTP client sends: the others (X-Auth-Token, X-Campaign-ID...) say something of the client
STD_HEADERS = {"host", "user-agent", "accept", "accept-encoding", "accept-language", "accept-charset", "connection",
               "content-type", "content-length", "cookie", "referer", "cache-control", "pragma", "origin", "upgrade",
               "te", "expect", "dnt", "if-modified-since", "if-none-match", "range", "keep-alive", "transfer-encoding",
               "upgrade-insecure-requests", "priority", "content-encoding", "x-requested-with"}


def _ec_pubkey(body: bytes) -> bool:
    """The body carries an uncompressed elliptic-curve public key (0x04 || X || Y), as hex or base64: the client
    starts an ECDH key exchange with its C2 to encrypt what follows."""
    v = body.strip()[:400]
    if re.search(rb"(?<![0-9a-fA-F])04[0-9a-fA-F]{128}(?:[0-9a-fA-F]{64})?(?![0-9a-fA-F])", v):
        return True
    import base64
    for m in re.findall(rb"[A-Za-z0-9+/]{86,90}={0,2}", v):
        try:
            raw = base64.b64decode(m + b"=" * (-len(m) % 4))
        except ValueError:
            continue
        if len(raw) in (65, 97) and raw[0] == 4:
            return True
    return False


def _b64_random(body: bytes) -> bool:
    """The whole body is base64 of high-entropy data (encrypted traffic carried in an HTTP request)."""
    v = body.strip()
    if len(v) < 64 or not re.fullmatch(rb"[A-Za-z0-9+/=_-]+", v):
        return False
    import base64
    try:
        raw = base64.b64decode(v + b"=" * (-len(v) % 4), altchars=b"-_" if b"-" in v or b"_" in v else None)
    except Exception:
        return False
    return len(raw) >= 48 and decode.entropy(raw) > 5.5


def proc_label(name: str, pid) -> str:
    return f"{name or '?'} ({pid})"


def decode_limit() -> int:
    return 32 << 20
