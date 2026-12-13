"""Scores, verdicts, destinations, IOCs and the text / JSON report."""
from __future__ import annotations

import datetime as dt
import ntpath
import re
from collections import defaultdict

from . import decode
from .paths import is_system_component as _system_component
from .analyzer import Analyzer, is_ip, proc_label
from .rules import SEVERITIES, Hit, RuleSet

VERDICTS = [(80, "malicious"), (40, "suspicious"), (15, "low")]
SERVICE_LISTS = ("ip_check", "file_hosting", "messaging_api", "blockchain_rpc", "rmm_hosts", "dynamic_dns")


def verdict(score: int) -> str:
    for limit, name in VERDICTS:
        if score >= limit:
            return name
    return "clean"


def ts(t: float) -> str:
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if t else ""


def build(an: Analyzer, rules: RuleSet, hits: list[Hit], source: str = "", live: dict | None = None) -> dict:
    cap = an.cap
    actors: dict[str, dict] = {}
    by_actor: dict[str, list[Hit]] = defaultdict(list)
    for h in hits:
        by_actor[h.actor].append(h)

    for actor, hs in by_actor.items():
        fired: dict[str, dict] = {}
        dests: dict[str, dict] = defaultdict(lambda: {"score": 0, "rules": set(), "roles": set(), "first": 0.0})
        for h in hs:
            r = h.rule
            f = fired.setdefault(r.id, {"id": r.id, "name": r.name, "score": r.score, "severity": r.severity,
                                        "role": r.role, "attack": r.attack, "family": r.family,
                                        "behavior": r.behavior, "evidence": [], "count": 0})
            f["count"] += 1
            for ev in ([h.event] if h.event is not None else h.related):
                if len(f["evidence"]) < 8:
                    f["evidence"].append({"time": ts(ev.time), "summary": ev.summary})
            if h.dest:
                d = dests[h.dest]
                if r.id not in d["rules"]:
                    d["rules"].add(r.id)
                    d["score"] += r.score
                d["roles"].add(r.role)
                d["first"] = min(d["first"] or h.event.time, h.event.time)
        score = sum(f["score"] for f in fired.values())
        fams = defaultdict(int)
        for f in fired.values():
            if f["family"]:
                fams[f["family"]] += f["score"]
        behaviors = []
        for f in sorted(fired.values(), key=lambda f: -SEVERITIES.get(f["severity"], 0)):
            if f["behavior"] and f["behavior"] not in behaviors:
                behaviors.append(f["behavior"])
        dest_list = sorted(({"dest": k, "score": v["score"], "roles": sorted(x for x in v["roles"] if x),
                             "rules": sorted(v["rules"]), "first_seen": ts(v["first"]),
                             "known_good": rules.known_good(k), "ips": _ips_for(an, k)}
                            for k, v in dests.items()), key=lambda d: -d["score"])
        actors[actor] = {
            "actor": actor, "pid": next((h.event.fields.get("pid") for h in hs if h.event is not None
                                         and h.event.fields.get("pid") is not None), None), "score": score, "verdict": verdict(score),
            "families": [k for k, _ in sorted(fams.items(), key=lambda kv: -kv[1])],
            "behaviors": behaviors,
            "attack": sorted({t for f in fired.values() for t in f["attack"]}),
            "rules": sorted(fired.values(), key=lambda f: (-f["score"], f["id"])),
            "destinations": dest_list,
            "timeline": _timeline(hs),
        }

    report = {
        "source": source,
        "capture": {"start": ts(cap.start or 0), "end": ts(cap.end), "packets": cap.packets,
                    "flows": len(cap.order), "dns_queries": len(cap.dns),
                    "duration_s": round((cap.end - (cap.start or cap.end)), 1)},
        "actors": sorted(actors.values(), key=lambda a: -a["score"]),
        "iocs": _iocs(an, rules, hits),
        "artifacts": [{"kind": a.kind, "name": a.name, "type": a.type, "size": len(a.data), "sha256": a.sha256,
                       "source": a.source, "time": ts(a.time), "actor": a.actor}
                      for a in an.artifacts if a.kind != "decoded"],
        "decoded": [{"where": a.name, "source": a.source, "preview": _preview(a.data)}
                    for a in an.artifacts if a.kind == "decoded"][:200],
    }
    report["flows"] = _flows(an, actors)
    report["dns"] = [{"time": ts(e.time), "actor": e.actor, "name": e.fields["name"], "qtype": e.fields["qtype"],
                      "answers": e.fields["answers"], "rcode": e.fields["rcode"]}
                     for e in an.events if e.type == "dns"]
    report["http"] = [{"time": ts(e.time), "actor": e.actor, "method": e.fields["method"], "url": e.fields["url"],
                       "status": e.fields["status"], "type": e.fields["resp_type"] or e.fields["ctype"],
                       "req_len": e.fields["req_len"], "resp_len": e.fields["resp_len"], "ua": e.fields["ua"],
                       "host": e.fields["http_host"], "tls": bool(e.fields.get("inside_tls")),
                       "request": e.data.get("request", ""), "headers": e.fields["headers"],
                       "body": e.fields["body_text"][:3000], "decoded": e.fields["decoded"][:20],
                       "response": (e.fields["resp_decoded"] or e.fields["resp_text"])[:3000]}
                      for e in an.events if e.type == "http"]
    top = report["actors"][0] if report["actors"] else None
    report["verdict"] = top["verdict"] if top else "clean"
    report["score"] = top["score"] if top else 0
    report["mode"] = "live" if live else "pcap"
    if live:
        _live(report, actors, live, by_actor, an)
    return report


def _flows(an: Analyzer, actors: dict) -> list[dict]:
    out = []
    for f in an.cap.order:
        if not (f.bytes_up or f.bytes_down or f.syn_seen):
            continue
        actor = an.actor(f)
        dest = f.hostname or f.info.get("sni") or f.info.get("host") or f.server[0]
        dscore = 0
        for d in (actors.get(actor) or {}).get("destinations", []):
            if d["dest"] in (dest, f.server[0], f.info.get("sni"), f.info.get("host")):
                dscore = max(dscore, d["score"])
        inner_up = f.info.get("inner_up", b"")
        out.append({
            "id": f.id, "time": ts(f.start), "actor": actor, "proto": f.proto, "client": f"{f.client[0]}:{f.client[1]}",
            "dest": dest, "ip": f.server[0], "port": f.server[1],
            "protocol": f.protocol or ("dns" if f.server[1] == 53 else f.proto),
            "bytes_up": f.bytes_up, "bytes_down": f.bytes_down, "duration": round(f.end - f.start, 1),
            "packets": f.packets, "score": dscore, "sni": f.info.get("sni", ""), "ja3": f.info.get("ja3", ""),
            "ja4": f.info.get("ja4", ""), "failed": f.proto == "tcp" and not (f.bytes_up or f.bytes_down),
            "tls_refused": f.info.get("tls_refused", False), "decrypted": bool(inner_up),
            "attributed_by": f.info.get("attributed_by", ""),
            "preview_up": decode.preview(inner_up or (f.up.data if f.proto == "tcp" else
                                         b"".join(d for _, c, d in f.datagrams if c)), 3000, True),
            "preview_down": decode.preview(f.info.get("inner_down", b"") or (f.down.data if f.proto == "tcp" else
                                           b"".join(d for _, c, d in f.datagrams if not c)), 3000, True),
            "hex_up": (inner_up or f.up.data)[:512].hex() if f.proto == "tcp" else "",
        })
    return out


def _live(report: dict, actors: dict, live: dict, by_actor: dict, an=None) -> None:
    procs, tree, roots = live["processes"], live["tree"], live["roots"]
    flows_by_actor = defaultdict(list)
    for f in report["flows"]:
        flows_by_actor[f["actor"]].append(f)
    out = []
    own = set(live.get("own_pids") or [])
    for pid, p in procs.items():
        if pid in own and pid not in tree:
            continue
        label = proc_label(p.get("name", ""), pid)
        a = actors.get(label)
        if a is None and pid not in tree and not p.get("findings") and not p.get("injected_by") \
                and label not in flows_by_actor:
            continue
        parent = procs.get(p.get("ppid"), {})
        fl = flows_by_actor.get(label, [])
        out.append({
            "pid": pid, "label": label, "name": p.get("name", ""), "path": p.get("path", ""),
            "cmdline": p.get("cmdline", ""), "ppid": p.get("ppid"), "parent": parent.get("name", ""),
            "start": ts(p.get("start", 0)), "end": ts(p.get("end", 0)), "in_tree": pid in tree, "root": pid in roots,
            "injected_by": [proc_label(procs.get(c, {}).get("name", "?"), c) for c in p.get("injected_by", [])],
            "link": p.get("link", ""), "netlens": pid in own, "exit_code": _exit(p.get("exit_code")),
            "findings": [{k: v for k, v in f.items() if k != "time"} | {"time": ts(f.get("time", 0))}
                         for f in p.get("findings", [])],
            "score": a["score"] if a else 0, "verdict": a["verdict"] if a else "clean",
            "families": a["families"] if a else [], "behaviors": a["behaviors"] if a else [],
            "connections": len(fl), "destinations": sorted({f["dest"] for f in fl})[:30],
        })
    out.sort(key=lambda x: (-x["score"], not x["in_tree"], x["pid"]))
    report["processes"] = out
    # the samples and everything they started or injected into, judged together
    tree_labels = {proc_label(procs.get(pid, {}).get("name", ""), pid) for pid in tree}
    # earlier processes of the tree whose pid Windows gave to another process
    tree_labels |= {proc_label(h.get("name", ""), h["pid"]) for h in live.get("history") or [] if h.get("in_tree")}
    fired: dict[str, int] = {}
    fams = defaultdict(int)
    behaviors: list[str] = []
    for label in tree_labels:
        for h in by_actor.get(label, []):
            fired[h.rule.id] = h.rule.score
            if h.rule.family:
                fams[h.rule.family] += h.rule.score
            if h.rule.behavior and h.rule.behavior not in behaviors:
                behaviors.append(h.rule.behavior)
    tscore = sum(fired.values())
    report["tree"] = {"score": tscore, "verdict": verdict(tscore), "pids": sorted(tree),
                      "families": [k for k, _ in sorted(fams.items(), key=lambda kv: -kv[1])],
                      "behaviors": behaviors}
    if roots:
        # a sample was started: the verdict is about the sample; other processes are reported apart
        report["score"], report["verdict"] = tscore, verdict(tscore)
    elif tscore >= report["score"]:
        report["score"], report["verdict"] = tscore, verdict(tscore)
    report["notes"] = _notes(procs, tree, roots, flows_by_actor)
    tree_labels0 = {proc_label(procs.get(p, {}).get("name", ""), p) for p in tree}
    report["notes"] += _c2_outcome([e for e in (an.events if an else []) if e.actor in tree_labels0], report["notes"])
    report["antivm"] = _antivm(live, procs, tree, roots, report["notes"])
    report["notes"] += report["antivm"].pop("notes")
    pre = [x for x in live.get("preexisting") or [] if x[0] not in tree and not _system_component(x[2])]
    if pre:
        report["notes"].insert(0, "Already running from user folders before the session (an earlier sample still "
                                  "alive? restore a clean snapshot): "
                               + "; ".join(f"{n} ({pid}) {path}" for pid, n, path in pre[:8]) + ".")
    for pid in sorted(own & tree):
        report["notes"].insert(0, f"The sample injected code into a NetLens process ({proc_label(procs.get(pid, {}).get('name', ''), pid)}"
                                  f"): NetLens never connects anywhere by itself, so its traffic and memory findings "
                                  f"are the sample's.")
    pdbs = sorted({((f.get("analysis") or {}).get("pdb") or "") for pid in tree for f in procs.get(pid, {}).get("findings", [])} - {""})
    if pdbs:
        report["iocs"]["pdb"] = pdbs
    configs: dict[str, list[str]] = {}
    for p in procs.values():
        for f in p.get("findings", []):
            if f.get("config") and p["pid"] in tree:
                configs.setdefault(f["config"]["summary"], []).append(proc_label(p.get("name", ""), p["pid"]))
    for summary, where in configs.items():
        # the same implant hollowed again and again (restarted by its task): one line, all the processes
        report["iocs"].setdefault("implant_config", []).append(
            f"{summary}  [{', '.join(where[:6])}{f' +{len(where) - 6}' if len(where) > 6 else ''}]")
    for r in sorted(roots):
        rp = procs.get(r, {})
        t0 = rp.get("start") or 0
        later = [c.get("start") for c in procs.values() if c.get("ppid") == r and c.get("start", 0) >= t0] + \
            [ep for ep in (_flow_epoch(f) for f in flows_by_actor.get(proc_label(rp.get("name", ""), r), [])) if ep]
        later = [x for x in later if x]
        if t0 and later and min(later) - t0 >= 20:
            report["notes"].append(f"{proc_label(rp.get('name', ''), r)} did nothing visible for {int(min(later) - t0)} s "
                                   f"after starting (no process, no connection): a delay often used to outlast "
                                   f"sandboxes that watch only the first seconds.")
    # program files of the sample and of what it dropped and ran, and the memory dumps of its processes: one line
    # per hash, naming every file / dump that has it (the sample and its copies usually share one)
    names: dict[str, list[str]] = {}
    for line in report["iocs"].get("sha256") or []:
        h, _, what = line.partition("  ")
        names.setdefault(h, [])
        if what and what not in names[h]:
            names[h].append(what)
    order = sorted(tree, key=lambda x: (x not in roots, x))
    for pid in order:
        p = procs.get(pid, {})
        items = [(p.get("sha256"), (p.get("path", "") + (" (the sample)" if pid in roots else
                                                      " (copy of the sample)" if p.get("copy_of_sample") else "")))]
        items += [(f.get("sha256"), "memory dump " + ntpath.basename(f.get("dump", "")))
                  for f in p.get("findings", []) if f.get("dump")]
        for h, what in items:
            if not h:
                continue
            lst = names.setdefault(h, [])
            base = what.split(" (")[0]
            if any(x.split(" (")[0] == base for x in lst):
                if what != base:                    # a better description of a name already listed
                    lst[:] = [what if x == base else x for x in lst]
                continue
            lst.append(what)
    lines = []
    for h, v in names.items():
        files = [x for x in v if not x.startswith("memory dump ")]
        dumps = [x[12:] for x in v if x.startswith("memory dump ")]
        parts = files[:4]
        if dumps:
            parts.append(f"memory dump {dumps[0]}" if len(dumps) == 1 else
                         f"memory dumps of {len(dumps)} processes ({', '.join(dumps[:2])}…)")
        lines.append(f"{h}  " + "; ".join(parts))
    report["iocs"]["sha256"] = lines
    report["notes"] += _same_as_before(report, live.get("dir") or "")
    report["tasks"] = live.get("tasks") or []
    for t in report["tasks"]:
        report["iocs"].setdefault("persistence", []).append(
            f"scheduled task \"{t['name']}\": {t['command']} {t['arguments']}".rstrip())
    if roots:
        own_labels = {proc_label(procs.get(o, {}).get("name", ""), o) for o in own}
        # several processes of the same program: one note for all of them
        groups: dict[str, list] = {}
        for a in report["actors"]:
            if a["actor"] in tree_labels or a["actor"] in own_labels or a["score"] < 40:
                continue
            m = re.search(r"\((\d+)\)$", a["actor"])
            key = ((procs.get(int(m.group(1)), {}) if m else {}).get("path") or a["actor"]).lower()
            groups.setdefault(key, []).append(a)
        grouped = set()
        for key, group in groups.items():
            if len(group) > 1:
                a = max(group, key=lambda x: x["score"])
                grouped.update(x["actor"] for x in group)
                report["notes"].append(
                    f"{len(group)} processes of {key} are not linked to the sample but are {a['verdict']} (up to "
                    f"{a['score']}): check whether this program belongs to the VM or was left by an earlier run.")
        for a in report["actors"]:
            if a["actor"] in tree_labels or a["actor"] in own_labels or a["score"] < 40 or a["actor"] in grouped:
                continue
            m = re.search(r"\((\d+)\)$", a["actor"])
            p = procs.get(int(m.group(1)), {}) if m else {}
            before = bool(p) and not p.get("start")
            path = p.get("path", "") if p else ""
            user_dir = re.search(r"\\(Users|ProgramData|Temp)\\", path, re.I) and \
                not re.search(r"\\AppData\\Local\\(Microsoft|Programs)\\", path, re.I)
            if before and (user_dir or not path):
                why = ": it was already running when the session started - probably left by an earlier run " \
                      "(restore the snapshot or end it)"
            else:
                why = ": check whether it belongs to software installed in the VM"
            report["notes"].append(
                f"{a['actor']}{' (' + path + ')' if path else ''} is not linked to the sample but is "
                f"{a['verdict']} (score {a['score']}" + (f", {', '.join(a['families'])}" if a["families"] else "")
                + ")" + why + ".")
    for k in ("samples", "log", "sessions", "stats", "dir", "process_mode"):
        report[k] = live.get(k)
    report["log"] = [(ts(t), m) for t, m in (live.get("log") or [])]


def _ips_for(an: Analyzer, dest: str) -> list[str]:
    if is_ip(dest):
        return [dest]
    return sorted({f.server[0] for f in an.cap.order if f.hostname == dest or f.info.get("sni") == dest
                   or f.info.get("host") == dest})[:6]


def _timeline(hs: list[Hit]) -> list[dict]:
    seen, out = set(), []
    for h in sorted((h for h in hs if h.event is not None), key=lambda h: h.event.time):
        key = (h.event.summary, h.rule.role)
        if key in seen:
            continue
        seen.add(key)
        out.append({"time": ts(h.event.time), "role": h.rule.role, "rule": h.rule.id, "summary": h.event.summary})
    # several rules on the same event: one line, strongest role
    merged: dict[str, dict] = {}
    best: dict[str, int] = {}
    scores = {h.rule.id: h.rule.score for h in hs}
    for e in out:
        key = e["time"] + e["summary"]
        m = merged.setdefault(key, dict(e, rules=[]))
        m["rules"].append(e["rule"])
        if scores[e["rule"]] > best.get(key, -1):
            best[key] = scores[e["rule"]]
            m["role"] = e["role"]
    return list(merged.values())[:300]


def _exit(code) -> str:
    if code is None:
        return ""
    from .live.procmon import exit_text
    return exit_text(code)


def _notes(procs: dict, tree: set, roots: set, flows_by_actor: dict) -> list[str]:
    """Plain remarks on how the sample behaved, useful when nothing (or little) was detected."""
    notes = []
    tp = [procs[p] for p in tree if p in procs]
    if not roots:
        return notes
    net = sum(len(flows_by_actor.get(proc_label(p.get("name", ""), p["pid"]), [])) for p in tp)
    alive = [p for p in tp if not p.get("end")]
    if tp and not alive:
        life = max(p["end"] for p in tp) - min(p.get("start") or p["end"] for p in tp)
        notes.append(f"The sample and its {len(tp) - len(roots)} child process(es) all exited after {life:.1f} s"
                     + (" without any network activity" if not net else f", with {net} connection(s)")
                     + ": it may have detected the analysis environment, missed something it needs (arguments, "
                       "files, a specific parent) or crashed.")
        codes = [f"{p.get('name')} ({p['pid']}) {_exit(p['exit_code'])}" for p in sorted(tp, key=lambda x: x["pid"])
                 if p.get("exit_code") is not None and (p.get("name") or "").lower() != "conhost.exe"]
        if codes:
            notes.append("Exit codes: " + "; ".join(codes) + ".")
    for p in tp:
        code = p.get("exit_code")
        if code is not None and "crash" in _exit(code) and p.get("end"):
            notes.append(f"{p.get('name')} ({p['pid']}) crashed: exit code {_exit(code)}.")
    for p in tp:
        name = (p.get("name") or "").lower()
        code = p.get("exit_code")
        if name in ("msedge.exe", "chrome.exe", "brave.exe", "opera.exe", "vivaldi.exe", "firefox.exe") and \
                p.get("start") and p.get("end") and p["end"] - p["start"] < 10 and code not in (None, 0):
            notes.append(f"{p['name']} ({p['pid']}), started by the sample, exited after {p['end'] - p['start']:.1f} s "
                         f"with {_exit(code)}: the browser step most likely failed (nothing was read through it).")
    for q in procs.values():
        if (q.get("name") or "").lower() == "werfault.exe":
            m = re.search(r"-p\s+(\d+)", q.get("cmdline") or "")
            if m and int(m.group(1)) in tree:
                c = procs.get(int(m.group(1)), {})
                notes.append(f"{c.get('name', '?')} ({m.group(1)}) crashed: Windows Error Reporting was started "
                             f"for it.")
    for p in tp:
        if p["pid"] in roots or not p.get("start"):
            continue
        name = (p.get("name") or "").lower()
        if name in ("msbuild.exe", "regasm.exe", "regsvcs.exe", "installutil.exe", "applaunch.exe",
                    "aspnet_compiler.exe", "vbc.exe", "csc.exe", "addinprocess.exe", "addinprocess32.exe"):
            life = (p["end"] - p["start"]) if p.get("end") else None
            notes.append(f"{p['name']} ({p['pid']}) was started by the sample, a typical injection host"
                         + (f"; it lived {life:.1f} s" if life is not None else "; it is still running")
                         + (" and made no connection" if not flows_by_actor.get(proc_label(p['name'], p['pid']))
                            else "") + ".")
    return notes


_PAST: dict[str, tuple] = {}


def _same_as_before(report: dict, folder: str) -> list[str]:
    """Earlier sessions (folders next to this one) with the same hashes or implant configuration."""
    import json
    import os
    if not folder:
        return []
    parent = os.path.dirname(os.path.abspath(folder))
    mine_h = {x.split()[0] for x in report["iocs"].get("sha256") or [] if x.split()}
    mine_c = {x.split("  [")[0] for x in report["iocs"].get("implant_config") or []}
    if not mine_h and not mine_c:
        return []
    try:
        dirs = sorted((d for d in os.scandir(parent) if d.is_dir() and d.path != os.path.abspath(folder)),
                      key=lambda d: -d.stat().st_mtime)[:100]
    except OSError:
        return []
    out = []
    for d in dirs:
        fn = os.path.join(d.path, "report.json")
        try:
            mt = os.path.getmtime(fn)
        except OSError:
            continue
        if fn not in _PAST or _PAST[fn][0] != mt:
            try:
                with open(fn, encoding="utf-8") as fh:
                    r = json.load(fh)
                io = r.get("iocs") or {}
                sample = next((ntpath.basename(x.get("path", "")) for x in r.get("samples") or []), "")
                _PAST[fn] = (mt, {x.split()[0] for x in io.get("sha256") or [] if x.split()},
                             {x.split("  [")[0] for x in io.get("implant_config") or []}, sample)
            except (OSError, ValueError, AttributeError):
                _PAST[fn] = (mt, set(), set(), "")
        _, hs, cs, sample = _PAST[fn]
        same_h, same_c = mine_h & hs, mine_c & cs
        if same_h or same_c:
            what = (["the same implant configuration"] if same_c else []) + \
                   ([f"{len(same_h)} identical hash(es) ({', '.join(sorted(h[:12] + '…' for h in same_h)[:3])})"] if same_h else [])
            out.append(f"Seen before: session {d.name}" + (f" ({sample})" if sample else "") + " had "
                       + " and ".join(what) + ".")
        if len(out) >= 5:
            break
    return out


def _c2_outcome(events: list, notes: list[str]) -> list[str]:
    """Why a sample that talked to its C2 stopped: the fake server cannot give what a real one would."""
    out = []
    http = [e for e in events if e.type == "http"]
    keys = [e for e in http if e.fields.get("body_ec_key")]
    if len(keys) >= 2 and not any(e.fields.get("resp_ec_key") for e in http):
        hosts = sorted({e.dest for e in keys})
        out.append(f"C2 key exchange never completed: {len(keys)} requests to {', '.join(hosts[:4])} each sent a new "
                   f"public key and no answer carried a key (NetLens's fake server cannot answer one), so nothing "
                   f"could be encrypted and sent. This, rather than VM detection, is the likely reason it gave up.")
    for i, n in enumerate(notes):
        if n.startswith("The sample and its") and ", with " in n and "may have detected" in n:
            notes[i] = n.replace("it may have detected the analysis environment, missed something it needs "
                                 "(arguments, files, a specific parent) or crashed",
                                 "its server (NetLens's fake one) may not have answered as it expected; it may also "
                                 "have detected the analysis environment or crashed")
    return out


def _antivm(live: dict, procs: dict, tree: set, roots: set, prior: list[str]) -> dict:
    """What the sample did to recognise a VM or a sandbox, what this VM shows, and what it means."""
    from .antivm import SEVERE, is_antivm, wmi
    probes = []
    for p in live.get("probes") or []:
        if p["kind"] == "wmi":                       # classified again: the rules of what is anti-VM may change
            p = dict(p)
            p["product"], p["what"] = wmi(p["target"].partition(": ")[2]) or ("other", "")
            if p["product"] == "other":
                continue
        probes.append(p)
    exposure = live.get("vm_exposure") or []
    strings = []
    for pid in sorted(tree):
        for f in procs.get(pid, {}).get("findings", []):
            for prod, text in f.get("antivm_strings") or []:
                strings.append({"where": f"memory {proc_label(procs[pid].get('name', ''), pid)}", "product": prod,
                                "text": text})
    for smp in live.get("samples") or []:
        for prod, text in smp.get("antivm_strings") or []:
            strings.append({"where": "sample file", "product": prod, "text": text})
    present = {x["value"].lower() for x in exposure}
    for p in probes:
        if p["kind"] == "file" and p.get("found") is None and present:
            t = p["target"].lower()
            p["found"] = t in present or any(t.endswith(v[2:]) for v in present if v[1:3] == ":\\") or None
    checks = [{"time": ts(p["time"]), "process": proc_label(p.get("process", "?"), p["pid"]), "kind": p["kind"],
               "target": p["target"], "product": p["product"], "check": p["what"], "found": p.get("found"),
               "count": p["count"]} for p in probes]
    notes = []
    real = [c for c in checks if is_antivm(c["product"])]
    if not [x for x in strings if x["product"] != "debugger checks"]:
        strings = []                                 # IsDebuggerPresent & co. alone: in almost every program
    products = sorted({c["product"] for c in real if c["product"] in SEVERE or c["product"] == "analysis tools"}
                      | {x["product"] for x in strings if x["product"] in SEVERE or x["product"] == "CPUID"})
    if real or [x for x in strings if x["product"] not in ("debugger checks",)]:
        what = []
        if real:
            what.append(f"{len(real)} check(s) seen while it ran ("
                        + "; ".join(f"{c['kind']} {c['target']}" for c in real[:6])
                        + ("…" if len(real) > 6 else "") + ")")
        if strings:
            what.append("strings of such checks in " + ", ".join(sorted({x["where"] for x in strings})[:4]))
        notes.append("Anti-VM / anti-sandbox: " + "; ".join(what)
                     + (f". Looked for: {', '.join(products)}." if products else "."))
    quiet = any(n.startswith("The sample and its") and "without any network activity" in n for n in prior)
    if quiet and (real or products):
        present = {x["value"].lower() for x in exposure}
        hw = [x["value"] for x in exposure if x["check"] in ("hardware string", "MAC address")]
        hits = [f"{c['kind']} {c['target']}" for c in real
                if c.get("found") or c["target"].lower() in present
                or any(c["target"].lower().endswith(v[2:]) for v in present if v[1:3] == ":\\")]
        hits += [f"WMI {c['check']} (this VM shows {', '.join(hw[:2])})" for c in real
                 if c["kind"] == "wmi" and c["product"] in ("hardware profiling", "VM vendor names") and hw]
        if hits:
            notes.append("It most likely stopped because it recognised the VM: these of its checks find something "
                         "here: " + "; ".join(hits[:6]) + ".")
        else:
            notes.append("It stopped after its anti-VM checks, but none of the visible ones finds anything on this "
                         "VM: the decision probably came from a check NetLens cannot see (CPUID / RDTSC, process or "
                         "window lists, MAC address, SMBIOS, screen / mouse / user activity)"
                         + (" - its code carries CPUID hypervisor names" if "CPUID" in products else "") + ".")
    if roots and exposure and (real or strings or quiet):
        sev = [x for x in exposure if x["product"] not in ("generic",)]
        if sev:
            notes.append("This VM can be recognised by: " + "; ".join(f"{x['check']} {x['value']}" for x in sev[:8])
                         + (" …" if len(sev) > 8 else "") + ". NetLens reports these but does not hide them.")
    if roots and not real and not strings and exposure and any(n.startswith("The sample and its") and
                                                               "without any network activity" in n for n in prior):
        notes.append("No anti-VM check was visible: a sample that stops early may use checks ETW cannot see "
                     "(CPUID / RDTSC timing, process or window lists, MAC address, SMBIOS tables, screen size, "
                     "mouse movement, user files).")
    return {"checks": checks, "strings": strings[:80], "exposure": exposure, "products": products,
            "notes": notes}


def _flow_epoch(f: dict) -> float:
    try:
        return dt.datetime.strptime(f["time"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc).timestamp()
    except (KeyError, ValueError, TypeError):
        return 0.0


def _iocs(an: Analyzer, rules: RuleSet, hits: list[Hit]) -> dict:
    out = {k: set() for k in ("domains", "ips", "urls", "ja3", "ja4", "sha256", "accounts", "services",
                              "user_agents")}
    live = an.live or {}
    tree_actors = None
    if live.get("roots"):
        # a sample was run: only its processes give IOCs (other programs of the VM are context)
        procs = live.get("processes") or {}
        tree_actors = {proc_label(procs.get(p, {}).get("name", ""), p) for p in live.get("tree") or ()}
        tree_actors |= {proc_label(h.get("name", ""), h["pid"]) for h in live.get("history") or [] if h.get("in_tree")}
    # TLS fingerprints that programs outside the sample also have (the Windows TLS stack) say nothing of it
    common_fp = {ev.fields.get(k) for ev in an.events for k in ("ja3", "ja4")
                 if ev.fields.get(k) and tree_actors is not None and ev.actor not in tree_actors}
    for h in hits:
        r, ev = h.rule, h.event
        if ev is None or r.severity in ("info",):
            continue
        if tree_actors is not None and h.actor not in tree_actors:
            continue
        dest = h.dest
        service = any(rules._in_list(dest, rules.lists.get(n, [])) for n in SERVICE_LISTS) if dest else False
        if dest and (service or rules.known_good(dest)):
            if service:
                out["services"].add(dest)
            continue
        f = ev.fields
        if dest:
            (out["ips"] if is_ip(dest) else out["domains"]).add(dest)
        if f.get("ip") and f.get("public"):
            out["ips"].add(f["ip"])
        if ev.type in ("http", "download", "upload") and f.get("url"):
            out["urls"].add(f["url"].split("#")[0])
        if f.get("sha256") and not any(x.startswith(f["sha256"]) for x in out["sha256"]):
            out["sha256"].add(f"{f['sha256']}  {f.get('filename', '')}")
        if f.get("ja3") and r.role == "c2" and f["ja3"] not in common_fp:
            out["ja3"].add(f["ja3"])
        if f.get("ja4") and r.role == "c2" and f["ja4"] not in common_fp:
            out["ja4"].add(f["ja4"])
        if f.get("user") and ev.type in ("ftp", "smtp"):
            out["accounts"].add(f"{ev.type}://{f['user']}" + (f":{f['password']}" if f.get("password") else "")
                                + f"@{ev.dest}")
        if f.get("custom_headers") and r.role == "c2":
            out.setdefault("http_headers", set()).update(
                f"{ev.dest}: {x}" for x in f["custom_headers"] if not re.fullmatch(r"[^:]+:\s*[\d.]+", x))
        if f.get("ua") and r.id in ("odd_user_agent", "netsupport_rat", "rmm_tool"):
            out["user_agents"].add(f["ua"])
    # the IPs a malicious domain resolved to
    for d in list(out["domains"]):
        for rec in an.cap.dns:
            if rec.name == d:
                out["ips"].update(a for a in rec.answers if not a.startswith(("CNAME", "TXT")))
    # the fake addresses NetLens hands out (198.18.0.0/15) stand for names: the names are the IOCs
    out["ips"] = {ip for ip in out["ips"] if not _fake_ip(ip)}
    return {k: sorted(v) for k, v in out.items()}


def _fake_ip(ip: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network("198.18.0.0/15")
    except ValueError:
        return False


def _preview(data: bytes, n: int = 300) -> str:
    from .decode import preview
    return preview(data, n)


# --- text rendering --------------------------------------------------------------------------------------
SEV_MARK = {"critical": "!!!", "high": "!! ", "medium": "!  ", "low": ".  ", "info": "   "}


def render_text(rep: dict, verbose: bool = False) -> str:
    L = []
    c = rep["capture"]
    L.append(f"NetLens report - {rep['source']}")
    L.append(f"  {c['start']} .. {c['end']} UTC ({c['duration_s']} s), {c['packets']} packets, {c['flows']} flows, "
             f"{c['dns_queries']} DNS answers")
    if rep.get("mode") == "live":
        t = rep.get("tree") or {}
        for smp in rep.get("samples") or []:
            L.append(f"  Sample: {smp['path']} (pid {smp['pid']})")
        if t:
            L.append(f"  Sample and its processes: {t['verdict'].upper()} (score {t['score']})"
                     + (f" - looks like {', '.join(t['families'])}" if t.get("families") else ""))
        for p in rep.get("processes", [])[:20]:
            if p["score"] or p["in_tree"] or p["findings"]:
                inj = f", injected by {', '.join(p['injected_by'])}" if p["injected_by"] else ""
                if p.get("link"):
                    inj += f" [{p['link']}]"
                L.append(f"    {p['label']:<34} {p['verdict']:<10} {p['score']:4}  parent {p['parent']} ({p['ppid']})"
                         f"{inj}")
                for f in p["findings"]:
                    if f["kind"] != "unbacked_exec":
                        L.append(f"        memory: {f['detail'][:140]}" + (f"  -> {f['dump']}" if f.get("dump") else ""))
        for t in rep.get("tasks") or []:
            L.append(f"  Scheduled task \"{t['name']}\": {t['command']} {t['arguments']}".rstrip()
                     + f"  [{', '.join(t['triggers']) or 'no trigger read'}]")
        for n in rep.get("notes") or []:
            L.append(f"  Note: {n}")
        av = rep.get("antivm") or {}
        if av.get("checks") or av.get("strings"):
            L.append("  Anti-VM / anti-sandbox checks:")
            for c in av.get("checks") or []:
                st = {True: "  [present on this VM]", False: "  [not found]"}.get(c.get("found"), "") \
                    if c["product"] != "generic" else ""
                L.append(f"    {c['time'][11:]}  {c['process']:<26} {c['kind']:<15} {c['target'][:110]}  "
                         f"({c['product']}: {c['check']}){st}" + (f" x{c['count']}" if c["count"] > 1 else ""))
            for x in (av.get("strings") or [])[:30]:
                L.append(f"    string in {x['where']}: {x['product']}: {x['text'][:80]}")
        if av.get("exposure"):
            L.append("  VM exposure (what checks can find on this VM): "
                     + "; ".join(f"{x['check']} {x['value']}" for x in av["exposure"][:12]))
    L.append("")
    if not rep["actors"]:
        L.append("Verdict: clean - no rule matched.")
    for a in rep["actors"]:
        if a["verdict"] == "clean" and not verbose:
            continue
        L.append("=" * 100)
        L.append(f"{a['actor']}: {a['verdict'].upper()} (score {a['score']})")
        if a["families"]:
            L.append(f"  Looks like: {', '.join(a['families'])}")
        if a["behaviors"]:
            L.append("  What it does:")
            for b in a["behaviors"]:
                L.append(f"    - {b}")
        if a["attack"]:
            L.append(f"  ATT&CK: {', '.join(a['attack'])}")
        L.append("")
        L.append("  Destinations:")
        for d in a["destinations"][:15]:
            if d["known_good"] and d["score"] < 20:
                continue
            ips = f" [{', '.join(d['ips'][:3])}]" if d["ips"] and d["ips"] != [d["dest"]] else ""
            L.append(f"    {d['score']:4}  {d['dest']}{ips}  {'/'.join(d['roles'])}")
        L.append("")
        L.append("  Rules:")
        for r in a["rules"]:
            L.append(f"    {SEV_MARK.get(r['severity'], '   ')} {r['score']:3}  {r['name']}  [{r['id']}]"
                     + (f" x{r['count']}" if r["count"] > 1 else ""))
            for e in r["evidence"][: (8 if verbose else 2)]:
                L.append(f"            {e['time'][11:]}  {e['summary'][:150]}")
        L.append("")
        L.append("  Timeline:")
        for e in a["timeline"][: (300 if verbose else 40)]:
            L.append(f"    {e['time'][11:]}  {e['role']:<8} {e['summary'][:140]}")
        L.append("")
    i = rep["iocs"]
    if any(i.values()):
        L.append("=" * 100)
        L.append("IOCs")
        for k in ("domains", "ips", "urls", "sha256", "ja3", "ja4", "accounts", "user_agents", "persistence", "implant_config", "pdb", "http_headers",
                  "services"):
            if i.get(k):
                L.append(f"  {k}:")
                for v in i[k][:60]:
                    L.append(f"    {v}")
    files = [a for a in rep["artifacts"] if a["kind"] == "download"]
    if files:
        L.append("")
        L.append("Downloaded files:")
        for a in files[:40]:
            L.append(f"  {a['sha256']}  {a['size']:>9}  {a['type']:<6} {a['name']}")
    return "\n".join(L)
