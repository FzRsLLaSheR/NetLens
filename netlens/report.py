"""Scores, verdicts, destinations, IOCs and the text / JSON report."""
from __future__ import annotations

import datetime as dt
import re
from collections import defaultdict

from . import decode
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
            if h.event is not None and len(f["evidence"]) < 8:
                f["evidence"].append({"time": ts(h.event.time), "summary": h.event.summary})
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
        _live(report, actors, live, by_actor)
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


def _live(report: dict, actors: dict, live: dict, by_actor: dict) -> None:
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
    pre = [x for x in live.get("preexisting") or [] if x[0] not in tree]
    if pre:
        report["notes"].insert(0, "Already running from user folders before the session (an earlier sample still "
                                  "alive? restore a clean snapshot): "
                               + "; ".join(f"{n} ({pid}) {path}" for pid, n, path in pre[:8]) + ".")
    for pid in sorted(own & tree):
        report["notes"].insert(0, f"The sample injected code into a NetLens process ({proc_label(procs.get(pid, {}).get('name', ''), pid)}"
                                  f"): NetLens never connects anywhere by itself, so its traffic and memory findings "
                                  f"are the sample's.")
    for p in procs.values():
        for f in p.get("findings", []):
            if f.get("config") and p["pid"] in tree:
                report["iocs"].setdefault("implant_config", []).append(f"{proc_label(p.get('name', ''), p['pid'])}: "
                                                                      f"{f['config']['summary']}")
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


def _iocs(an: Analyzer, rules: RuleSet, hits: list[Hit]) -> dict:
    out = {k: set() for k in ("domains", "ips", "urls", "ja3", "ja4", "sha256", "accounts", "services",
                              "user_agents")}
    for h in hits:
        r, ev = h.rule, h.event
        if ev is None or r.severity in ("info",):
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
        if f.get("sha256"):
            out["sha256"].add(f"{f['sha256']}  {f.get('filename', '')}")
        if f.get("ja3") and r.role == "c2":
            out["ja3"].add(f["ja3"])
        if f.get("ja4") and r.role == "c2":
            out["ja4"].add(f["ja4"])
        if f.get("user") and ev.type in ("ftp", "smtp"):
            out["accounts"].add(f"{ev.type}://{f['user']}" + (f":{f['password']}" if f.get("password") else "")
                                + f"@{ev.dest}")
        if f.get("ua") and r.id in ("odd_user_agent", "netsupport_rat", "rmm_tool"):
            out["user_agents"].add(f["ua"])
    # the IPs a malicious domain resolved to
    for d in list(out["domains"]):
        for rec in an.cap.dns:
            if rec.name == d:
                out["ips"].update(a for a in rec.answers if not a.startswith(("CNAME", "TXT")))
    return {k: sorted(v) for k, v in out.items()}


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
        for k in ("domains", "ips", "urls", "sha256", "ja3", "ja4", "accounts", "user_agents", "persistence", "implant_config",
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
