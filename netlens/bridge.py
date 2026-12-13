"""AI bridge: a small read-only HTTP API over NetLens sessions, for an AI assistant on ANOTHER machine.

The assistant's MCP server (netlens_mcp.py, on the AI machine) calls this API; AI accounts and API keys never reach
the analysis VM. It serves what NetLens already computed (the live session while it runs, the sessions saved on
disk, the captures open in the GUI) plus the rules in use; the only thing it writes is AI notes, stored in the
session folder.

While a live session runs, the diverter lets the bridge traffic (its port <-> the AI machine) through untouched:
everything else, the sample included, still goes to the fake network. Only the AI machine's address is accepted,
so a sample running on this VM cannot use the bridge even if it reads the token.

GET  /api/sessions
GET  /api/sessions/<id>/<part>     summary, processes, flows, http, dns, detections, events, memory, iocs, tasks,
                                   log, dumps, dump, notes
GET  /api/rules                    rules and lists in use (?id=<rule id> for one rule with its YAML)
POST /api/sessions/<id>/notes      {"title", "text", "severity"}
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

from . import __version__

MAX_LIST = 1000
MAX_BYTES = 4096
MAX_STR = 2000
SEVERITIES = ("info", "low", "medium", "high", "critical")


def new_token() -> str:
    return secrets.token_urlsafe(24)


def entry_id(key: str) -> str:
    return "live" if key == "live" else hashlib.sha1(key.encode()).hexdigest()[:10]


def _int(q: dict, key: str, default: int | None = None) -> int | None:
    v = (q.get(key) or [None])[0]
    if v is None or v == "":
        return default
    return int(str(v), 0)


def _str(q: dict, key: str) -> str:
    return str((q.get(key) or [""])[0])


def _page(items: list, q: dict, default: int = 200) -> dict:
    off = max(0, _int(q, "offset", 0) or 0)
    lim = max(1, min(MAX_LIST, _int(q, "limit", default) or default))
    return {"total": len(items), "offset": off, "returned": len(items[off:off + lim]), "items": items[off:off + lim]}


def _cut(v, n: int = MAX_STR):
    if isinstance(v, str) and len(v) > n:
        return v[:n] + f"… [{len(v) - n} more chars]"
    return v


def _match(obj: dict, needle: str) -> bool:
    return not needle or needle.lower() in json.dumps(obj, default=str).lower()


# --- notes: one JSON file per session folder (or per capture) --------------------------------------------

class Notes:
    lock = threading.Lock()
    listeners: list = []                                 # called with the notes path that changed

    @classmethod
    def get(cls, path: str) -> list[dict]:
        if not path:
            return []
        with cls.lock:
            try:
                with open(path, encoding="utf-8") as fh:
                    return json.load(fh)
            except (OSError, ValueError):
                return []

    @classmethod
    def _write(cls, path: str, notes: list) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(notes, fh, indent=1, ensure_ascii=False)
        os.replace(tmp, path)

    @classmethod
    def add(cls, path: str, title: str, text: str, severity: str = "info", author: str = "AI") -> dict:
        notes = cls.get(path)
        note = {"id": max((n["id"] for n in notes), default=0) + 1,
                "time": dt.datetime.now().isoformat(timespec="seconds"), "author": author[:40],
                "title": title.strip()[:200] or "Note", "severity": severity if severity in SEVERITIES else "info",
                "text": text.strip()[:30000]}
        with cls.lock:
            cls._write(path, notes + [note])
        cls._changed(path)
        return note

    @classmethod
    def delete(cls, path: str, note_id: int) -> None:
        notes = [n for n in cls.get(path) if n["id"] != note_id]
        with cls.lock:
            cls._write(path, notes)
        cls._changed(path)

    @classmethod
    def _changed(cls, path: str) -> None:
        for cb in list(cls.listeners):
            try:
                cb(path)
            except Exception:
                pass


def capture_notes_path(capture: str) -> str:
    """Notes of a capture opened in the GUI: kept by the SHA-256 of the file, in the user's data folder."""
    h = hashlib.sha256()
    try:
        with open(capture, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        h.update(capture.encode())
    base = os.environ.get("APPDATA") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "NetLens", "notes", f"{h.hexdigest()}.json")


# --- the API ---------------------------------------------------------------------------------------------

class Api:
    """sources() returns {key: {"label", "report", "events" (callable -> list of dicts), "dir", "notes", "live"}}"""

    def __init__(self, sources: Callable[[], dict[str, dict]]):
        self.sources = sources

    def _all(self) -> dict[str, dict]:
        return {entry_id(k): dict(v, key=k) for k, v in list(self.sources().items())}

    def list_sessions(self) -> dict:
        out = []
        for sid, e in self._all().items():
            rep = e.get("report") or (_load_report(e["dir"]) if e.get("dir") else {}) or {}
            tree = rep.get("tree") or {}
            out.append({"id": sid, "label": e.get("label"), "live": bool(e.get("live")), "mode": rep.get("mode"),
                        "verdict": rep.get("verdict"), "score": rep.get("score"),
                        "families": tree.get("families") or sorted({f for a in rep.get("actors", [])
                                                                     for f in a.get("families", [])}),
                        "samples": [os.path.basename(s.get("path", "")) for s in rep.get("samples") or []],
                        "start": (rep.get("capture") or {}).get("start"),
                        "duration_s": (rep.get("capture") or {}).get("duration_s"),
                        "notes": len(Notes.get(e.get("notes", "")))})
        return {"netlens": __version__, "sessions": out}

    def _entry(self, sid: str) -> dict:
        e = self._all().get(sid)
        if e is None:
            raise KeyError(f"no session with id {sid}")
        if e.get("report") is None and e.get("dir"):
            e["report"] = _load_report(e["dir"])
            if e["report"] is None:
                raise KeyError(f"cannot read the report of session {sid}")
        return e

    def part(self, sid: str, part: str, q: dict) -> dict:
        e = self._entry(sid)
        rep = e["report"]
        flt = _str(q, "filter")
        if part == "summary":
            return {"label": e.get("label"), "live": bool(e.get("live")), "source": rep.get("source"),
                    "mode": rep.get("mode"), "verdict": rep.get("verdict"), "score": rep.get("score"),
                    "capture": rep.get("capture"), "samples": rep.get("samples"), "tree": rep.get("tree"),
                    "notes_from_netlens": rep.get("notes"),
                    "top_actors": [{k: a.get(k) for k in ("actor", "score", "verdict", "families", "behaviors")}
                                   for a in (rep.get("actors") or [])[:10]],
                    "process_mode": rep.get("process_mode"), "stats": rep.get("stats")}
        if part == "processes":
            items = [p for p in rep.get("processes") or [] if _match(p, flt)]
            if _str(q, "tree") in ("1", "true"):
                items = [p for p in items if p.get("in_tree")]
            return _page(items, q)
        if part == "flows":
            items = [{k: _cut(v, 600) for k, v in f.items()} for f in rep.get("flows") or [] if _match(f, flt)]
            return _page(items, q)
        if part == "http":
            items = [{k: _cut(v) for k, v in h.items()} for h in rep.get("http") or [] if _match(h, flt)]
            return _page(items, q, 100)
        if part == "dns":
            return _page([d for d in rep.get("dns") or [] if _match(d, flt)], q, 300)
        if part == "detections":
            actor = _str(q, "actor").lower()
            items = [a for a in rep.get("actors") or [] if not actor or actor in a.get("actor", "").lower()]
            return _page(items, q, 50)
        if part == "events":
            evs = e["events"]() if callable(e.get("events")) else []
            typ = _str(q, "type")
            actor = _str(q, "actor").lower()
            items = [{**ev, "fields": {k: _cut(v, 800) for k, v in (ev.get("fields") or {}).items()}} for ev in evs
                     if (not typ or ev.get("type") == typ) and (not actor or actor in str(ev.get("actor", "")).lower())
                     and _match(ev, flt)]
            types: dict[str, int] = {}
            for ev in evs:
                types[ev.get("type", "?")] = types.get(ev.get("type", "?"), 0) + 1
            return {"types": types, **_page(items, q, 100)}
        if part == "memory":
            out = []
            for p in rep.get("processes") or []:
                for f in p.get("findings") or []:
                    out.append({"process": p.get("label"), "in_tree": p.get("in_tree"), **f})
            return {"findings": out}
        if part == "iocs":
            return {"iocs": rep.get("iocs"), "artifacts": rep.get("artifacts"), "decoded": rep.get("decoded")}
        if part == "tasks":
            return {"tasks": rep.get("tasks")}
        if part == "antivm":
            return rep.get("antivm") or {"checks": [], "strings": [], "exposure": [], "products": []}
        if part == "log":
            lines = rep.get("log") or []
            if not lines and e.get("dir"):
                try:
                    with open(os.path.join(e["dir"], "session.log"), encoding="utf-8", errors="replace") as fh:
                        lines = fh.read().splitlines()
                except OSError:
                    lines = []
            lines = [" ".join(map(str, x)) if isinstance(x, (list, tuple)) else str(x) for x in lines]
            lines = [ln for ln in lines if not flt or flt.lower() in ln.lower()]
            tail = max(1, min(2000, _int(q, "tail", 300) or 300))
            return {"total": len(lines), "lines": lines[-tail:]}
        if part == "dumps":
            return {"dumps": self._dumps(e)}
        if part == "dump":
            return self._dump_bytes(e, q)
        if part == "notes":
            return {"notes": Notes.get(e.get("notes", ""))}
        raise KeyError(f"unknown part {part}")

    @staticmethod
    def _dumps(e: dict) -> list[dict]:
        folder = os.path.join(e["dir"], "dumps") if e.get("dir") else ""
        known = {}
        for p in (e["report"].get("processes") or []):
            for f in p.get("findings") or []:
                if f.get("dump"):
                    known[os.path.basename(f["dump"].replace("\\", "/"))] = {"process": p.get("label"), "kind": f.get("kind"),
                                                                             "analysis": f.get("analysis"),
                                                                             "config": f.get("config")}
        out = []
        if folder and os.path.isdir(folder):
            for fn in sorted(os.listdir(folder)):
                path = os.path.join(folder, fn)
                out.append({"name": fn, "size": os.path.getsize(path), **known.get(fn, {})})
        return out

    @staticmethod
    def _dump_bytes(e: dict, q: dict) -> dict:
        name = os.path.basename(_str(q, "name"))
        if not name or not e.get("dir"):
            raise ValueError("give the name of a dump (see the dumps part)")
        path = os.path.join(e["dir"], "dumps", name)
        off = max(0, _int(q, "offset", 0) or 0)
        size = max(1, min(MAX_BYTES, _int(q, "size", 256) or 256))
        with open(path, "rb") as fh:
            fh.seek(off)
            data = fh.read(size)
        rows = [f"{off + i:08x}  {data[i:i + 16].hex(' '):<47}  "
                + "".join(chr(b) if 32 <= b < 127 else "." for b in data[i:i + 16]) for i in range(0, len(data), 16)]
        return {"name": name, "offset": off, "size": len(data), "hex": data.hex(), "dump": "\n".join(rows)}

    @staticmethod
    def rules(q: dict) -> dict:
        from .rules import RuleSet
        rs = RuleSet()
        rid = _str(q, "id")
        if rid:
            r = next((r for r in rs.rules if r.id == rid), None)
            if r is None:
                raise KeyError(f"no rule {rid}")
            text = open(RuleSet.default_path(), encoding="utf-8").read()
            m = re.search(rf"^  - id: {re.escape(rid)}\n(?:(?!^  - id: |^  # ---).*\n?)*", text, re.M)
            return {"rule": {"id": r.id, "name": r.name, "events": r.events, "score": r.score, "severity": r.severity,
                             "role": r.role, "family": r.family}, "yaml": (m.group(0) if m else "").rstrip()}
        return {"file": "netlens/rules/default.yaml",
                "rules": [{"id": r.id, "name": r.name, "events": r.events, "score": r.score, "severity": r.severity,
                           "family": r.family} for r in rs.rules],
                "lists": {k: v[:200] for k, v in rs.lists.items()}}

    def add_note(self, sid: str, body: dict) -> dict:
        e = self._entry(sid)
        if not e.get("notes"):
            raise ValueError("this session has no folder for notes")
        return {"note": Notes.add(e["notes"], str(body.get("title", "")), str(body.get("text", "")),
                                  str(body.get("severity", "info")), str(body.get("author", "AI")))}


class _Handler(BaseHTTPRequestHandler):
    server_version = "NetLens-AI-bridge"
    bridge: "Bridge"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, obj) -> None:
        body = json.dumps(obj, default=str, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _auth(self) -> bool:
        b = self.bridge
        if self.client_address[0] != b.allowed_client:
            self._send(403, {"error": f"client address {self.client_address[0]} not allowed (the bridge accepts only "
                                      f"{b.allowed_client}: set the AI machine address in NetLens)"})
            return False
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), f"Bearer {b.token}".encode()):
            self._send(401, {"error": "missing or wrong token"})
            return False
        return True

    def _route(self):
        u = urllib.parse.urlsplit(self.path)
        return [p for p in u.path.split("/") if p], urllib.parse.parse_qs(u.query)

    def do_GET(self):
        if not self._auth():
            return
        parts, q = self._route()
        api = self.bridge.api
        try:
            if parts == ["api", "sessions"]:
                return self._send(200, api.list_sessions())
            if parts == ["api", "rules"]:
                return self._send(200, api.rules(q))
            if len(parts) == 4 and parts[:2] == ["api", "sessions"]:
                return self._send(200, api.part(parts[2], parts[3], q))
            self._send(404, {"error": "unknown endpoint"})
        except KeyError as e:
            self._send(404, {"error": str(e).strip("'\"")})
        except (ValueError, OSError) as e:
            self._send(400, {"error": str(e)})
        except Exception as e:
            self._send(500, {"error": f"{type(e).__name__}: {e}"})

    def do_POST(self):
        if not self._auth():
            return
        parts, _q = self._route()
        try:
            n = min(int(self.headers.get("Content-Length", "0")), 64 * 1024)
            body = json.loads(self.rfile.read(n) or b"{}")
            if len(parts) == 4 and parts[:2] == ["api", "sessions"] and parts[3] == "notes" and isinstance(body, dict):
                return self._send(200, self.bridge.api.add_note(parts[2], body))
            self._send(404, {"error": "unknown endpoint"})
        except KeyError as e:
            self._send(404, {"error": str(e).strip("'\"")})
        except (ValueError, OSError) as e:
            self._send(400, {"error": str(e)})


class Bridge:
    def __init__(self, sources: Callable[[], dict[str, dict]], host: str, port: int, token: str,
                 allowed_client: str, log: Callable[[str], None] | None = None):
        if not allowed_client.strip():
            raise ValueError("the address of the AI machine is required: only it may use the bridge")
        self.api = Api(sources)
        self.host, self.port = host, port
        self.token = token or new_token()
        self.allowed_client = allowed_client.strip()
        self.log = log or (lambda m: None)
        self.httpd: ThreadingHTTPServer | None = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> None:
        handler = type("Handler", (_Handler,), {"bridge": self})
        self.httpd = ThreadingHTTPServer((self.host, self.port), handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True, name="ai-bridge").start()
        try:                                             # a live session never diverts the bridge traffic
            from .live.diverter import PASSTHROUGH
            PASSTHROUGH.add((self.port, self.allowed_client))
        except Exception:
            pass
        self.log(f"AI bridge listening on {self.url} (only {self.allowed_client} may connect)")

    def stop(self) -> None:
        try:
            from .live.diverter import PASSTHROUGH
            PASSTHROUGH.discard((self.port, self.allowed_client))
        except Exception:
            pass
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None

    def client_config(self) -> dict:
        return {"url": self.url, "token": self.token}


def saved_sessions(base: str | None = None, limit: int = 30) -> dict[str, dict]:
    """Session folders saved on disk (Documents\\NetLens\\session_*), newest first; reports are loaded on demand."""
    from .live.session import default_dir
    base = base or os.path.dirname(default_dir())
    out = {}
    try:
        names = sorted((n for n in os.listdir(base) if os.path.isfile(os.path.join(base, n, "report.json"))),
                       reverse=True)[:limit]
    except OSError:
        return out
    for n in names:
        d = os.path.join(base, n)
        out[d] = {"label": n, "report": None, "dir": d, "notes": os.path.join(d, "ai_notes.json"), "live": False,
                  "events": (lambda d=d: _load_events(d))}
    return out


_REPORTS: dict[str, tuple[float, dict]] = {}


def _load_report(folder: str) -> dict | None:
    path = os.path.join(folder, "report.json")
    try:
        mtime = os.path.getmtime(path)
        cached = _REPORTS.get(path)
        if cached and cached[0] == mtime:
            return cached[1]
        with open(path, encoding="utf-8") as fh:
            rep = json.load(fh)
        _REPORTS[path] = (mtime, rep)
        return rep
    except (OSError, ValueError):
        return None


def _load_events(folder: str) -> list[dict]:
    try:
        with open(os.path.join(folder, "events.json"), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return []


def events_of(analyzer) -> list[dict]:
    return [{"type": e.type, "time": e.time, "actor": e.actor, "dest": e.dest, "summary": e.summary,
             "fields": e.fields} for e in getattr(analyzer, "events", [])]


def local_addresses() -> list[str]:
    import socket
    out = []
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if not ip.startswith("127.") and ip not in out:
                out.append(ip)
    except OSError:
        pass
    return out or ["127.0.0.1"]
