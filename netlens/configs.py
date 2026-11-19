"""Configurations of well-known implants found in memory dumps (read only, never executed).

Cobalt Strike: the beacon keeps its settings as a table of (id, type, length, value) entries, XOR-encoded with
0x2e (4.x) or 0x69 (3.x), or in clear once decoded in memory. The table gives the C2 servers, the beacon type,
sleep time, user agent, pipe name and the license watermark.
"""
from __future__ import annotations

import struct

CS_FIELDS = {1: "beacon_type", 2: "port", 3: "sleep_ms", 4: "max_get_size", 5: "jitter", 8: "c2_server",
             9: "user_agent", 10: "post_uri", 12: "http_get_header", 15: "pipe_name", 26: "http_get_verb",
             27: "http_post_verb", 29: "spawnto_x86", 30: "spawnto_x64", 37: "watermark", 50: "proxy",
             54: "host_header"}
CS_TYPES = {0: "HTTP", 1: "DNS (hybrid)", 2: "SMB (named pipe)", 4: "TCP", 8: "HTTPS", 16: "TCP bind"}
_HEAD = b"\x00\x01\x00\x01\x00\x02"


def cobalt_strike(data: bytes) -> dict | None:
    for key in (0x2E, 0x69, 0x00):
        pat = bytes(b ^ key for b in _HEAD)
        start = 0
        while True:
            i = data.find(pat, start)
            if i < 0:
                break
            start = i + 1
            cfg = _parse(bytes(b ^ key for b in data[i:i + 0x1000]))
            if cfg and (cfg.get("c2_server") is not None or "pipe_name" in cfg):
                cfg["xor_key"] = f"0x{key:02x}"
                return cfg
    return None


def _parse(blob: bytes) -> dict | None:
    out, off, n = {}, 0, 0
    while off + 6 <= len(blob):
        idx, typ, ln = struct.unpack(">HHH", blob[off:off + 6])
        if idx == 0:
            break
        if typ not in (1, 2, 3) or ln > 0x800 or (typ == 1 and ln != 2) or (typ == 2 and ln != 4):
            return None
        v = blob[off + 6:off + 6 + ln]
        off += 6 + ln
        n += 1
        name = CS_FIELDS.get(idx)
        if not name:
            continue
        if typ == 1:
            out[name] = struct.unpack(">H", v)[0]
        elif typ == 2:
            out[name] = struct.unpack(">I", v)[0]
        else:
            s = v.split(b"\0")[0]
            if name in ("http_get_header",):
                continue
            out[name] = s.decode("latin-1", "replace")[:300]
    if n < 6 or "beacon_type" not in out:
        return None
    out["beacon_type"] = CS_TYPES.get(out["beacon_type"], str(out["beacon_type"]))
    return out


def find(data: bytes) -> dict | None:
    """{"family": ..., "config": {...}, "summary": "..."} for the first known configuration found."""
    cfg = cobalt_strike(data)
    if cfg:
        parts = [f"type {cfg['beacon_type']}"]
        if cfg.get("c2_server"):
            parts.append(f"C2 {cfg['c2_server']}" + (f" port {cfg['port']}" if cfg.get("port") else ""))
        if cfg.get("pipe_name"):
            parts.append(f"pipe {cfg['pipe_name']}")
        if cfg.get("sleep_ms") is not None:
            parts.append(f"sleep {cfg['sleep_ms'] // 1000} s" + (f" jitter {cfg['jitter']}%" if cfg.get("jitter") else ""))
        if cfg.get("spawnto_x64") or cfg.get("spawnto_x86"):
            parts.append(f"spawnto {cfg.get('spawnto_x64') or cfg.get('spawnto_x86')}")
        if cfg.get("watermark") is not None:
            parts.append(f"watermark {cfg['watermark']}")
        return {"family": "Cobalt Strike", "config": cfg, "summary": "Cobalt Strike beacon: " + ", ".join(parts)}
    return None
