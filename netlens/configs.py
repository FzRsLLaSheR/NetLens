"""Configurations of well-known implants found in memory dumps (read only, never executed).

Cobalt Strike: the beacon keeps its settings as a table of (id, type, length, value) entries, XOR-encoded with
0x2e (4.x) or 0x69 (3.x), or in clear once decoded in memory. The table gives the C2 servers, the beacon type,
sleep time, user agent, pipe name and the license watermark.

XWorm (.NET): the settings are base64 strings in the user-string heap, encrypted with AES-ECB. The key is the MD5
of the mutex (a 16-character string kept in clear next to them), laid out twice in a 32-byte key. Decrypted they
give host, port, the traffic key, the field separator, the version / group, the install folder and file name.
"""
from __future__ import annotations

import base64
import hashlib
import re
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


def dotnet_user_strings(data: bytes, limit: int = 4000) -> list[str]:
    """The user strings (#US heap) of a .NET image, from a file or from a memory dump (mapped layout)."""
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
        dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        if not dd.VirtualAddress:
            return []
    except Exception:
        return []

    def at(rva: int, n: int) -> bytes:
        for off in (rva, _file_offset(pe, rva)):      # memory dump first, then file layout
            if off is not None and 0 <= off < len(data):
                b = data[off:off + n]
                if len(b) == n:
                    yield b
    for cor in at(dd.VirtualAddress, 72):
        md_rva, md_size = struct.unpack_from("<II", cor, 8)
        for md in at(md_rva, md_size):
            if md[:4] != b"BSJB":
                continue
            try:
                return _us_heap(md, limit)
            except (struct.error, ValueError, IndexError):
                continue
    return []


def _file_offset(pe, rva: int):
    try:
        return pe.get_offset_from_rva(rva)
    except Exception:
        return None


def _us_heap(md: bytes, limit: int) -> list[str]:
    vlen = struct.unpack_from("<I", md, 12)[0]
    off = 16 + vlen
    _flags, n = struct.unpack_from("<HH", md, off)
    off += 4
    us = None
    for _ in range(n):
        so, ss = struct.unpack_from("<II", md, off)
        off += 8
        end = md.index(b"\0", off)
        name = md[off:end]
        off = (end + 4) & ~3
        if name == b"#US":
            us = md[so:so + ss]
    if not us:
        return []
    out, i = [], 1
    while i < len(us) and len(out) < limit:
        b = us[i]
        if b & 0x80 == 0:
            ln, i = b, i + 1
        elif b & 0xC0 == 0x80:
            ln, i = ((b & 0x3F) << 8) | us[i + 1], i + 2
        else:
            ln, i = ((b & 0x1F) << 24) | (us[i + 1] << 16) | (us[i + 2] << 8) | us[i + 3], i + 4
        if ln:
            out.append(us[i:i + ln - 1].decode("utf-16-le", "replace"))
        i += ln
    return out


_B64 = re.compile(r"^[A-Za-z0-9+/]{22,}={0,2}$")
_MUTEX = re.compile(r"^[A-Za-z0-9]{16}$")


def _aes_ecb(key: bytes, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    out = d.update(data) + d.finalize()
    pad = out[-1] if out else 0
    return out[:-pad] if 0 < pad <= 16 and out.endswith(bytes([pad]) * pad) else out


def xworm(data: bytes) -> dict | None:
    strs = dotnet_user_strings(data)
    blobs = []
    for s in strs:
        if _B64.match(s) and len(s) % 4 == 0:
            try:
                raw = base64.b64decode(s)
            except ValueError:
                continue
            if raw and len(raw) % 16 == 0:
                blobs.append(raw)
    if len(blobs) < 4:
        return None
    for mutex in [s for s in strs if _MUTEX.match(s)][:20]:
        h = hashlib.md5(mutex.encode()).digest()
        key = bytearray(32)
        key[0:16], key[15:31] = h, h
        plain = []
        for b in blobs:
            try:
                t = _aes_ecb(bytes(key), b).decode("utf-8")
            except (UnicodeDecodeError, ValueError):
                continue
            if t and t.isprintable():
                plain.append(t)
        if len(plain) < 4:
            continue
        cfg = {"mutex": mutex, "strings": plain[:16]}
        for t in plain:
            if "host" not in cfg and re.match(r"^[A-Za-z0-9.\-]+(,[A-Za-z0-9.\-]+)*$", t) and "." in t \
                    and not t.lower().endswith(".exe"):
                cfg["host"] = t
            elif "port" not in cfg and t.isdigit() and 0 < int(t) < 65536:
                cfg["port"] = int(t)
            elif re.match(r"^<.{2,40}>$", t):
                cfg.setdefault("key", t) if "key" not in cfg else cfg.setdefault("separator", t)
            elif re.search(r"xworm", t, re.I) and "version" not in cfg:
                cfg["version"] = t
            elif t.startswith("%") and t.endswith("%"):
                cfg["install_dir"] = t
            elif t.lower().endswith(".exe") and "usb_name" not in cfg:
                cfg["usb_name"] = t
            elif "install_dir" in cfg and "install_name" not in cfg:
                cfg["install_name"] = t
            elif "https://api.telegram.org" in t or re.match(r"^\d{6,}:[A-Za-z0-9_-]{30,}$", t):
                cfg["telegram"] = t
        if not (cfg.get("host") and cfg.get("key")):
            continue
        return cfg
    return None


def find(data: bytes) -> dict | None:
    """{"family": ..., "config": {...}, "summary": "..."} for the first known configuration found."""
    x = xworm(data) if data[:2] == b"MZ" else None
    if x:
        parts = [f"C2 {x['host']}" + (f":{x['port']}" if x.get("port") else "")]
        if x.get("version"):
            parts.append(f"version/group {x['version']}")
        parts.append(f"key {x['key']}")
        if x.get("separator"):
            parts.append(f"separator {x['separator']}")
        parts.append(f"mutex {x['mutex']}")
        if x.get("install_dir"):
            parts.append(f"install {x['install_dir']}\\{x.get('install_name', '')}")
        if x.get("telegram"):
            parts.append("Telegram notification")
        return {"family": "XWorm", "config": x, "summary": "XWorm: " + ", ".join(parts)}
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
