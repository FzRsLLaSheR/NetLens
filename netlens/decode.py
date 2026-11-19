"""Light decoding of what malware puts on the wire: base64 / hex / url-encoded values, file magics, strings.

A decoded value is kept only when it is plausible (readable text or a known file format): many plain words and
hex tokens are also valid base64 and would otherwise produce garbage.
"""
from __future__ import annotations

import base64
import binascii
import math
import re
import urllib.parse
from collections import Counter

MAGICS = [
    (b"MZ", "pe"), (b"PK\x03\x04", "zip"), (b"Rar!", "rar"), (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b", "gzip"), (b"%PDF", "pdf"), (b"\xd0\xcf\x11\xe0", "ole"), (b"\xff\xd8\xff", "jpeg"),
    (b"\x89PNG", "png"), (b"GIF8", "gif"), (b"BM", "bmp"), (b"SQLite format 3", "sqlite"),
    (b"\x7fELF", "elf"), (b"MSCF", "cab"), (b"ITSF", "chm"), (b"L\x00\x00\x00\x01\x14\x02", "lnk"),
    (b"{\\rtf", "rtf"), (b"<?xml", "xml"),
]
TEXT_TYPES = [
    (re.compile(rb"^\s*(<!doctype html|<html)", re.I), "html"),
    (re.compile(rb"^\s*[\[{]"), "json"),
    (re.compile(rb"(?i)(powershell|iex\s*\(|invoke-expression|frombase64string|new-object\s+net\.webclient)"), "powershell"),
    (re.compile(rb"(?i)(wscript\.|activexobject|eval\(|function\s*\(|var\s+\w+\s*=|document\.write)"), "script"),
    (re.compile(rb"(?i)^(@echo off|set\s+\w+=)"), "batch"),
]
B64_RE = re.compile(rb"^[A-Za-z0-9+/_-]{8,}={0,2}$")
B64_FIND = re.compile(rb"[A-Za-z0-9+/]{24,}={0,2}")
HEX_RE = re.compile(rb"^(?:[0-9a-fA-F]{2}){8,}$")


def magic(data: bytes) -> str:
    for sig, name in MAGICS:
        if data.startswith(sig):
            if name == "pe" and not _real_pe(data):
                continue
            if name == "bmp" and len(data) < 26:
                continue
            return name
    return ""


def _real_pe(data: bytes) -> bool:
    if len(data) < 0x40:
        return len(data) >= 2                      # truncated transfer: trust the MZ
    off = int.from_bytes(data[0x3c:0x40], "little")
    return off + 4 > len(data) or data[off:off + 4] == b"PE\0\0"


def pe_kind(data: bytes) -> str:
    """'dll' or 'exe' for a PE, '' otherwise."""
    if magic(data) != "pe" or len(data) < 0x40:
        return ""
    off = int.from_bytes(data[0x3c:0x40], "little")
    if off + 24 > len(data):
        return "exe"
    chars = int.from_bytes(data[off + 22:off + 24], "little")
    return "dll" if chars & 0x2000 else "exe"


def text_type(data: bytes) -> str:
    head = data[:4096]
    for rx, name in TEXT_TYPES:
        if rx.search(head):
            return name
    return ""


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(32 <= b < 127 or b in (9, 10, 13) for b in data) / len(data)


def is_text(data: bytes) -> bool:
    if not data:
        return False
    try:
        s = data.decode("utf-8")
        return sum(c.isprintable() or c in "\r\n\t" for c in s) / max(len(s), 1) > 0.95
    except UnicodeDecodeError:
        return printable_ratio(data) > 0.95


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def try_b64(value: bytes) -> bytes | None:
    v = value.strip()
    if not B64_RE.match(v) or len(v) < 8:
        return None
    # plain words are valid base64 too: real encoded data mixes cases and usually has digits
    letters = sum(c.isalpha() for c in v.decode())
    if v.isalpha() and (v.islower() or v.isupper()):
        return None
    if HEX_RE.match(v):
        return None
    if letters == len(v.rstrip(b"=")) and len(v) < 16:
        return None
    try:
        alt = b"-_" in v or b"_" in v or b"-" in v
        raw = (base64.urlsafe_b64decode if alt else base64.b64decode)(v + b"=" * (-len(v) % 4))
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    if magic(raw) or (is_text(raw) and len(raw) >= 4):
        return raw
    return None


def decode_value(value: bytes, depth: int = 0) -> tuple[str, bytes] | None:
    """('base64'|'hex'|'url', decoded) for an encoded value that decodes to something meaningful."""
    raw = try_b64(value)
    if raw is not None:
        if depth < 2:
            inner = decode_value(raw, depth + 1)
            if inner:
                return "base64+" + inner[0], inner[1]
        return "base64", raw
    v = value.strip()
    if HEX_RE.match(v) and len(v) >= 16:
        raw = binascii.unhexlify(v)
        if magic(raw) or is_text(raw):
            return "hex", raw
    if b"%" in v and re.search(rb"%[0-9a-fA-F]{2}", v):
        raw = urllib.parse.unquote_to_bytes(v)
        if raw != v and is_text(raw):
            return "url", raw
    return None


def find_b64_blobs(data: bytes, limit: int = 20) -> list[bytes]:
    """Decoded base64 runs embedded in a larger body."""
    out = []
    for m in B64_FIND.finditer(data[:1 << 20]):
        raw = try_b64(m.group(0))
        if raw is not None:
            out.append(raw)
            if len(out) >= limit:
                break
    return out


def strings(data: bytes, minlen: int = 6, limit: int = 200) -> list[str]:
    out = [m.group(0).decode() for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, data[:1 << 20])]
    out += [m.group(0).decode("utf-16le") for m in
            re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % minlen, data[:1 << 20])]
    return out[:limit]


def preview(data: bytes, n: int = 160, newlines: bool = False) -> str:
    s = data[:n].decode("latin-1")
    if newlines:
        s = s.replace("\r\n", "\n")
    s = "".join(c if 32 <= ord(c) < 127 or (newlines and c in "\n\t") else "." for c in s)
    return s + ("…" if len(data) > n else "")
