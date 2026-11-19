"""Profile of a TCP stream nobody recognised: framing, delimiters, encryption, heartbeat."""
from __future__ import annotations

import re
from statistics import mean, pstdev

from .. import decode

ASCII_LEN_NUL = re.compile(rb"^(\d{1,9})\x00")
DELIMS = [b"|'|'|", b"|\x1e\x1e\x1f|", b"<Xwormmm>", b"<EOF>", b"|Ghost|", b"[endof]", b"\x00\x00\x00\x00|",
          b"ll|", b"|\x00|"]


def _fields(data: bytes, delim: bytes) -> list[str]:
    """Readable values between the delimiters (clear-text registration of a RAT: user, host, OS, version...)."""
    out = []
    for part in data.split(delim):
        part = part.strip(b"\0")
        if len(part) >= 4 and part[1:2] == b"\0" and part[3:4] == b"\0":
            text = part.decode("utf-16le", "ignore")
        else:
            text = part.decode("latin-1")
        text = re.sub(r"[^\x20-\x7e]+", " ", text).strip()
        if len(text) >= 2 and sum(c.isalnum() for c in text) >= 2:
            out.append(text[:120])
        if len(out) >= 30:
            break
    return out


def messages(direction, events, up: bool) -> list[bytes]:
    """Splits the reassembled stream back into the payloads of the single packets (good enough to see
    message headers and sizes)."""
    data = direction.data
    out, pos = [], 0
    for _, n in events:
        if (n > 0) != up:
            continue
        n = abs(n)
        if pos >= len(data):
            break
        out.append(data[pos:pos + n])
        pos += n
    return out


def profile(flow) -> dict:
    up, down = flow.up.data, flow.down.data
    msgs_up = messages(flow.up, flow.events, True)
    msgs_down = messages(flow.down, flow.events, False)
    info = {
        "first_up": decode.preview(up, 48), "first_down": decode.preview(down, 48),
        "first_up_hex": up[:16].hex(), "first_down_hex": down[:16].hex(),
        "entropy_up": round(decode.entropy(up[:65536]), 2), "entropy_down": round(decode.entropy(down[:65536]), 2),
        "printable_up": round(decode.printable_ratio(up[:4096]), 2),
        "msgs_up": len(msgs_up), "msgs_down": len(msgs_down),
        "framing": "", "delimiters": [], "header": "", "heartbeat": 0.0,
    }
    # length-prefixed in clear ASCII, terminated by NUL ("123\0..."): njRAT / XWorm family style
    hits = sum(1 for m in msgs_up + msgs_down if ASCII_LEN_NUL.match(m))
    if hits >= 2 or (hits and ASCII_LEN_NUL.match(up)):
        info["framing"] = "ascii-length-nul"
    else:
        # binary length prefix: the first 4 bytes of a message carry its size
        good = 0
        for m in (msgs_up + msgs_down)[:50]:
            if len(m) >= 8:
                for order in ("little", "big"):
                    n = int.from_bytes(m[:4], order)
                    if 0 < n <= len(m) and len(m) - n <= 8:
                        good += 1
                        break
        if good >= 3:
            info["framing"] = "binary-length"
    sample = up[:65536] + down[:65536]
    found = [d for d in DELIMS if sample.count(d) >= 2]
    info["delimiters"] = [d.decode("latin-1").encode("unicode_escape").decode() for d in found]
    info["fields"] = _fields(up[:8192], found[0]) if found else []
    # a constant header at the start of the messages
    heads = [m[:4] for m in msgs_up + msgs_down if len(m) >= 4]
    if len(heads) >= 4:
        common = max(set(heads), key=heads.count)
        if heads.count(common) >= 0.6 * len(heads):
            info["header"] = common.hex()
    # periodic small client packets (keep-alive / heartbeat) on a long connection
    times = [t for t, n in flow.events if n > 0]
    if len(times) >= 5:
        gaps = [b - a for a, b in zip(times, times[1:]) if b - a > 0.5]
        if len(gaps) >= 4:
            m = mean(gaps)
            if m >= 2 and pstdev(gaps) / m < 0.3:
                info["heartbeat"] = round(m, 1)
    return info
