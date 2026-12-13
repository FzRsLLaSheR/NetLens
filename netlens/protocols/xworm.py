"""XWorm traffic: "<length>\\0<AES-128-ECB(MD5(key)) block>" messages, fields joined by a separator such as
<Xwormmm>. With the key (from the configuration read in memory, or a builder default) the messages read in
clear: INFO (victim registration), PING! (heartbeat with the active window title), the plugin requests..."""
from __future__ import annotations

import hashlib
import re

FRAME = re.compile(rb"(\d{1,8})\x00")
# keys the builders ship with, tried when no configuration was read from memory
DEFAULT_KEYS = ["<123456789>", "<666777888>"]
COMMAND = re.compile(rb"^[A-Za-z!]{2,24}(<[^>]{2,40}>|$)")


def frames(data: bytes, limit: int = 400) -> list[bytes]:
    out, i = [], 0
    while i < len(data) and len(out) < limit:
        m = FRAME.match(data, i)
        if not m:
            break
        n = int(m.group(1))
        out.append(data[m.end():m.end() + n])
        i = m.end() + n
    return out


def _decrypt(key: bytes, data: bytes) -> bytes | None:
    if not data or len(data) % 16:
        return None
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    out = d.update(data) + d.finalize()
    pad = out[-1]
    if 0 < pad <= 16 and out.endswith(bytes([pad]) * pad):
        out = out[:-pad]
    return out


def repeated_blocks(msgs: list[bytes]) -> int:
    """16-byte blocks seen more than once across messages: the mark of a block cipher in ECB mode (the same
    header encrypted the same way every time)."""
    seen: dict[bytes, int] = {}
    for m in msgs:
        for b in {m[i:i + 16] for i in range(0, len(m) - len(m) % 16, 16)}:
            seen[b] = seen.get(b, 0) + 1
    return sum(1 for c in seen.values() if c > 1)


def decrypt_stream(up: bytes, down: bytes, keys: list[str]) -> dict | None:
    """{"key", "separator", "up": [plaintexts], "down": [...]} when one of the keys opens the messages."""
    fu, fd = frames(up), frames(down)
    if not fu and not fd:
        return None
    for k in list(dict.fromkeys(keys + DEFAULT_KEYS)):
        aes = hashlib.md5(k.encode()).digest()
        probe = [_decrypt(aes, m) for m in (fu + fd)[:4]]
        if not any(p and COMMAND.match(p) for p in probe):
            continue
        res = {"key": k, "up": [], "down": [], "separator": ""}
        for name, msgs in (("up", fu), ("down", fd)):
            for m in msgs:
                p = _decrypt(aes, m)
                if p is not None:
                    res[name].append(p)
        sep = re.search(rb"^[A-Za-z!]{2,24}(<[^>]{2,40}>)", b"\n".join(res["up"] + res["down"]), re.M)
        res["separator"] = sep.group(1).decode("latin-1") if sep else ""
        return res
    return None


def command(p: bytes, sep: str) -> str:
    return p.split(sep.encode())[0][:24].decode("latin-1", "replace") if sep else p[:24].decode("latin-1", "replace")
