"""TLS ClientHello / ServerHello: SNI, version, ALPN, JA3, JA4, JA3S, certificate names (TLS <= 1.2)."""
from __future__ import annotations

import hashlib
import struct

GREASE = {0x0a0a + 0x1010 * i for i in range(16)}


def is_tls(data: bytes) -> bool:
    return len(data) >= 6 and data[0] == 0x16 and data[1] == 3 and data[2] <= 4


def is_record(data: bytes) -> bool:
    """A TLS record header near the start (application data, alert, change cipher spec)."""
    for i in range(3):
        b = data[i:i + 3]
        if len(b) == 3 and b[0] in (0x14, 0x15, 0x16, 0x17) and b[1] == 3 and b[2] <= 4:
            return True
    return False


def _records(data: bytes):
    """Concatenated handshake bytes of the first records."""
    out = bytearray()
    pos = 0
    while pos + 5 <= len(data) and data[pos] == 0x16 and len(out) < 1 << 16:
        n = struct.unpack(">H", data[pos + 3:pos + 5])[0]
        out += data[pos + 5:pos + 5 + n]
        pos += 5 + n
    return bytes(out)


def _ext(body: bytes, pos: int):
    exts = []
    if pos + 2 > len(body):
        return exts
    end = pos + 2 + struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2
    while pos + 4 <= min(end, len(body)):
        t, n = struct.unpack(">HH", body[pos:pos + 4])
        exts.append((t, body[pos + 4:pos + 4 + n]))
        pos += 4 + n
    return exts


def client_hello(data: bytes) -> dict | None:
    hs = _records(data)
    if len(hs) < 42 or hs[0] != 1:
        return None
    body = hs[4:4 + int.from_bytes(hs[1:4], "big")]
    try:
        version = struct.unpack(">H", body[0:2])[0]
        pos = 34
        pos += 1 + body[pos]                                    # session id
        n = struct.unpack(">H", body[pos:pos + 2])[0]
        ciphers = [struct.unpack(">H", body[pos + 2 + i:pos + 4 + i])[0] for i in range(0, n, 2)]
        pos += 2 + n
        pos += 1 + body[pos]                                    # compression
        exts = _ext(body, pos)
    except (struct.error, IndexError):
        return None
    info = {"version": version, "sni": "", "alpn": [], "ciphers": ciphers, "extensions": [t for t, _ in exts]}
    curves, points, sigalgs, versions = [], [], [], []
    for t, v in exts:
        try:
            if t == 0 and len(v) > 5:
                info["sni"] = v[5:5 + struct.unpack(">H", v[3:5])[0]].decode("latin-1").lower()
            elif t == 10:
                curves = [struct.unpack(">H", v[2 + i:4 + i])[0] for i in range(0, struct.unpack(">H", v[:2])[0], 2)]
            elif t == 11:
                points = list(v[1:1 + v[0]])
            elif t == 13:
                sigalgs = [struct.unpack(">H", v[2 + i:4 + i])[0] for i in range(0, struct.unpack(">H", v[:2])[0], 2)]
            elif t == 16:
                p = 2
                while p < len(v):
                    info["alpn"].append(v[p + 1:p + 1 + v[p]].decode("latin-1"))
                    p += 1 + v[p]
            elif t == 43:
                versions = [struct.unpack(">H", v[1 + i:3 + i])[0] for i in range(0, v[0], 2)]
        except (struct.error, IndexError):
            pass
    g = lambda xs: [x for x in xs if x not in GREASE]
    ja3 = ",".join([str(version), "-".join(map(str, g(ciphers))), "-".join(map(str, g(info["extensions"]))),
                    "-".join(map(str, g(curves))), "-".join(map(str, points))])
    info["ja3"] = hashlib.md5(ja3.encode()).hexdigest()
    info["ja4"] = _ja4(version, info, g(ciphers), g(info["extensions"]), g(sigalgs), g(versions))
    return info


def _ja4(version, info, ciphers, exts, sigalgs, versions):
    v = max(versions) if versions else version
    ver = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}.get(v, "00")
    alpn = info["alpn"][0] if info["alpn"] else ""
    a = (alpn[0] + alpn[-1]) if alpn else "00"
    head = f"t{ver}{'d' if info['sni'] else 'i'}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{a}"
    c = ",".join(f"{x:04x}" for x in sorted(ciphers))
    e = ",".join(f"{x:04x}" for x in sorted(x for x in exts if x not in (0, 16)))
    if sigalgs:
        e += "_" + ",".join(f"{x:04x}" for x in sigalgs)
    h = lambda s: hashlib.sha256(s.encode()).hexdigest()[:12] if s else "000000000000"
    return f"{head}_{h(c)}_{h(e)}"


def server_hello(data: bytes) -> dict | None:
    hs = _records(data)
    if len(hs) < 42 or hs[0] != 2:
        return None
    out = {}
    try:
        n = int.from_bytes(hs[1:4], "big")
        body = hs[4:4 + n]
        version = struct.unpack(">H", body[0:2])[0]
        pos = 34
        pos += 1 + body[pos]
        cipher = struct.unpack(">H", body[pos:pos + 2])[0]
        exts = _ext(body, pos + 3)
        out["cipher"] = cipher
        out["ja3s"] = hashlib.md5(f"{version},{cipher},{'-'.join(str(t) for t, _ in exts)}".encode()).hexdigest()
        for t, v in exts:
            if t == 43 and len(v) == 2:
                version = struct.unpack(">H", v)[0]
        out["version"] = version
        # TLS 1.2 and older: the certificate follows in clear
        rest = hs[4 + n:]
        if rest[:1] == b"\x0b":
            out["cert_names"] = _cert_names(rest[4:4 + int.from_bytes(rest[1:4], "big")])
    except (struct.error, IndexError):
        pass
    return out


def _cert_names(cert_msg: bytes) -> dict:
    """Subject/issuer CN of the leaf certificate, with a light DER walk (no crypto library)."""
    try:
        first = int.from_bytes(cert_msg[3:6], "big")
        der = cert_msg[6:6 + first]
    except IndexError:
        return {}
    cns = []
    oid_cn = b"\x06\x03\x55\x04\x03"
    pos = 0
    while True:
        pos = der.find(oid_cn, pos)
        if pos < 0 or len(cns) >= 2:
            break
        p = pos + len(oid_cn)
        n = der[p + 1]
        cns.append(der[p + 2:p + 2 + n].decode("latin-1", "replace"))
        pos = p
    out = {}
    if cns:
        out["issuer"] = cns[0]
    if len(cns) > 1:
        out["subject"] = cns[1]
    if len(cns) == 2 and cns[0] == cns[1]:
        out["self_signed"] = True
    return out
