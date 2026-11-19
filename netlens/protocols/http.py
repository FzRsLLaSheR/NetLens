"""HTTP/1.x: requests and responses split out of a reassembled TCP stream."""
from __future__ import annotations

import gzip
import zlib
from dataclasses import dataclass, field

METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
MAX_BODY = 8 << 20


@dataclass
class Message:
    start: str
    headers: dict[str, str]
    body: bytes
    body_len: int = 0
    multipart: list[dict] = field(default_factory=list)
    offset: int = 0
    end: int = 0

    def h(self, name: str) -> str:
        return self.headers.get(name.lower(), "")


@dataclass
class Exchange:
    method: str
    uri: str
    host: str
    request: Message
    response: Message | None = None

    @property
    def status(self) -> int:
        if not self.response:
            return 0
        parts = self.response.start.split()
        return int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0

    @property
    def url(self) -> str:
        return self.uri if self.uri.startswith("http") else f"http://{self.host}{self.uri}"


def looks_like_request(data: bytes) -> bool:
    return data.startswith(METHODS)


def _read_message(data: bytes, pos: int, is_request: bool):
    start = pos
    # some clients (NetSupport, home-made bots) end lines with a bare \n
    end, sep = data.find(b"\r\n\r\n", pos, pos + 65536), 4
    alt = data.find(b"\n\n", pos, pos + 65536)
    if alt >= 0 and (end < 0 or alt < end):
        end, sep = alt, 2
    if end < 0:
        return None, len(data)
    head = [x.rstrip("\r") for x in data[pos:end].decode("latin-1").split("\n")]
    headers = {}
    for line in head[1:]:
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    pos = end + sep
    body = b""
    if "chunked" in headers.get("transfer-encoding", "").lower():
        out = bytearray()
        while pos < len(data):
            nl = data.find(b"\r\n", pos)
            if nl < 0:
                break
            try:
                size = int(data[pos:nl].split(b";")[0], 16)
            except ValueError:
                break
            pos = nl + 2
            if size == 0:
                nl = data.find(b"\r\n\r\n", pos - 2)
                pos = nl + 4 if nl >= 0 else len(data)
                break
            out += data[pos:pos + size]
            pos += size + 2
        body = bytes(out)
    elif "content-length" in headers:
        try:
            n = int(headers["content-length"])
        except ValueError:
            n = 0
        body = data[pos:pos + n]
        pos += n
    elif not is_request and not head[0].split()[1:2] in (["204"], ["304"]):
        # response without length: the body runs to the end of the connection
        body = data[pos:]
        pos = len(data)
    msg = Message(head[0], headers, body[:MAX_BODY], len(body), offset=start)
    enc = headers.get("content-encoding", "").lower()
    if enc in ("gzip", "deflate") and body:
        try:
            msg.body = gzip.decompress(body) if enc == "gzip" else zlib.decompress(body, -15)
        except Exception:
            try:
                msg.body = zlib.decompress(body)
            except Exception:
                pass
    ctype = headers.get("content-type", "")
    if "multipart/form-data" in ctype and "boundary=" in ctype:
        msg.multipart = parse_multipart(msg.body, ctype.split("boundary=", 1)[1].strip('"; '))
    msg.end = pos
    return msg, pos


def parse_multipart(body: bytes, boundary: str) -> list[dict]:
    parts = []
    for chunk in body.split(b"--" + boundary.encode()):
        chunk = chunk.strip(b"\r\n")
        if not chunk or chunk == b"--":
            continue
        head, _, value = chunk.partition(b"\r\n\r\n")
        disp = head.decode("latin-1")
        name = filename = ""
        for token in disp.replace("\r\n", ";").split(";"):
            token = token.strip()
            if token.startswith("name="):
                name = token[5:].strip('"')
            elif token.startswith("filename="):
                filename = token[9:].strip('"')
        parts.append({"name": name, "filename": filename, "value": value})
    return parts


def ws_frames(data: bytes, limit: int = 500) -> list[bytes]:
    """Payloads of WebSocket frames (client frames are masked)."""
    out, pos = [], 0
    while pos + 2 <= len(data) and len(out) < limit:
        b1 = data[pos + 1]
        n, pos = b1 & 0x7F, pos + 2
        if n == 126:
            n, pos = int.from_bytes(data[pos:pos + 2], "big"), pos + 2
        elif n == 127:
            n, pos = int.from_bytes(data[pos:pos + 8], "big"), pos + 8
        key = b""
        if b1 & 0x80:
            key, pos = data[pos:pos + 4], pos + 4
        payload = data[pos:pos + n]
        if key and len(key) == 4:
            payload = bytes(c ^ key[i % 4] for i, c in enumerate(payload))
        out.append(payload)
        pos += n
    return out


def parse(up: bytes, down: bytes) -> list[Exchange]:
    """Pairs the requests of the client with the responses of the server, in order (keep-alive)."""
    requests, pos = [], 0
    while pos < len(up) and looks_like_request(up[pos:pos + 8]):
        msg, pos = _read_message(up, pos, True)
        if msg is None:
            break
        requests.append(msg)
    responses, pos = [], 0
    while pos < len(down) and down.startswith(b"HTTP/", pos):
        msg, pos = _read_message(down, pos, False)
        if msg is None:
            break
        responses.append(msg)
    out = []
    for i, req in enumerate(requests):
        parts = req.start.split(" ")
        method = parts[0]
        uri = parts[1] if len(parts) > 1 else ""
        out.append(Exchange(method, uri, req.h("host"), req, responses[i] if i < len(responses) else None))
    return out
