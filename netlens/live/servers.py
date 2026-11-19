"""Fake Internet servers: DNS, HTTP(S), FTP, SMTP, POP3/IMAP and a catch-all for unknown protocols.

They answer just enough to keep the malware talking, and record what it says (in clear also when it uses TLS
and does not check the certificate). They never forward anything to the real Internet.
"""
from __future__ import annotations

import base64
import ipaddress
import itertools
import os
import re
import select
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field

import dpkt

from . import cert

IDLE_TIMEOUT = 300
SERVER_FIRST_WAIT = 1.5
BANNERS = {21: b"220 FTP server ready\r\n", 25: b"220 mail.local ESMTP ready\r\n",
           587: b"220 mail.local ESMTP ready\r\n", 2525: b"220 mail.local ESMTP ready\r\n",
           465: b"220 mail.local ESMTP ready\r\n", 110: b"+OK POP3 ready\r\n", 995: b"+OK POP3 ready\r\n",
           143: b"* OK IMAP4rev1 ready\r\n", 993: b"* OK IMAP4rev1 ready\r\n"}
GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")


@dataclass
class ServerSession:
    id: int
    proto: str                                       # tcp / udp
    client_port: int
    server: tuple[str, int]
    start: float
    kind: str = ""                                   # http, ftp, ftp-data, smtp, pop3, imap, raw, dns, udp
    tls: bool = False
    sni: str = ""
    tls_error: str = ""
    up: bytearray = field(default_factory=bytearray)       # what the client sent (decrypted)
    down: bytearray = field(default_factory=bytearray)     # what we answered (decrypted)
    files: list = field(default_factory=list)              # (name, bytes) received over FTP
    end: float = 0.0
    notes: list = field(default_factory=list)


class Store:
    def __init__(self, log=print):
        self.sessions: list[ServerSession] = []
        self.lock = threading.Lock()
        self.ids = itertools.count(1)
        self.log = log

    def new(self, proto, client_port, server) -> ServerSession:
        s = ServerSession(next(self.ids), proto, client_port, server, time.time())
        with self.lock:
            self.sessions.append(s)
        return s

    def snapshot(self) -> list[ServerSession]:
        with self.lock:
            return list(self.sessions)


# --- DNS ------------------------------------------------------------------------------------------------

class FakeDns:
    """Answers every A query with a fake address of its own range (one per name, so traffic stays readable)."""

    def __init__(self, network: str = "198.18.0.0/15"):
        self.net = ipaddress.ip_network(network)
        self.next = itertools.count(10)
        self.by_name: dict[str, str] = {}
        self.by_ip: dict[str, str] = {}
        self.lock = threading.Lock()

    SPECIAL = {"dns.msftncsi.com": "131.107.255.255"}   # Windows connectivity check expects this answer

    def ip_for(self, name: str) -> str:
        name = name.lower().rstrip(".")
        if name in self.SPECIAL:
            return self.SPECIAL[name]
        with self.lock:
            ip = self.by_name.get(name)
            if ip is None:
                ip = str(self.net[next(self.next)])
                self.by_name[name] = ip
                self.by_ip[ip] = name
            return ip

    def answer(self, query: bytes) -> bytes | None:
        try:
            q = dpkt.dns.DNS(query)
        except Exception:
            return None
        if q.qr or not q.qd:
            return None
        r = dpkt.dns.DNS(id=q.id, qr=dpkt.dns.DNS_R, opcode=q.opcode, rd=q.rd, ra=1, rcode=dpkt.dns.DNS_RCODE_NOERR)
        r.qd = q.qd
        r.an = []
        qq = q.qd[0]
        name = qq.name
        if qq.type == dpkt.dns.DNS_A:
            rr = dpkt.dns.DNS.RR(name=name, type=dpkt.dns.DNS_A, cls=1, ttl=60,
                                 rdata=socket.inet_aton(self.ip_for(name)))
            r.an.append(rr)
        elif qq.type == dpkt.dns.DNS_MX:
            rr = dpkt.dns.DNS.RR(name=name, type=dpkt.dns.DNS_MX, cls=1, ttl=60)
            rr.preference, rr.mxname = 10, "mail." + name
            r.an.append(rr)
        elif qq.type == dpkt.dns.DNS_TXT:
            rr = dpkt.dns.DNS.RR(name=name, type=dpkt.dns.DNS_TXT, cls=1, ttl=60)
            rr.text = [b"v=spf1 -all"]
            r.an.append(rr)
        # AAAA and the rest: no answer (NOERROR, empty) so the client falls back to IPv4
        return bytes(r)


class UdpServer(threading.Thread):
    def __init__(self, port: int, store: Store, nat, dns: FakeDns | None = None):
        super().__init__(daemon=True, name=f"udp-{port}")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", port))
        self.port = self.sock.getsockname()[1]
        self.store, self.nat, self.dns = store, nat, dns
        self.running = True
        self.sessions: dict[tuple, ServerSession] = {}

    def run(self):
        while self.running:
            try:
                r, _, _ = select.select([self.sock], [], [], 0.5)
                if not r:
                    continue
                data, peer = self.sock.recvfrom(65535)
            except OSError:
                if not self.running:
                    break
                continue
            orig = self.nat.original("udp", peer[1]) or peer
            s = self.sessions.get((peer, orig))
            if s is None:
                s = self.store.new("udp", peer[1], orig)
                s.kind = "dns" if self.dns else "udp"
                self.sessions[(peer, orig)] = s
            s.up += data
            s.end = time.time()
            if self.dns:
                ans = self.dns.answer(data)
                if ans:
                    s.down += ans
                    try:
                        self.sock.sendto(ans, peer)
                    except OSError:
                        pass

    def stop(self):
        self.running = False
        try:
            self.sock.close()
        except OSError:
            pass


# --- TCP --------------------------------------------------------------------------------------------------

class Conn:
    """A client connection (plain or TLS) that records both directions."""

    def __init__(self, sock: socket.socket, sess: ServerSession):
        self.sock, self.s = sock, sess
        self.buf = b""

    def prefetch(self, wait: float) -> bytes:
        """First bytes of the client (consumed, kept in the buffer), or b"" if it waits for the server."""
        self.sock.settimeout(wait)
        try:
            d = self.sock.recv(65536)
        except (socket.timeout, ssl.SSLWantReadError, ssl.SSLError, OSError):
            return b""
        self.s.up += d
        self.buf += d
        return d

    def send(self, data: bytes) -> None:
        self.s.down += data
        self.sock.sendall(data)

    def recv(self, n: int = 65536, timeout: float = IDLE_TIMEOUT) -> bytes:
        if self.buf:
            d, self.buf = self.buf, b""
            return d
        self.sock.settimeout(timeout)
        try:
            d = self.sock.recv(n)
        except (socket.timeout, ssl.SSLWantReadError):
            raise TimeoutError
        self.s.up += d
        self.s.end = time.time()
        return d

    def readline(self, timeout: float = IDLE_TIMEOUT) -> bytes | None:
        while b"\n" not in self.buf:
            self.sock.settimeout(timeout)
            try:
                d = self.sock.recv(65536)
            except (socket.timeout, ssl.SSLWantReadError):
                return None
            if not d:
                if self.buf:
                    line, self.buf = self.buf, b""
                    return line
                return None
            self.s.up += d
            self.s.end = time.time()
            self.buf += d
            if len(self.buf) > 1 << 20:
                break
        line, _, self.buf = self.buf.partition(b"\n")
        return line + b"\n"

    def read_exact(self, n: int, timeout: float = 30) -> bytes:
        out = bytearray()
        if self.buf:
            out += self.buf[:n]
            self.buf = self.buf[n:]
        while len(out) < n:
            self.sock.settimeout(timeout)
            try:
                d = self.sock.recv(min(65536, n - len(out)))
            except (socket.timeout, ssl.SSLWantReadError):
                break
            if not d:
                break
            self.s.up += d
            out += d
        return bytes(out)


class TcpServer(threading.Thread):
    def __init__(self, port: int, store: Store, nat, dns: FakeDns, log=print, decrypt_tls: bool = True,
                 ca=None):
        super().__init__(daemon=True, name=f"tcp-{port}")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", port))
        self.sock.listen(256)
        self.port = self.sock.getsockname()[1]
        self.store, self.nat, self.dns, self.log = store, nat, dns, log
        self.running = True
        self.decrypt_tls = decrypt_tls
        self.ftp_waiting: dict[tuple[str, int], dict] = {}     # passive data channels announced by FTP
        self.ftp_ports = itertools.count(40000)
        self.ctx = None
        self.ca = ca if decrypt_tls else None           # per-host certificates signed by the session CA
        if decrypt_tls:
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            try:
                self.ctx.minimum_version = ssl.TLSVersion.TLSv1
                self.ctx.set_ciphers("ALL:@SECLEVEL=0")
            except (ValueError, ssl.SSLError):
                pass
            self.ctx.load_cert_chain(*cert.files())

    def run(self):
        while self.running:
            try:
                r, _, _ = select.select([self.sock], [], [], 0.5)
                if not r:
                    continue
                conn, peer = self.sock.accept()
            except OSError:
                if not self.running:
                    break
                continue
            threading.Thread(target=self._client, args=(conn, peer), daemon=True).start()

    def stop(self):
        self.running = False
        try:
            self.sock.close()
        except OSError:
            pass

    # --- one connection -----------------------------------------------------------------------------
    def _client(self, sock: socket.socket, peer):
        orig = self.nat.original("tcp", peer[1]) or (peer[0], 0)
        s = self.store.new("tcp", peer[1], orig)
        port = orig[1]
        try:
            # passive FTP data channel announced earlier
            waiting = self.ftp_waiting.pop(orig, None)
            if waiting is not None:
                s.kind = "ftp-data"
                self._ftp_data(Conn(sock, s), waiting)
                return
            first = self._peek(sock, SERVER_FIRST_WAIT)
            c = Conn(sock, s)
            if first[:1] == b"\x16" and self.ctx is not None:
                sock, ok = self._tls(sock, s, orig[0])
                if not ok:
                    return
                c = Conn(sock, s)
                first = c.prefetch(SERVER_FIRST_WAIT)
            if not first and port in BANNERS:
                kind = {21: "ftp", 110: "pop3", 995: "pop3", 143: "imap", 993: "imap"}.get(port, "smtp")
                s.kind = kind
                getattr(self, "_" + kind)(c)
            elif re.match(rb"^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT) ", first or b""):
                s.kind = "http"
                self._http(c)
            elif first[:4].upper() in (b"EHLO", b"HELO"):
                s.kind = "smtp"
                self._smtp(c, banner=False)
            else:
                s.kind = "raw"
                self._raw(c)
        except (OSError, TimeoutError, ssl.SSLError, ValueError):
            pass
        finally:
            s.end = s.end or time.time()
            try:
                sock.close()
            except OSError:
                pass

    @staticmethod
    def _peek(sock, wait: float) -> bytes:
        sock.settimeout(wait)
        try:
            return sock.recv(16, socket.MSG_PEEK)
        except (socket.timeout, ssl.SSLWantReadError):
            return b""
        except ssl.SSLError:
            return b""
        except OSError:
            return b""

    @staticmethod
    def _sni_cb(obj, name, _ctx):
        try:
            obj.netlens_sni = name or ""
        except AttributeError:
            pass

    def _sni_ca(self, obj, name, _ctx):
        """Presents a certificate for the name the client asked for (SNI)."""
        self._sni_cb(obj, name, _ctx)
        if name:
            try:
                obj.context = self._ca_ctx(name)
            except Exception as e:               # never break the handshake for this
                self.log(f"TLS: certificate for {name}: {e}")

    def _ca_ctx(self, name):
        ctx = self.ca.context_for(name)
        if ctx.sni_callback is None:
            ctx.sni_callback = self._sni_ca
        return ctx

    def _tls(self, sock, s: ServerSession, ip: str = ""):
        s.tls = True
        ctx = self.ctx
        if self.ca is not None:
            try:                                 # no SNI: the name that resolved to this address, or the address
                ctx = self._ca_ctx(self.dns.by_ip.get(ip) or ip or None)
            except Exception as e:
                self.log(f"TLS: session CA unavailable ({e}), using the built-in certificate")
                self.ca, ctx = None, self.ctx
        if ctx.sni_callback is None:
            ctx.sni_callback = self._sni_cb
        try:
            sock.settimeout(15)
            ts = ctx.wrap_socket(sock, server_side=True)
            s.sni = getattr(ts, "netlens_sni", "")
            return ts, True
        except (ssl.SSLError, OSError) as e:
            s.tls_error = str(getattr(e, "reason", "") or e)[:200]
            s.notes.append("TLS handshake refused by the client (it checks the certificate)")
            return sock, False

    # --- HTTP -------------------------------------------------------------------------------------------
    def _http(self, c: Conn):
        while True:
            line = c.readline()
            if not line:
                return
            req = line.decode("latin-1").strip()
            if not req:
                continue
            headers = {}
            while True:
                h = c.readline(30)
                if h is None or h in (b"\r\n", b"\n"):
                    break
                k, _, v = h.decode("latin-1").partition(":")
                headers[k.strip().lower()] = v.strip()
            body = b""
            if "content-length" in headers:
                try:
                    body = c.read_exact(int(headers["content-length"]))
                except ValueError:
                    pass
            elif "chunked" in headers.get("transfer-encoding", "").lower():
                while True:
                    size_line = c.readline(30)
                    if not size_line:
                        break
                    try:
                        n = int(size_line.split(b";")[0].strip() or b"0", 16)
                    except ValueError:
                        break
                    if n == 0:
                        c.readline(5)
                        break
                    body += c.read_exact(n + 2)[:-2]
            parts = req.split(" ")
            method, path = parts[0], parts[1] if len(parts) > 1 else "/"
            if method == "CONNECT":
                c.send(b"HTTP/1.1 200 Connection established\r\n\r\n")
                self._raw(c)
                return
            if "websocket" in headers.get("upgrade", "").lower() and headers.get("sec-websocket-key"):
                # WebSocket: accept the upgrade, then keep recording the frames (C2 over WebSocket)
                import base64
                import hashlib
                acc = base64.b64encode(hashlib.sha1((headers["sec-websocket-key"] +
                                                     "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
                c.send(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                       b"Sec-WebSocket-Accept: " + acc + b"\r\n\r\n")
                self._raw(c)
                return
            from .answers import answer
            known = answer(headers.get("host", ""), method, path, body, self.dns)
            if known and known[0] == 0:
                return                               # the server "dies": the client moves on to its next one
            if known:
                status, ctype, payload = known
            else:
                status, (ctype, payload) = 200, self._http_payload(method, path)
            reason = {200: "OK", 204: "No Content"}.get(status, "OK")
            resp = (f"HTTP/1.1 {status} {reason}\r\nServer: Apache\r\nDate: {time.strftime('%a, %d %b %Y %H:%M:%S GMT', time.gmtime())}"
                    f"\r\nContent-Type: {ctype}\r\nContent-Length: {len(payload)}\r\nConnection: keep-alive\r\n\r\n")
            c.send(resp.encode() + (payload if method != "HEAD" else b""))
            if headers.get("connection", "").lower() == "close":
                return

    @staticmethod
    def _http_payload(method: str, path: str) -> tuple[str, bytes]:
        ext = os.path.splitext(path.split("?", 1)[0])[1].lower()
        low = path.lower()
        if low.endswith("/connecttest.txt"):         # Windows network connectivity check: say "online"
            return "text/plain", b"Microsoft Connect Test"
        if low.endswith("/ncsi.txt"):
            return "text/plain", b"Microsoft NCSI"
        if ext in (".gif", ".png", ".jpg", ".jpeg", ".ico", ".bmp"):
            return "image/gif", GIF
        if ext == ".json" or "/api/" in path:
            return "application/json", b"{}"
        if ext in (".js",):
            return "application/javascript", b"// NetLens\n"
        if ext in (".txt", ".ini", ".cfg"):
            return "text/plain", b"NetLens\n"
        if ext in (".exe", ".dll", ".bin", ".dat", ".scr", ".zip", ".7z", ".rar", ".msi", ".ps1", ".bat", ".vbs",
                   ".hta"):
            # no real payload is ever served: the request itself is the evidence
            return "application/octet-stream", b"NetLens fake download\r\n"
        if method == "POST":
            return "text/html", b"OK"
        return "text/html", b"<html><head><title>NetLens</title></head><body>NetLens</body></html>"

    # --- FTP ---------------------------------------------------------------------------------------------
    def _ftp(self, c: Conn):
        c.send(BANNERS[21])
        pending = None
        while True:
            line = c.readline()
            if not line:
                return
            cmd, _, arg = line.decode("latin-1").strip().partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                c.send(b"331 Password required\r\n")
            elif cmd == "PASS":
                c.send(b"230 Logged in\r\n")
            elif cmd in ("SYST",):
                c.send(b"215 UNIX Type: L8\r\n")
            elif cmd == "FEAT":
                c.send(b"211-Features:\r\n PASV\r\n EPSV\r\n UTF8\r\n SIZE\r\n211 End\r\n")
            elif cmd in ("PWD", "XPWD"):
                c.send(b'257 "/" is the current directory\r\n')
            elif cmd in ("CWD", "CDUP", "TYPE", "MODE", "STRU", "OPTS", "NOOP", "ALLO", "SITE", "CLNT"):
                c.send(b"250 OK\r\n" if cmd in ("CWD", "CDUP") else b"200 OK\r\n")
            elif cmd in ("PASV", "EPSV"):
                port = 40000 + next(self.ftp_ports) % 20000
                ip = c.s.server[0]
                pending = {"event": threading.Event(), "data": b"", "name": ""}
                self.ftp_waiting[(ip, port)] = pending
                if cmd == "PASV":
                    c.send(f"227 Entering Passive Mode ({ip.replace('.', ',')},{port >> 8},{port & 255})\r\n".encode())
                else:
                    c.send(f"229 Entering Extended Passive Mode (|||{port}|)\r\n".encode())
            elif cmd == "PORT":
                c.send(b"200 PORT command successful\r\n")      # active mode: no data is collected
            elif cmd in ("STOR", "APPE", "STOU"):
                c.send(b"150 Opening data connection\r\n")
                if pending is not None:
                    pending["event"].wait(30)
                    c.s.files.append((arg, pending["data"]))
                    pending = None
                c.send(b"226 Transfer complete\r\n")
            elif cmd in ("LIST", "NLST", "MLSD"):
                c.send(b"150 Here comes the listing\r\n")
                if pending is not None:
                    pending["event"].wait(5)
                    pending = None
                c.send(b"226 Directory send OK\r\n")
            elif cmd == "RETR":
                c.send(b"550 File not found\r\n")
            elif cmd == "SIZE":
                c.send(b"550 File not found\r\n")
            elif cmd in ("MKD", "XMKD"):
                c.send(f'257 "{arg}" created\r\n'.encode())
            elif cmd in ("DELE", "RMD", "RNFR", "RNTO"):
                c.send(b"250 OK\r\n" if cmd != "RNFR" else b"350 Ready\r\n")
            elif cmd == "AUTH":
                c.send(b"502 TLS not available\r\n")
            elif cmd == "QUIT":
                c.send(b"221 Bye\r\n")
                return
            else:
                c.send(b"200 OK\r\n")

    def _ftp_data(self, c: Conn, waiting: dict):
        data = bytearray()
        while True:
            try:
                d = c.recv(65536, 30)
            except TimeoutError:
                break
            if not d:
                break
            data += d
        waiting["data"] = bytes(data)
        waiting["event"].set()

    # --- mail ---------------------------------------------------------------------------------------------
    def _smtp(self, c: Conn, banner: bool = True):
        if banner:
            c.send(BANNERS[25])
        auth_step = 0
        while True:
            line = c.readline()
            if not line:
                return
            text = line.decode("latin-1").strip()
            if auth_step:
                auth_step = auth_step + 1 if auth_step == 1 else 0
                c.send(b"334 UGFzc3dvcmQ6\r\n" if auth_step == 2 else b"235 Authentication successful\r\n")
                continue
            cmd = text.split(" ")[0].upper()
            if cmd in ("EHLO", "HELO"):
                c.send(b"250-mail.local\r\n250-AUTH LOGIN PLAIN\r\n250-STARTTLS\r\n250-SIZE 52428800\r\n"
                       b"250 8BITMIME\r\n" if cmd == "EHLO" else b"250 mail.local\r\n")
            elif cmd == "STARTTLS" and self.ctx is not None:
                c.send(b"220 Ready to start TLS\r\n")
                sock, ok = self._tls(c.sock, c.s)
                if not ok:
                    return
                c.sock = sock
            elif cmd == "AUTH":
                parts = text.split(" ")
                if len(parts) >= 2 and parts[1].upper() == "LOGIN":
                    if len(parts) >= 3:
                        auth_step = 2
                        c.send(b"334 UGFzc3dvcmQ6\r\n")
                    else:
                        auth_step = 1
                        c.send(b"334 VXNlcm5hbWU6\r\n")
                else:
                    c.send(b"235 Authentication successful\r\n" if len(parts) >= 3 else b"334 \r\n")
                    if len(parts) < 3:
                        auth_step = 2
            elif cmd == "DATA":
                c.send(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                while True:
                    l2 = c.readline(60)
                    if l2 is None or l2.rstrip(b"\r\n") == b".":
                        break
                c.send(b"250 OK: queued\r\n")
            elif cmd == "QUIT":
                c.send(b"221 Bye\r\n")
                return
            else:
                c.send(b"250 OK\r\n")

    def _pop3(self, c: Conn):
        c.send(BANNERS[110])
        while True:
            line = c.readline()
            if not line:
                return
            cmd = line.strip().split(b" ")[0].upper()
            if cmd in (b"STAT",):
                c.send(b"+OK 0 0\r\n")
            elif cmd in (b"LIST", b"UIDL"):
                c.send(b"+OK\r\n.\r\n")
            elif cmd == b"QUIT":
                c.send(b"+OK Bye\r\n")
                return
            else:
                c.send(b"+OK\r\n")

    def _imap(self, c: Conn):
        c.send(BANNERS[143])
        while True:
            line = c.readline()
            if not line:
                return
            parts = line.strip().split(b" ")
            tag = parts[0]
            cmd = parts[1].upper() if len(parts) > 1 else b""
            if cmd == b"CAPABILITY":
                c.send(b"* CAPABILITY IMAP4rev1 AUTH=PLAIN LOGIN\r\n")
            if cmd == b"LOGOUT":
                c.send(b"* BYE\r\n" + tag + b" OK LOGOUT completed\r\n")
                return
            c.send(tag + b" OK " + cmd + b" completed\r\n")

    # --- anything else --------------------------------------------------------------------------------------
    def _raw(self, c: Conn):
        """Unknown protocol: keep the connection open and record whatever the client sends."""
        while True:
            try:
                d = c.recv(65536)
            except TimeoutError:
                return
            if not d:
                return
