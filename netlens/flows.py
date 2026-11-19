"""Packets -> flows: TCP streams reassembled per direction, UDP datagrams, DNS answers.

The same structures are filled by the pcap reader (offline) and by the live capture (diverter): a flow can carry
the process that opened it, when it is known.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Iterable

import dpkt

# how much payload is kept per direction (bigger transfers are still counted, but only the start is kept)
MAX_KEEP = 32 << 20
# payload-bearing packets remembered per flow (for timing: heartbeats, beacons)
MAX_EVENTS = 4000


def ip_str(raw: bytes) -> str:
    return socket.inet_ntoa(raw) if len(raw) == 4 else socket.inet_ntop(socket.AF_INET6, raw)


# address ranges handed out by the fake DNS in live mode: they stand for real Internet hosts
FAKE_NETS: list = []


def is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if any(a in n for n in FAKE_NETS):
        return True
    return not (a.is_private or a.is_loopback or a.is_multicast or a.is_link_local or a.is_reserved
                or a.is_unspecified)


@dataclass
class Process:
    pid: int
    name: str = ""
    path: str = ""
    cmdline: str = ""
    ppid: int | None = None
    parent: str = ""


@dataclass
class Direction:
    """One side of a TCP connection: segments by sequence number, put in order on demand."""
    segments: dict[int, bytes] = field(default_factory=dict)
    total: int = 0
    kept: int = 0
    _data: bytes | None = None

    def add(self, seq: int, data: bytes) -> None:
        self.total += len(data)
        if seq in self.segments and len(self.segments[seq]) >= len(data):
            return                                   # retransmission
        if self.kept >= MAX_KEEP:
            return
        self.segments[seq] = data
        self.kept += len(data)
        self._data = None

    @property
    def data(self) -> bytes:
        if self._data is None:
            out = bytearray()
            nxt = None
            for seq, seg in sorted(self.segments.items()):
                if nxt is None:
                    nxt = seq
                if seq < nxt:                        # overlap with what we already have
                    seg = seg[nxt - seq:]
                    seq = nxt
                    if not seg:
                        continue
                out += seg                           # (gaps from lost packets are simply skipped)
                nxt = seq + len(seg)
            self._data = bytes(out)
        return self._data


@dataclass
class Flow:
    id: int
    proto: str                                       # "tcp" | "udp"
    client: tuple[str, int]
    server: tuple[str, int]
    start: float
    end: float = 0.0
    up: Direction = field(default_factory=Direction)      # client -> server
    down: Direction = field(default_factory=Direction)    # server -> client
    packets: int = 0
    syn_seen: bool = False
    fin_seen: bool = False
    rst_seen: bool = False
    events: list[tuple[float, int]] = field(default_factory=list)   # (time, +len up / -len down)
    datagrams: list[tuple[float, bool, bytes]] = field(default_factory=list)   # UDP: (time, from client, data)
    process: Process | None = None
    hostname: str = ""                               # from DNS (the name the client resolved)
    # filled by the protocol parsers
    protocol: str = ""
    info: dict = field(default_factory=dict)

    @property
    def bytes_up(self) -> int:
        return self.up.total if self.proto == "tcp" else sum(len(d) for _, c, d in self.datagrams if c)

    @property
    def bytes_down(self) -> int:
        return self.down.total if self.proto == "tcp" else sum(len(d) for _, c, d in self.datagrams if not c)

    @property
    def server_ip(self) -> str:
        return self.server[0]

    def time_at(self, offset: int, up: bool = True) -> float:
        """Approximate capture time of the byte at `offset` of one direction of the stream."""
        pos = 0
        for t, n in self.events:
            if (n > 0) != up:
                continue
            pos += abs(n)
            if pos > offset:
                return t
        return self.start

    @property
    def label(self) -> str:
        host = self.hostname or self.info.get("sni") or self.info.get("host") or ""
        dst = f"{self.server[0]}:{self.server[1]}"
        return f"{host} ({dst})" if host and host != self.server[0] else dst


@dataclass
class DnsRecord:
    time: float
    client: str
    name: str
    qtype: str
    answers: list[str]
    rcode: int


SELFCHECK_IP = "198.18.255.254"


class Capture:
    """All the flows and DNS records of a capture (pcap or live session)."""

    def __init__(self):
        self.flows: dict[tuple, Flow] = {}
        self.order: list[Flow] = []
        self.dns: list[DnsRecord] = []
        self.ip_names: dict[str, str] = {}           # resolved IP -> name
        self.start: float | None = None
        self.end: float = 0.0
        self.packets = 0
        self._next_id = 1

    # --- packets ------------------------------------------------------------------------
    def add_packet(self, ts: float, ip, process: Process | None = None) -> None:
        if self.start is None:
            self.start = ts
        self.end = ts
        self.packets += 1
        l4 = ip.data
        src, dst = ip_str(ip.src), ip_str(ip.dst)
        if isinstance(l4, dpkt.udp.UDP):
            data = bytes(l4.data)
            if 53 in (l4.sport, l4.dport) or 5353 in (l4.sport, l4.dport):
                self._dns(ts, src, dst, l4, data)
            flow, from_client = self._flow("udp", (src, l4.sport), (dst, l4.dport), ts, l4.dport < l4.sport)
            flow.packets += 1
            flow.end = ts
            if len(flow.datagrams) < MAX_EVENTS:
                flow.datagrams.append((ts, from_client, data))
        elif isinstance(l4, dpkt.tcp.TCP):
            syn = bool(l4.flags & dpkt.tcp.TH_SYN)
            ack = bool(l4.flags & dpkt.tcp.TH_ACK)
            flow, from_client = self._flow("tcp", (src, l4.sport), (dst, l4.dport), ts,
                                           None if not syn else (not ack))
            flow.packets += 1
            flow.end = ts
            if syn:
                flow.syn_seen = True
            if l4.flags & dpkt.tcp.TH_FIN:
                flow.fin_seen = True
            if l4.flags & dpkt.tcp.TH_RST:
                flow.rst_seen = True
            data = bytes(l4.data)
            if data:
                (flow.up if from_client else flow.down).add(l4.seq, data)
                if len(flow.events) < MAX_EVENTS:
                    flow.events.append((ts, len(data) if from_client else -len(data)))
        else:
            return
        if process is not None and flow.process is None:
            flow.process = process

    def _flow(self, proto, a, b, ts, a_is_client):
        key = (proto,) + tuple(sorted([a, b]))
        flow = self.flows.get(key)
        if flow is None:
            # who is the client: the side that sent the SYN; otherwise the first sender, unless it is
            # clearly a server port answering an ephemeral one
            if a_is_client is None:
                a_is_client = not (a[1] < 1024 <= b[1])
            client, server = (a, b) if a_is_client else (b, a)
            flow = Flow(self._next_id, proto, client, server, ts)
            self._next_id += 1
            flow.hostname = self.ip_names.get(server[0], "")
            self.flows[key] = flow
            if server[0] != SELFCHECK_IP:            # NetLens checking its own fake network: not reported
                self.order.append(flow)
        return flow, a == flow.client

    def _dns(self, ts, src, dst, udp, data):
        try:
            msg = dpkt.dns.DNS(data)
        except Exception:
            return
        if not msg.qr or not msg.qd:                 # only answers: they carry question + result
            return
        q = msg.qd[0]
        if q.name.lower().endswith("netlens-selftest.com"):
            return                                   # NetLens checking its own fake network
        answers = []
        for a in msg.an:
            try:
                if a.type == dpkt.dns.DNS_A:
                    answers.append(socket.inet_ntoa(a.rdata))
                elif a.type == dpkt.dns.DNS_AAAA:
                    answers.append(socket.inet_ntop(socket.AF_INET6, a.rdata))
                elif a.type == dpkt.dns.DNS_CNAME:
                    answers.append("CNAME " + a.cname)
                elif a.type == dpkt.dns.DNS_TXT:
                    answers.append("TXT " + " ".join(t.decode("latin-1") for t in a.text))
            except Exception:
                pass
        qtype = {1: "A", 28: "AAAA", 16: "TXT", 5: "CNAME", 15: "MX", 12: "PTR", 33: "SRV", 65: "HTTPS"}.get(
            q.type, str(q.type))
        self.dns.append(DnsRecord(ts, dst, q.name.lower(), qtype, answers, msg.rcode))
        for ip in answers:
            if not ip.startswith(("CNAME", "TXT")):
                self.ip_names.setdefault(ip, q.name.lower())

    def finish(self) -> None:
        """Names resolved after a flow started (or in another order) are attached at the end."""
        for f in self.order:
            if not f.hostname:
                f.hostname = self.ip_names.get(f.server[0], "")


def read_pcap(path: str) -> Capture:
    cap = Capture()
    with open(path, "rb") as fh:
        head = fh.read(4)
        fh.seek(0)
        reader = dpkt.pcapng.Reader(fh) if head == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(fh)
        link = reader.datalink()
        for ts, buf in reader:
            ip = _ip_layer(buf, link)
            if ip is not None:
                cap.add_packet(float(ts), ip)
    cap.finish()
    return cap


def _ip_layer(buf: bytes, link: int):
    try:
        if link == dpkt.pcap.DLT_EN10MB:
            pkt = dpkt.ethernet.Ethernet(buf).data
        elif link in (dpkt.pcap.DLT_RAW, 101, 12):
            pkt = dpkt.ip.IP(buf) if buf[0] >> 4 == 4 else dpkt.ip6.IP6(buf)
        elif link == dpkt.pcap.DLT_LINUX_SLL:
            pkt = dpkt.sll.SLL(buf).data
        elif link == dpkt.pcap.DLT_NULL or link == dpkt.pcap.DLT_LOOP:
            pkt = dpkt.loopback.Loopback(buf).data
        else:
            return None
    except Exception:
        return None
    return pkt if isinstance(pkt, (dpkt.ip.IP, dpkt.ip6.IP6)) else None


def iter_payload_flows(cap: Capture) -> Iterable[Flow]:
    return (f for f in cap.order if f.bytes_up or f.bytes_down)
