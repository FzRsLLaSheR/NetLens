"""Fake network: every outbound connection is reflected to the local fake servers, whatever its address.

How it works (the same reflection used by WinDivert's streamdump sample):

    client C:cport -> S:sport   (outbound)      becomes   S:cport -> C:LISTENER   (injected inbound)
    server C:LISTENER -> S:cport (outbound)     becomes   S:sport -> C:cport      (injected inbound)

The fake server sees the peer S:cport, so it knows the real destination S; the original port comes from the NAT
table. The application sees answers coming from S:sport as if the Internet were there. Every packet is also
recorded as it would look on a real network (pcap + live analysis).
"""
from __future__ import annotations

import ipaddress
import socket
import struct
import threading
import time
from collections import deque

from . import windivert as wd

TCP, UDP = 6, 17
SYN, ACK, RST = 0x02, 0x10, 0x04
# (local TCP port, remote IPv4) pairs never diverted nor recorded: the AI bridge and the AI machine using it.
# Everything else, the sample included, still goes to the fake network.
PASSTHROUGH: set[tuple[int, str]] = set()

NOT_DIVERTED_UDP = {67, 68, 123, 137, 138, 1900, 5353, 5355, 3702}   # DHCP, NTP, NetBIOS, SSDP, mDNS, LLMNR, WSD


class Nat:
    def __init__(self):
        self.table: dict[tuple[int, int], tuple[bytes, int, float]] = {}
        self.lock = threading.Lock()

    def add(self, proto: int, cport: int, dst: bytes, dport: int) -> None:
        with self.lock:
            self.table[(proto, cport)] = (dst, dport, time.time())

    def get(self, proto: int, cport: int):
        with self.lock:
            return self.table.get((proto, cport))

    def original(self, proto: str, peer_port: int) -> tuple[str, int] | None:
        """For the fake servers: real destination of the connection coming from peer_port."""
        e = self.get(TCP if proto == "tcp" else UDP, peer_port)
        if not e:
            return None
        return ".".join(str(b) for b in e[0]), e[1]

    def prune(self, max_age: float = 1800) -> None:
        now = time.time()
        with self.lock:
            for k in [k for k, v in self.table.items() if now - v[2] > max_age]:
                del self.table[k]


class Diverter:
    def __init__(self, tcp_port: int, udp_port: int, dns_port: int, pcap_writer=None, log=print,
                 own_ports: set[int] | None = None):
        self.tcp_port, self.udp_port, self.dns_port = tcp_port, udp_port, dns_port
        self.nat = Nat()
        self.packets: deque = deque()                 # (time, raw ip packet as seen "on the wire") for analysis
        self.pcap = pcap_writer
        self.pcap_lock = threading.Lock()
        self.log = log
        self.own_ports = own_ports or set()
        self.handle: wd.Handle | None = None
        self.thread: threading.Thread | None = None
        self.running = False
        self.counts = {"diverted": 0, "passed": 0, "errors": 0}

    # --- life cycle -----------------------------------------------------------------------------------
    def start(self) -> None:
        # outbound IPv4 TCP/UDP leaving the machine; inbound traffic and loopback are not touched
        flt = "outbound and !loopback and ip and (tcp or udp or (icmp and icmp.Type == 8))"
        self.handle = wd.Handle(flt, wd.LAYER_NETWORK, priority=0)
        # IPv6 is not diverted: drop it so that programs fall back to IPv4
        try:
            self.v6 = wd.Handle("outbound and !loopback and ipv6 and (tcp or udp)", wd.LAYER_NETWORK, priority=0,
                                flags=wd.FLAG_DROP)
        except OSError:
            self.v6 = None
        self.running = True
        self.thread = threading.Thread(target=self._loop, name="diverter", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.running = False
        if self.handle:
            self.handle.close()
        if getattr(self, "v6", None):
            self.v6.close()
        if self.thread:
            self.thread.join(timeout=3)

    # --- packets --------------------------------------------------------------------------------------
    def _record(self, pkt: bytes) -> None:
        t = time.time()
        self.packets.append((t, pkt))
        if self.pcap is not None:
            with self.pcap_lock:
                try:
                    self.pcap.writepkt(pkt, t)
                except Exception:
                    pass

    def _loop(self) -> None:
        last_prune = time.time()
        while self.running:
            r = self.handle.recv() if self.handle else None
            if r is None:
                if not self.running:
                    break
                self.counts["errors"] += 1
                continue
            pkt, addr = r
            try:
                out = self._handle(bytearray(pkt), addr)
            except Exception as e:                    # never block the network on a parsing problem
                self.counts["errors"] += 1
                self.log(f"diverter: {type(e).__name__}: {e}")
                out = pkt
            if out is not None:
                self.handle.send(out, addr)
            if time.time() - last_prune > 60:
                self.nat.prune()
                last_prune = time.time()

    def _handle(self, p: bytearray, addr: wd.Address):
        ihl = (p[0] & 0x0F) * 4
        proto = p[9]
        src, dst = bytes(p[12:16]), bytes(p[16:20])
        if proto == 1:                                # ping: every host of the fake Internet answers
            if p[ihl] != 8 or dst[0] >= 224:
                return p
            self._record(bytes(p))
            p[12:16], p[16:20] = dst, src
            p[ihl] = 0                                # echo reply
            addr.Outbound = 0
            self._record(bytes(p))
            self.counts["diverted"] += 1
            return p
        if len(p) < ihl + 8:
            return p
        sport, dport = struct.unpack(">HH", p[ihl:ihl + 4])
        if dst[0] >= 224 or dst == b"\xff\xff\xff\xff" or dst[3] == 255:
            self.counts["passed"] += 1
            return p                                  # multicast / broadcast
        if proto == TCP and PASSTHROUGH and (sport, socket.inet_ntoa(dst)) in PASSTHROUGH \
                and not (p[ihl + 13] & SYN and not p[ihl + 13] & ACK):
            # the bridge only answers: a new connection FROM its port (a sample borrowing it) is diverted as usual
            self.counts["bridge"] = self.counts.get("bridge", 0) + 1
            return p                                  # AI bridge <-> AI machine: real network, not recorded
        listeners = (self.tcp_port,) if proto == TCP else (self.udp_port, self.dns_port)

        # 1) answer of a fake server going back to the application
        if sport in listeners:
            e = self.nat.get(proto, dport)
            if e is None:
                return p
            p[12:16], p[16:20] = dst, src             # S:sport -> C:cport
            struct.pack_into(">H", p, ihl, e[1])
            addr.Outbound = 0
            self._record(bytes(p))
            return p

        # 2) traffic of the application
        if proto == TCP:
            flags = p[ihl + 13]
            if flags & SYN and not flags & ACK:
                self.nat.add(proto, sport, dst, dport)   # new outgoing connection
            elif self.nat.get(proto, sport) is None:
                # connection opened before NetLens, or inbound (RDP...): kept on the local network only; with a
                # NAT / bridged adapter an older connection to the Internet (a leftover implant) is cut
                if not ipaddress.IPv4Address(dst).is_private:
                    self.counts["blocked"] = self.counts.get("blocked", 0) + 1
                    return None
                self.counts["passed"] += 1
                return p
            target = self.tcp_port
        else:
            if dport in NOT_DIVERTED_UDP or sport in NOT_DIVERTED_UDP or sport in self.own_ports:
                self.counts["passed"] += 1
                return p
            self.nat.add(proto, sport, dst, dport)
            target = self.dns_port if dport == 53 else self.udp_port
        self._record(bytes(p))
        p[12:16], p[16:20] = dst, src                 # S:cport -> C:LISTENER
        struct.pack_into(">H", p, ihl + 2, target)
        addr.Outbound = 0
        self.counts["diverted"] += 1
        return p
