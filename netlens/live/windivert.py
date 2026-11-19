"""Minimal ctypes binding of WinDivert 2.2 (https://reqrypt.org/windivert.html, LGPL-3.0).

Only what NetLens needs: open a handle on the NETWORK layer (to divert packets) or on the SOCKET layer (to know
which process opened which port), receive, send, compute checksums, close.
"""
from __future__ import annotations

import ctypes
import os
import shutil
import sys
from ctypes import (POINTER, Structure, Union, byref, c_bool, c_char_p, c_int, c_int16, c_int64, c_uint, c_uint8,
                    c_uint16, c_uint32, c_uint64, c_void_p, create_string_buffer)

LAYER_NETWORK = 0
LAYER_NETWORK_FORWARD = 1
LAYER_FLOW = 2
LAYER_SOCKET = 3

FLAG_SNIFF = 0x1
FLAG_DROP = 0x2
FLAG_RECV_ONLY = 0x4
FLAG_SEND_ONLY = 0x8

EVENT_NETWORK_PACKET = 0
EVENT_FLOW_ESTABLISHED = 1
EVENT_FLOW_DELETED = 2
EVENT_SOCKET_BIND = 3
EVENT_SOCKET_CONNECT = 4
EVENT_SOCKET_LISTEN = 5
EVENT_SOCKET_ACCEPT = 6
EVENT_SOCKET_CLOSE = 7

SHUTDOWN_BOTH = 3
INVALID_HANDLE = c_void_p(-1).value

MTU_MAX = 0xFFFF + 40


class DataNetwork(Structure):
    _fields_ = [("IfIdx", c_uint32), ("SubIfIdx", c_uint32)]


class DataSocket(Structure):
    _fields_ = [("EndpointId", c_uint64), ("ParentEndpointId", c_uint64), ("ProcessId", c_uint32),
                ("LocalAddr", c_uint32 * 4), ("RemoteAddr", c_uint32 * 4), ("LocalPort", c_uint16),
                ("RemotePort", c_uint16), ("Protocol", c_uint8)]


class _Data(Union):
    _fields_ = [("Network", DataNetwork), ("Flow", DataSocket), ("Socket", DataSocket), ("Reserved3", c_uint8 * 64)]


class Address(Structure):
    _fields_ = [("Timestamp", c_int64),
                ("Layer", c_uint32, 8), ("Event", c_uint32, 8), ("Sniffed", c_uint32, 1), ("Outbound", c_uint32, 1),
                ("Loopback", c_uint32, 1), ("Impostor", c_uint32, 1), ("IPv6", c_uint32, 1),
                ("IPChecksum", c_uint32, 1), ("TCPChecksum", c_uint32, 1), ("UDPChecksum", c_uint32, 1),
                ("Reserved1", c_uint32, 8),
                ("Reserved2", c_uint32),
                ("u", _Data)]


assert ctypes.sizeof(Address) == 80, ctypes.sizeof(Address)


def ipv4_of(addr4) -> str:
    """IPv4 address of a WinDivert IPv6-mapped address array (host byte order)."""
    v = addr4[0]
    return f"{(v >> 24) & 255}.{(v >> 16) & 255}.{(v >> 8) & 255}.{v & 255}"


def bin_dir() -> str:
    """Folder that holds WinDivert.dll and WinDivert64.sys (inside the package or next to the exe)."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    for cand in (os.path.join(base, "netlens", "bin"), os.path.join(base, "bin"),
                 os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin")):
        if os.path.exists(os.path.join(cand, "WinDivert.dll")):
            return os.path.abspath(cand)
    raise FileNotFoundError("WinDivert.dll / WinDivert64.sys not found (run build_exe.bat, it downloads them)")


def stable_copy() -> str:
    """The driver service points to the .sys path: copy the files to a folder that does not disappear when a
    one-file exe exits (its temp folder is deleted)."""
    src = bin_dir()
    dst = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "NetLens", "bin")
    os.makedirs(dst, exist_ok=True)
    for name in ("WinDivert.dll", "WinDivert64.sys"):
        s, d = os.path.join(src, name), os.path.join(dst, name)
        if not os.path.exists(d) or os.path.getsize(d) != os.path.getsize(s):
            try:
                shutil.copy2(s, d)
            except OSError:
                return src                          # in use by a running driver: keep the original place
    return dst


_dll = None


def dll():
    global _dll
    if _dll is None:
        path = os.path.join(stable_copy(), "WinDivert.dll")
        d = ctypes.WinDLL(path, use_last_error=True)
        d.WinDivertOpen.argtypes = [c_char_p, c_int, c_int16, c_uint64]
        d.WinDivertOpen.restype = c_void_p
        d.WinDivertRecv.argtypes = [c_void_p, c_void_p, c_uint, POINTER(c_uint), POINTER(Address)]
        d.WinDivertRecv.restype = c_bool
        d.WinDivertSend.argtypes = [c_void_p, c_void_p, c_uint, POINTER(c_uint), POINTER(Address)]
        d.WinDivertSend.restype = c_bool
        d.WinDivertShutdown.argtypes = [c_void_p, c_int]
        d.WinDivertShutdown.restype = c_bool
        d.WinDivertClose.argtypes = [c_void_p]
        d.WinDivertClose.restype = c_bool
        d.WinDivertHelperCalcChecksums.argtypes = [c_void_p, c_uint, POINTER(Address), c_uint64]
        d.WinDivertHelperCalcChecksums.restype = c_bool
        _dll = d
    return _dll


class Handle:
    def __init__(self, filter_: str, layer: int = LAYER_NETWORK, priority: int = 0, flags: int = 0):
        d = dll()
        h = d.WinDivertOpen(filter_.encode(), layer, priority, flags)
        if h is None or h == INVALID_HANDLE:
            err = ctypes.get_last_error()
            hint = {2: "driver files not found", 5: "run as Administrator", 87: "bad filter",
                    577: "driver signature rejected (Secure Boot / test mode?)",
                    1275: "driver blocked (another WinDivert version loaded? reboot)",
                    1753: "Base Filtering Engine service is stopped"}.get(err, "")
            raise OSError(err, f"WinDivertOpen failed: error {err} {hint}".strip())
        self.h = h
        self.buf = create_string_buffer(MTU_MAX)
        self.addr = Address()
        self._len = c_uint(0)

    def recv(self) -> tuple[bytes, Address] | None:
        if not dll().WinDivertRecv(self.h, self.buf, MTU_MAX, byref(self._len), byref(self.addr)):
            return None
        a = Address()
        ctypes.memmove(byref(a), byref(self.addr), ctypes.sizeof(Address))
        return self.buf.raw[:self._len.value], a

    def send(self, packet: bytes | bytearray, addr: Address, checksums: bool = True) -> bool:
        buf = (ctypes.c_char * len(packet)).from_buffer_copy(bytes(packet))
        if checksums:
            dll().WinDivertHelperCalcChecksums(buf, len(packet), byref(addr), 0)
        sent = c_uint(0)
        return bool(dll().WinDivertSend(self.h, buf, len(packet), byref(sent), byref(addr)))

    def close(self) -> None:
        if self.h:
            try:
                dll().WinDivertShutdown(self.h, SHUTDOWN_BOTH)
                dll().WinDivertClose(self.h)
            finally:
                self.h = None
