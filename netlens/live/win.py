"""Small Win32 helpers over ctypes: privileges, process information, memory and threads (read-only)."""
from __future__ import annotations

import ctypes
import os
import sys
from ctypes import (POINTER, Structure, byref, c_size_t, c_uint16, c_uint32, c_uint64, c_void_p, c_wchar,
                    create_unicode_buffer, sizeof)

IS_WINDOWS = sys.platform == "win32"

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
THREAD_QUERY_INFORMATION = 0x0040
THREAD_QUERY_LIMITED_INFORMATION = 0x0800
TH32CS_SNAPPROCESS = 0x2
TH32CS_SNAPTHREAD = 0x4
MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
MEM_MAPPED = 0x40000
MEM_PRIVATE = 0x20000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100
EXEC_PROTECT = {0x10: "X", 0x20: "RX", 0x40: "RWX", 0x80: "WCX"}
PROTECT_NAME = {0x01: "NA", 0x02: "R", 0x04: "RW", 0x08: "WC", **EXEC_PROTECT}

if IS_WINDOWS:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32")
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    k32.OpenProcess.restype = c_void_p
    k32.OpenProcess.argtypes = [c_uint32, ctypes.c_int, c_uint32]
    k32.OpenThread.restype = c_void_p
    k32.OpenThread.argtypes = [c_uint32, ctypes.c_int, c_uint32]
    k32.CloseHandle.argtypes = [c_void_p]
    k32.QueryFullProcessImageNameW.argtypes = [c_void_p, c_uint32, ctypes.c_wchar_p, POINTER(c_uint32)]
    k32.ReadProcessMemory.argtypes = [c_void_p, c_void_p, c_void_p, c_size_t, POINTER(c_size_t)]
    k32.VirtualQueryEx.argtypes = [c_void_p, c_void_p, c_void_p, c_size_t]
    k32.VirtualQueryEx.restype = c_size_t
    k32.CreateToolhelp32Snapshot.restype = c_void_p
    k32.IsWow64Process.argtypes = [c_void_p, POINTER(ctypes.c_int)]
    k32.GetProcessTimes.argtypes = [c_void_p, c_void_p, c_void_p, c_void_p, c_void_p]
    ntdll.NtQueryInformationProcess.argtypes = [c_void_p, c_uint32, c_void_p, c_uint32, POINTER(c_uint32)]
    ntdll.NtQueryInformationThread.argtypes = [c_void_p, c_uint32, c_void_p, c_uint32, POINTER(c_uint32)]
    psapi.GetMappedFileNameW.argtypes = [c_void_p, c_void_p, ctypes.c_wchar_p, c_uint32]
    psapi.EnumProcessModulesEx.argtypes = [c_void_p, c_void_p, c_uint32, POINTER(c_uint32), c_uint32]
    psapi.GetModuleFileNameExW.argtypes = [c_void_p, c_void_p, ctypes.c_wchar_p, c_uint32]
    k32.QueryDosDeviceW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, c_uint32]


class PROCESSENTRY32W(Structure):
    _fields_ = [("dwSize", c_uint32), ("cntUsage", c_uint32), ("th32ProcessID", c_uint32),
                ("th32DefaultHeapID", c_size_t), ("th32ModuleID", c_uint32), ("cntThreads", c_uint32),
                ("th32ParentProcessID", c_uint32), ("pcPriClassBase", ctypes.c_long), ("dwFlags", c_uint32),
                ("szExeFile", c_wchar * 260)]


class THREADENTRY32(Structure):
    _fields_ = [("dwSize", c_uint32), ("cntUsage", c_uint32), ("th32ThreadID", c_uint32),
                ("th32OwnerProcessID", c_uint32), ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long),
                ("dwFlags", c_uint32)]


class MEMORY_BASIC_INFORMATION(Structure):
    _fields_ = [("BaseAddress", c_uint64), ("AllocationBase", c_uint64), ("AllocationProtect", c_uint32),
                ("PartitionId", c_uint16), ("RegionSize", c_uint64), ("State", c_uint32), ("Protect", c_uint32),
                ("Type", c_uint32)]


class PROCESS_BASIC_INFORMATION(Structure):
    _fields_ = [("ExitStatus", c_void_p), ("PebBaseAddress", c_void_p), ("AffinityMask", c_void_p),
                ("BasePriority", c_void_p), ("UniqueProcessId", c_void_p), ("InheritedFromUniqueProcessId", c_void_p)]


def is_admin() -> bool:
    if not IS_WINDOWS:
        return False
    try:
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(args: list[str] | None = None) -> bool:
    """Starts the same program elevated (UAC prompt). True if the new process was started."""
    if not IS_WINDOWS:
        return False
    exe = sys.executable
    params = args if args is not None else sys.argv[1:]
    if not getattr(sys, "frozen", False):
        params = [os.path.abspath(sys.argv[0])] + params
    r = shell32.ShellExecuteW(None, "runas", exe, " ".join(f'"{p}"' for p in params), None, 1)
    return r > 32


class Proc:
    """Open process handle (closed with the context manager)."""

    def __init__(self, pid: int, access: int = PROCESS_QUERY_LIMITED_INFORMATION):
        self.pid = pid
        self.h = k32.OpenProcess(access, False, pid) if IS_WINDOWS else None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        if self.h:
            k32.CloseHandle(self.h)
            self.h = None

    def ok(self) -> bool:
        return bool(self.h)

    def image_path(self) -> str:
        buf = create_unicode_buffer(1024)
        n = c_uint32(1024)
        if self.h and k32.QueryFullProcessImageNameW(self.h, 0, buf, byref(n)):
            return buf.value
        return ""

    def cmdline(self) -> str:
        """Command line through ProcessCommandLineInformation (Windows 8.1+, limited access is enough)."""
        if not self.h:
            return ""
        size = 1 << 16
        buf = ctypes.create_string_buffer(size)
        rl = c_uint32(0)
        st = ntdll.NtQueryInformationProcess(self.h, 60, buf, size, byref(rl))
        if st != 0:
            return ""
        length = c_uint16.from_buffer(buf, 0).value
        ptr = c_void_p.from_buffer(buf, 8).value
        return ctypes.wstring_at(ptr, length // 2) if ptr and length else ""

    def is_wow64(self) -> bool:
        v = ctypes.c_int(0)
        return bool(self.h and k32.IsWow64Process(self.h, byref(v)) and v.value)

    def read(self, addr: int, size: int) -> bytes:
        if not self.h or size <= 0:
            return b""
        buf = ctypes.create_string_buffer(size)
        got = c_size_t(0)
        if k32.ReadProcessMemory(self.h, c_void_p(addr), buf, size, byref(got)) or got.value:
            return buf.raw[:got.value]
        return b""

    def regions(self):
        """Yields MEMORY_BASIC_INFORMATION of the whole address space."""
        addr = 0
        mbi = MEMORY_BASIC_INFORMATION()
        limit = 1 << 47
        while addr < limit:
            if not k32.VirtualQueryEx(self.h, c_void_p(addr), byref(mbi), sizeof(mbi)):
                break
            yield MEMORY_BASIC_INFORMATION.from_buffer_copy(mbi)
            nxt = mbi.BaseAddress + mbi.RegionSize
            if nxt <= addr:
                break
            addr = nxt

    def query(self, addr: int) -> MEMORY_BASIC_INFORMATION | None:
        mbi = MEMORY_BASIC_INFORMATION()
        if k32.VirtualQueryEx(self.h, c_void_p(addr), byref(mbi), sizeof(mbi)):
            return mbi
        return None

    def mapped_file(self, addr: int) -> str:
        buf = create_unicode_buffer(1024)
        if psapi.GetMappedFileNameW(self.h, c_void_p(addr), buf, 1024):
            return device_to_dos(buf.value)
        return ""

    def image_base(self) -> int:
        """ImageBaseAddress from the PEB (the 32-bit PEB for WOW64 processes)."""
        if self.is_wow64():
            peb32 = c_void_p(0)
            if ntdll.NtQueryInformationProcess(self.h, 26, byref(peb32), sizeof(peb32), None) == 0 and peb32.value:
                raw = self.read(peb32.value + 8, 4)
                return int.from_bytes(raw, "little") if len(raw) == 4 else 0
            return 0
        pbi = PROCESS_BASIC_INFORMATION()
        if ntdll.NtQueryInformationProcess(self.h, 0, byref(pbi), sizeof(pbi), None) != 0 or not pbi.PebBaseAddress:
            return 0
        raw = self.read(pbi.PebBaseAddress + 0x10, 8)
        return int.from_bytes(raw, "little") if len(raw) == 8 else 0

    def modules(self) -> list[tuple[int, str]]:
        arr = (c_void_p * 2048)()
        need = c_uint32(0)
        if not psapi.EnumProcessModulesEx(self.h, arr, sizeof(arr), byref(need), 3):
            return []
        out = []
        buf = create_unicode_buffer(1024)
        for i in range(min(need.value // sizeof(c_void_p), 2048)):
            if arr[i] and psapi.GetModuleFileNameExW(self.h, c_void_p(arr[i]), buf, 1024):
                out.append((arr[i], buf.value))
        return out


_devices: dict[str, str] | None = None


def device_to_dos(path: str) -> str:
    """\\Device\\HarddiskVolume3\\x -> C:\\x"""
    global _devices
    if not IS_WINDOWS or not path.startswith("\\Device\\"):
        return path
    if _devices is None:
        # built aside and published at the end: several threads (ETW, polling, memory scan) call this at once
        found = {}
        buf = create_unicode_buffer(1024)
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            if k32.QueryDosDeviceW(f"{letter}:", buf, 1024):
                found[buf.value] = f"{letter}:"
        _devices = found
    for dev, letter in list(_devices.items()):
        if path.startswith(dev + "\\"):
            return letter + path[len(dev):]
    return path


def process_snapshot() -> dict[int, tuple[int, str]]:
    """pid -> (parent pid, exe name)."""
    out: dict[int, tuple[int, str]] = {}
    if not IS_WINDOWS:
        return out
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == c_void_p(-1).value:
        return out
    e = PROCESSENTRY32W()
    e.dwSize = sizeof(e)
    ok = k32.Process32FirstW(c_void_p(snap), byref(e))
    while ok:
        out[e.th32ProcessID] = (e.th32ParentProcessID, e.szExeFile)
        ok = k32.Process32NextW(c_void_p(snap), byref(e))
    k32.CloseHandle(c_void_p(snap))
    return out


def threads_of(pid: int) -> list[int]:
    out = []
    if not IS_WINDOWS:
        return out
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if not snap or snap == c_void_p(-1).value:
        return out
    e = THREADENTRY32()
    e.dwSize = sizeof(e)
    ok = k32.Thread32First(c_void_p(snap), byref(e))
    while ok:
        if e.th32OwnerProcessID == pid:
            out.append(e.th32ThreadID)
        ok = k32.Thread32Next(c_void_p(snap), byref(e))
    k32.CloseHandle(c_void_p(snap))
    return out


def thread_start_address(tid: int) -> int:
    h = k32.OpenThread(THREAD_QUERY_INFORMATION, False, tid)
    if not h:
        h = k32.OpenThread(THREAD_QUERY_LIMITED_INFORMATION, False, tid)
    if not h:
        return 0
    try:
        addr = c_void_p(0)
        if ntdll.NtQueryInformationThread(h, 9, byref(addr), sizeof(addr), None) == 0:
            return addr.value or 0
        return 0
    finally:
        k32.CloseHandle(h)


def process_info(pid: int) -> tuple[str, str]:
    """(image path, command line) of a running process; empty strings when it is gone or protected."""
    with Proc(pid) as p:
        if not p.ok():
            return "", ""
        return p.image_path(), p.cmdline()
