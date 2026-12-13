"""Real-time ETW consumer of Microsoft-Windows-Kernel-Process (process start/stop, thread start).

No driver and no third-party tool: a private real-time session of the documented provider. Needs Administrator.
The callback receives (event id, header pid, header tid, timestamp, user data bytes, pointer size).
"""
from __future__ import annotations

import ctypes
import threading
import uuid
from ctypes import (POINTER, Structure, byref, c_byte, c_int32, c_uint8, c_uint16, c_uint32, c_uint64, c_ushort,
                    c_void_p, c_wchar_p, sizeof)

# Windows sizes, whatever platform imports the module (ULONG = 32 bits, WCHAR = 16 bits)
c_ulong = c_uint32
c_long = c_int32
c_ulonglong = c_uint64

KERNEL_PROCESS = uuid.UUID("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716")
DNS_CLIENT = uuid.UUID("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D")   # logged in the process that asks the name
# what the sample looks at (anti-VM / anti-sandbox checks): keys opened, files opened, WMI queries
KERNEL_REGISTRY = uuid.UUID("70EB4F03-C1DE-4F73-A051-33D13D5413BD")
KW_REG_CREATE, KW_REG_OPEN, KW_REG_QUERY_VALUE = 0x1000, 0x2000, 0x400
KERNEL_FILE = uuid.UUID("EDD08927-9CC4-4E65-B970-C2560FB5C289")
KW_FILE_CREATE = 0x80
WMI_ACTIVITY = uuid.UUID("1418EF04-B0B4-4623-BF7E-D74AB47BBDAA")
KW_PROCESS, KW_THREAD, KW_IMAGE = 0x10, 0x20, 0x40
SESSION_NAME = "NetLens-KernelProcess"

WNODE_FLAG_TRACED_GUID = 0x00020000
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
EVENT_TRACE_CONTROL_STOP = 1
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
ERROR_ALREADY_EXISTS = 183
INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF
EVENT_HEADER_FLAG_32_BIT_HEADER = 0x0020


class GUID(Structure):
    _fields_ = [("Data1", c_ulong), ("Data2", c_ushort), ("Data3", c_ushort), ("Data4", c_byte * 8)]

    @classmethod
    def of(cls, u: uuid.UUID) -> "GUID":
        g = cls()
        ctypes.memmove(ctypes.addressof(g), u.bytes_le, 16)
        return g


class WNODE_HEADER(Structure):
    _fields_ = [("BufferSize", c_ulong), ("ProviderId", c_ulong), ("HistoricalContext", c_uint64),
                ("TimeStamp", c_uint64), ("Guid", GUID), ("ClientContext", c_ulong), ("Flags", c_ulong)]


class EVENT_TRACE_PROPERTIES(Structure):
    _fields_ = [("Wnode", WNODE_HEADER), ("BufferSize", c_ulong), ("MinimumBuffers", c_ulong),
                ("MaximumBuffers", c_ulong), ("MaximumFileSize", c_ulong), ("LogFileMode", c_ulong),
                ("FlushTimer", c_ulong), ("EnableFlags", c_ulong), ("AgeLimit", c_long),
                ("NumberOfBuffers", c_ulong), ("FreeBuffers", c_ulong), ("EventsLost", c_ulong),
                ("BuffersWritten", c_ulong), ("LogBuffersLost", c_ulong), ("RealTimeBuffersLost", c_ulong),
                ("LoggerThreadId", c_void_p), ("LogFileNameOffset", c_ulong), ("LoggerNameOffset", c_ulong)]


class EVENT_TRACE_HEADER(Structure):
    _fields_ = [("Size", c_ushort), ("FieldTypeFlags", c_ushort), ("Version", c_ulong), ("ThreadId", c_ulong),
                ("ProcessId", c_ulong), ("TimeStamp", c_uint64), ("Guid", GUID), ("ProcessorTime", c_uint64)]


class EVENT_TRACE(Structure):
    _fields_ = [("Header", EVENT_TRACE_HEADER), ("InstanceId", c_ulong), ("ParentInstanceId", c_ulong),
                ("ParentGuid", GUID), ("MofData", c_void_p), ("MofLength", c_ulong), ("ClientContext", c_ulong)]


class SYSTEMTIME(Structure):
    _fields_ = [(n, c_ushort) for n in ("wYear", "wMonth", "wDayOfWeek", "wDay", "wHour", "wMinute", "wSecond",
                                        "wMilliseconds")]


class TIME_ZONE_INFORMATION(Structure):
    _fields_ = [("Bias", c_long), ("StandardName", c_uint16 * 32), ("StandardDate", SYSTEMTIME),
                ("StandardBias", c_long), ("DaylightName", c_uint16 * 32), ("DaylightDate", SYSTEMTIME),
                ("DaylightBias", c_long)]


class TRACE_LOGFILE_HEADER(Structure):
    _fields_ = [("BufferSize", c_ulong), ("Version", c_ulong), ("ProviderVersion", c_ulong),
                ("NumberOfProcessors", c_ulong), ("EndTime", c_uint64), ("TimerResolution", c_ulong),
                ("MaximumFileSize", c_ulong), ("LogFileMode", c_ulong), ("BuffersWritten", c_ulong),
                ("LogInstanceGuid", GUID), ("LoggerName", c_void_p), ("LogFileName", c_void_p),
                ("TimeZone", TIME_ZONE_INFORMATION), ("BootTime", c_uint64), ("PerfFreq", c_uint64),
                ("StartTime", c_uint64), ("ReservedFlags", c_ulong), ("BuffersLost", c_ulong)]


class EVENT_DESCRIPTOR(Structure):
    _fields_ = [("Id", c_ushort), ("Version", c_uint8), ("Channel", c_uint8), ("Level", c_uint8),
                ("Opcode", c_uint8), ("Task", c_ushort), ("Keyword", c_ulonglong)]


class EVENT_HEADER(Structure):
    _fields_ = [("Size", c_ushort), ("HeaderType", c_ushort), ("Flags", c_ushort), ("EventProperty", c_ushort),
                ("ThreadId", c_ulong), ("ProcessId", c_ulong), ("TimeStamp", c_uint64), ("ProviderId", GUID),
                ("EventDescriptor", EVENT_DESCRIPTOR), ("ProcessorTime", c_uint64), ("ActivityId", GUID)]


class EVENT_RECORD(Structure):
    _fields_ = [("EventHeader", EVENT_HEADER), ("BufferContext", c_uint32), ("ExtendedDataCount", c_ushort),
                ("UserDataLength", c_ushort), ("ExtendedData", c_void_p), ("UserData", c_void_p),
                ("UserContext", c_void_p)]


EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, POINTER(EVENT_RECORD)) if hasattr(ctypes, "WINFUNCTYPE") else None
BUFFER_CALLBACK = ctypes.WINFUNCTYPE(c_ulong, c_void_p) if hasattr(ctypes, "WINFUNCTYPE") else None


class EVENT_TRACE_LOGFILEW(Structure):
    _fields_ = [("LogFileName", c_wchar_p), ("LoggerName", c_wchar_p), ("CurrentTime", c_uint64),
                ("BuffersRead", c_ulong), ("ProcessTraceMode", c_ulong), ("CurrentEvent", EVENT_TRACE),
                ("LogfileHeader", TRACE_LOGFILE_HEADER), ("BufferCallback", c_void_p), ("BufferSize", c_ulong),
                ("Filled", c_ulong), ("EventsLost", c_ulong), ("EventRecordCallback", c_void_p),
                ("IsKernelTrace", c_ulong), ("Context", c_void_p)]


EVENT_TRACE_SYSTEM_LOGGER_MODE = 0x02000000
EVENT_TRACE_FLAG_PROCESS = 0x00000001
PROCESS_GUID_DATA1 = 0x3D6FA8D0                    # classic kernel "Process" events (they carry the command line)


def _props(name: str, system_flags: int = 0):
    size = sizeof(EVENT_TRACE_PROPERTIES) + (len(name) + 1) * 2 + 1024
    buf = (c_uint8 * size)()
    p = EVENT_TRACE_PROPERTIES.from_buffer(buf)
    p.Wnode.BufferSize = size
    p.Wnode.Flags = WNODE_FLAG_TRACED_GUID
    p.Wnode.ClientContext = 2                      # system time
    p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE
    p.LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES)
    p.FlushTimer = 1
    p.BufferSize = 64
    if system_flags:
        p.LogFileMode |= EVENT_TRACE_SYSTEM_LOGGER_MODE
        p.EnableFlags = system_flags
    return buf, p


class EtwSession:
    def __init__(self, callback, keywords: int = KW_PROCESS | KW_THREAD, log=print, name: str = SESSION_NAME,
                 system_flags: int = 0, extra: list | None = None):
        """system_flags: a private "system logger" session of the kernel (Windows 8+) instead of the
        Kernel-Process provider; the callback then receives the event opcode as id."""
        self.cb = callback
        # Data1 -> (guid, keywords, cb, prefilter): prefilter(event id, header pid) decides, before any decoding,
        # whether the event is worth it (system-wide providers are chatty)
        self.extra = {x[0].fields[0]: (x[0], x[1], x[2], x[3] if len(x) > 3 else None) for x in (extra or [])}
        self.name = name
        self.system_flags = system_flags
        self.keywords = keywords
        self.log = log
        self.adv = ctypes.WinDLL("advapi32")
        self.session = c_uint64(0)
        self.trace = c_uint64(INVALID_PROCESSTRACE_HANDLE)
        self.thread: threading.Thread | None = None
        self._cb_ref = None
        self._buf = None
        self._layouts: dict[tuple[int, int], list | None] = {}
        try:
            self.tdh = ctypes.WinDLL("tdh")
            self.tdh.TdhGetEventInformation.argtypes = [c_void_p, c_ulong, c_void_p, c_void_p, POINTER(c_ulong)]
            self.tdh.TdhGetEventInformation.restype = c_ulong
        except OSError:
            self.tdh = None

    def _layout(self, rec_ptr, eid: int, ver: int):
        """Names and types of the event properties, from the provider manifest (TDH), cached per id/version."""
        key = (eid, ver)
        if key in self._layouts:
            return self._layouts[key]
        layout = None
        if self.tdh is not None:
            size = c_ulong(0)
            self.tdh.TdhGetEventInformation(rec_ptr, 0, None, None, byref(size))
            if size.value:
                buf = (c_uint8 * size.value)()
                if self.tdh.TdhGetEventInformation(rec_ptr, 0, None, buf, byref(size)) == 0:
                    layout = parse_event_info(bytes(buf))
        self._layouts[key] = layout
        if layout and isinstance(eid, int):
            self.log(f"ETW event {eid} v{ver}: " + ", ".join(n for n, *_ in layout[:12]))
        elif layout:                                 # extra providers: (Data1, id)
            self.log(f"ETW event {eid[0]:08X}/{eid[1]} v{ver}: " + ", ".join(n for n, *_ in layout[:12]))
        return layout

    def start(self) -> None:
        adv = self.adv
        adv.StartTraceW.argtypes = [POINTER(c_uint64), c_wchar_p, c_void_p]
        adv.ControlTraceW.argtypes = [c_uint64, c_wchar_p, c_void_p, c_ulong]
        adv.EnableTraceEx2.argtypes = [c_uint64, POINTER(GUID), c_ulong, c_uint8, c_ulonglong, c_ulonglong,
                                       c_ulong, c_void_p]
        adv.OpenTraceW.argtypes = [POINTER(EVENT_TRACE_LOGFILEW)]
        adv.OpenTraceW.restype = c_uint64
        adv.ProcessTrace.argtypes = [POINTER(c_uint64), c_ulong, c_void_p, c_void_p]
        adv.CloseTrace.argtypes = [c_uint64]

        buf, props = _props(self.name, self.system_flags)
        st = adv.StartTraceW(byref(self.session), self.name, buf)
        if st == ERROR_ALREADY_EXISTS:              # left over by a previous run
            b2, _ = _props(self.name)
            adv.ControlTraceW(0, self.name, b2, EVENT_TRACE_CONTROL_STOP)
            buf, props = _props(self.name, self.system_flags)
            st = adv.StartTraceW(byref(self.session), self.name, buf)
        if st != 0:
            raise OSError(st, f"StartTrace failed ({st})")
        self._buf = buf
        if not self.system_flags:
            if self.keywords:                        # 0: a session with only the extra providers
                guid = GUID.of(KERNEL_PROCESS)
                st = adv.EnableTraceEx2(self.session, byref(guid), EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5,
                                        self.keywords, 0, 0, None)
                if st != 0:
                    self.stop()
                    raise OSError(st, f"EnableTraceEx2 failed ({st})")
            for u, kw, _cb, _f in self.extra.values():
                g = GUID.of(u)
                st = adv.EnableTraceEx2(self.session, byref(g), EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5, kw, 0, 0, None)
                if st != 0:
                    self.log(f"ETW provider {u} not enabled ({st})")

        def on_event(rec_ptr):
            try:
                r = rec_ptr.contents
                h = r.EventHeader
                eid, ver = h.EventDescriptor.Id, h.EventDescriptor.Version
                ex = self.extra.get(h.ProviderId.Data1)
                if ex is not None and ex[3] is not None and not ex[3](eid, h.ProcessId):
                    return
                data = ctypes.string_at(r.UserData, r.UserDataLength) if r.UserData and r.UserDataLength else b""
                ptr = 4 if h.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER else 8
                if ex is not None:
                    layout = self._layout(rec_ptr, (h.ProviderId.Data1, eid), ver)
                    ex[2](eid, h.ProcessId, decode_props(layout, data, ptr) if layout else {})
                    return
                if h.ProviderId.Data1 != 0x22FB2CD6 and not self.system_flags:
                    return
                if self.system_flags:
                    if h.ProviderId.Data1 != PROCESS_GUID_DATA1 or h.EventDescriptor.Opcode != 1:
                        return
                    eid = 1                          # process start
                props = None
                if eid in (1, 2, 3):
                    layout = self._layout(rec_ptr, eid, ver)
                    if layout:
                        props = decode_props(layout, data, ptr)
                self.cb(eid, ver, h.ProcessId, h.ThreadId, h.TimeStamp, props, data, ptr)
            except Exception as e:                  # an exception must never cross the C callback
                self.log(f"etw: {type(e).__name__}: {e}")

        self._cb_ref = EVENT_RECORD_CALLBACK(on_event)
        lf = EVENT_TRACE_LOGFILEW()
        lf.LoggerName = self.name
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        lf.EventRecordCallback = ctypes.cast(self._cb_ref, c_void_p)
        self._lf = lf
        self.trace = c_uint64(adv.OpenTraceW(byref(lf)))
        if self.trace.value == INVALID_PROCESSTRACE_HANDLE:
            err = ctypes.get_last_error()
            self.stop()
            raise OSError(err, f"OpenTrace failed ({err})")
        self.thread = threading.Thread(target=self._process, daemon=True, name="etw")
        self.thread.start()

    def _process(self):
        h = (c_uint64 * 1)(self.trace.value)
        self.adv.ProcessTrace(h, 1, None, None)      # blocks until the session stops

    def stop(self) -> None:
        try:
            b, _ = _props(self.name)
            self.adv.ControlTraceW(0, self.name, b, EVENT_TRACE_CONTROL_STOP)
        except Exception:
            pass
        if self.trace.value != INVALID_PROCESSTRACE_HANDLE:
            try:
                self.adv.CloseTrace(self.trace)
            except Exception:
                pass
            self.trace = c_uint64(INVALID_PROCESSTRACE_HANDLE)
        if self.thread:
            self.thread.join(timeout=3)


# --- payload layouts of Microsoft-Windows-Kernel-Process -------------------------------------------------

def _wstr(data: bytes, off: int) -> tuple[str, int]:
    end = off
    while end + 1 < len(data) and data[end:end + 2] != b"\0\0":
        end += 2
    return data[off:end].decode("utf-16le", "replace"), end + 2


# --- decoding with the manifest (TDH) -------------------------------------------------------------------

FIXED = {3: 1, 4: 1, 5: 2, 6: 2, 7: 4, 8: 4, 9: 8, 10: 8, 11: 4, 12: 8, 13: 4, 15: 16, 17: 8, 18: 16, 20: 4, 21: 8}


def parse_event_info(buf: bytes) -> list | None:
    """TRACE_EVENT_INFO -> [(name, in_type, flags, count, length)] of the top-level properties."""
    count = int.from_bytes(buf[104:108], "little")       # TopLevelPropertyCount
    out = []
    for i in range(count):
        off = 112 + 24 * i
        flags, name_off = int.from_bytes(buf[off:off + 4], "little"), int.from_bytes(buf[off + 4:off + 8], "little")
        in_type = int.from_bytes(buf[off + 8:off + 10], "little")
        cnt = int.from_bytes(buf[off + 16:off + 18], "little")
        length = int.from_bytes(buf[off + 18:off + 20], "little")
        name, _ = _wstr(buf, name_off)
        out.append((name, in_type, flags, cnt, length))
    return out or None


def decode_props(layout: list, data: bytes, ptr: int) -> dict:
    """Values of the simple properties, in order, until a type that cannot be sized is met."""
    out, off = {}, 0
    for name, t, flags, cnt, length in layout:
        if flags & 0x1:                                   # struct
            break
        n = cnt if flags & 0x20 or cnt > 1 else 1        # fixed count
        if flags & 0x4:                                   # count given by another property
            break
        for _ in range(n):
            if off > len(data):
                return out
            if t == 1:                                    # UNICODESTRING
                v, off = _wstr(data, off)
            elif t == 2:                                  # ANSISTRING
                end = data.find(b"\0", off)
                end = len(data) if end < 0 else end
                v, off = data[off:end].decode("latin-1"), end + 1
            elif t == 16 or t == 308:                     # POINTER, SIZET
                v, off = int.from_bytes(data[off:off + ptr], "little"), off + ptr
            elif t in (19, 310):                          # SID (WBEMSID has a TOKEN_USER header first)
                if t == 310:
                    off += 2 * ptr
                sub = data[off + 1] if off + 1 < len(data) else 0
                v, off = data[off:off + 8 + 4 * sub].hex(), off + 8 + 4 * sub
            elif t == 14 and flags & 0x10:                # BINARY with fixed length
                v, off = data[off:off + length].hex(), off + length
            elif t in FIXED:
                size = FIXED[t]
                v, off = int.from_bytes(data[off:off + size], "little"), off + size
            else:
                return out
            out[name] = v if n == 1 else out.get(name, []) + [v]
    return out


# --- payload layouts of Microsoft-Windows-Kernel-Process (fallback when TDH is not available) -------------

def _sid_len(data: bytes, off: int) -> int:
    return 8 + 4 * data[off + 1] if off + 1 < len(data) else 0


def parse_process_start(data: bytes, version: int, props: dict | None = None) -> dict:
    """ProcessStart (id 1). The manifest changed over the Windows versions:
    v0  ProcessID, CreateTime, ParentProcessID, SessionID, ImageName
    v1  ProcessID, CreateTime, ParentProcessID, SessionID, Flags, ImageName, ...
    v2  ProcessID, ProcessSequenceNumber, CreateTime, ParentProcessID, ParentProcessSequenceNumber, SessionID,
        Flags, ImageName, ...
    v3  ... Flags, ProcessTokenElevationType, ProcessTokenIsElevated, MandatoryLabel (SID), ImageName, ..."""
    if props and "ProcessID" in props and "ImageName" in props:
        return {"pid": props["ProcessID"], "ppid": props.get("ParentProcessID", 0), "image": props["ImageName"]}
    u32 = lambda o: int.from_bytes(data[o:o + 4], "little")
    if version <= 1:
        pid, ppid = u32(0), u32(12)
        off = 24 if version == 1 else 20
    else:
        pid, ppid = u32(0), u32(20)
        off = 40
        if version >= 3:
            off = 48 + _sid_len(data, 48)
    image, _ = _wstr(data, off)
    return {"pid": pid, "ppid": ppid, "image": image}


def parse_kernel_process(data: bytes, version: int, ptr: int, props: dict | None = None) -> dict:
    """Classic kernel Process/Start (v3-v5): UniqueProcessKey, ProcessId, ParentId, SessionId, ExitStatus,
    DirectoryTableBase, [Flags], UserSID, ImageFileName (ANSI), CommandLine, ..."""
    if props and "ProcessId" in props:
        return {"pid": props["ProcessId"], "ppid": props.get("ParentId", 0),
                "image": props.get("ImageFileName", ""), "cmdline": props.get("CommandLine", "")}
    u32 = lambda o: int.from_bytes(data[o:o + 4], "little")
    off = ptr
    pid, ppid = u32(off), u32(off + 4)
    off += 16 + ptr
    if version >= 4:
        off += 4
    off += 2 * ptr                                     # TOKEN_USER in front of the SID
    off += _sid_len(data, off)
    end = data.find(b"\0", off)
    end = len(data) if end < 0 else end
    image = data[off:end].decode("latin-1")
    cmd, _ = _wstr(data, end + 1)
    return {"pid": pid, "ppid": ppid, "image": image, "cmdline": cmd}


def parse_thread_start(data: bytes, ptr: int, props: dict | None = None) -> dict:
    """ThreadStart (id 3): ProcessID, ThreadID, StackBase, StackLimit, UserStackBase, UserStackLimit,
    StartAddr, Win32StartAddr, ..."""
    if props and "ProcessID" in props and "ThreadID" in props:
        return {"pid": props["ProcessID"], "tid": props["ThreadID"], "start": props.get("StartAddr", 0),
                "win32_start": props.get("Win32StartAddr", 0)}
    pid, tid = int.from_bytes(data[0:4], "little"), int.from_bytes(data[4:8], "little")
    off = 8 + 4 * ptr
    start = int.from_bytes(data[off:off + ptr], "little")
    w32 = int.from_bytes(data[off + ptr:off + 2 * ptr], "little")
    return {"pid": pid, "tid": tid, "start": start, "win32_start": w32}


assert sizeof(EVENT_TRACE_PROPERTIES) == 120 and sizeof(EVENT_RECORD) == 112 and sizeof(EVENT_TRACE_LOGFILEW) == 448
