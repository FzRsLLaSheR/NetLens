"""Read-only inspection of a process memory: hollowing, PE images in private memory, threads starting outside any
module. Suspicious images are dumped to disk (never executed) with their basic PE header information."""
from __future__ import annotations

import ntpath
import os
import struct
import time

from . import win

MAX_DUMP = 64 << 20


def _is_pe(head: bytes) -> tuple[bool, str]:
    """(found, how): a PE header at the start of a region, also with the MZ erased."""
    if len(head) < 0x40:
        return False, ""
    if head[:2] == b"MZ":
        off = struct.unpack_from("<I", head, 0x3C)[0]
        if 0x40 <= off < len(head) - 6 and head[off:off + 4] == b"PE\0\0":
            return True, "PE image"
    for off in range(0x40, min(len(head) - 6, 0x400), 8):
        if head[off:off + 4] == b"PE\0\0" and head[off + 4:off + 6] in (b"\x4c\x01", b"\x64\x86"):
            return True, "PE image with erased MZ header"
    return False, ""


def _header_fields(head: bytes) -> dict:
    try:
        off = struct.unpack_from("<I", head, 0x3C)[0]
        if head[off:off + 4] != b"PE\0\0":
            return {}
        machine, nsec, ts = struct.unpack_from("<HHI", head, off + 4)
        opt = off + 24
        magic = struct.unpack_from("<H", head, opt)[0]
        ep = struct.unpack_from("<I", head, opt + 16)[0]
        size_img = struct.unpack_from("<I", head, opt + 56)[0]
        return {"machine": machine, "sections": nsec, "timestamp": ts, "entry": ep, "size_of_image": size_img,
                "magic": magic}
    except struct.error:
        return {}


class MemScanner:
    def __init__(self, dump_dir: str, analyze=None, log=print):
        self.dump_dir = dump_dir
        self.analyze = analyze                      # callable(path) -> dict (PE header summary), optional
        self.log = log
        self.dumped: set[tuple[int, int]] = set()
        import threading
        self.lock = threading.Lock()

    def scan(self, pid: int, name: str = "", in_tree: bool = False) -> list[dict]:
        with self.lock:                             # the periodic scan and "Scan memory now" never overlap
            return self._scan(pid, name, in_tree)

    def _scan(self, pid: int, name: str = "", in_tree: bool = False) -> list[dict]:
        out: list[dict] = []
        with win.Proc(pid, win.PROCESS_QUERY_INFORMATION | win.PROCESS_VM_READ) as p:
            if not p.ok():
                return out
            path = p.image_path()
            name = name or ntpath.basename(path)
            regions = list(p.regions())
            image_regions = [(r.BaseAddress, r.BaseAddress + r.RegionSize) for r in regions
                             if r.State == win.MEM_COMMIT and r.Type == win.MEM_IMAGE]

            # 1) the main image: hollowing replaces or modifies it
            base = p.image_base()
            if base:
                mbi = p.query(base)
                if mbi is not None and mbi.Type != win.MEM_IMAGE:
                    out.append(self._finding(p, pid, name, "hollowing", "critical", base,
                                             f"The image base 0x{base:x} of {name} is {_type(mbi.Type)} memory, "
                                             f"not a mapped image: the original program was replaced (process "
                                             f"hollowing)", regions))
                elif mbi is not None:
                    mapped = p.mapped_file(base)
                    if mapped and path and ntpath.basename(mapped).lower() != ntpath.basename(path).lower():
                        out.append(self._finding(p, pid, name, "image_mismatch", "critical", base,
                                                 f"The image at 0x{base:x} is mapped from {mapped}, not from "
                                                 f"{path}", regions))
                    else:
                        diff = self._compare_with_disk(p, base, path)
                        if diff:
                            out.append(self._finding(p, pid, name, "image_modified", "critical", base,
                                                     f"The image of {name} in memory differs from the file on "
                                                     f"disk: {diff}", regions))

            # 2) PE images and executable code in private / mapped-without-file memory
            allocs: dict[int, list] = {}
            for r in regions:
                if r.State == win.MEM_COMMIT and r.Type in (win.MEM_PRIVATE, win.MEM_MAPPED):
                    allocs.setdefault(r.AllocationBase, []).append(r)
            is_dotnet = any(ntpath.basename(m).lower() in ("clr.dll", "coreclr.dll", "mscorwks.dll")
                            for _, m in p.modules())
            for ab, rs in allocs.items():
                if ab == base:
                    continue
                execs = [r for r in rs if (r.Protect & 0xFF) in win.EXEC_PROTECT and not r.Protect & win.PAGE_GUARD]
                head = p.read(rs[0].BaseAddress, 0x1000) if not rs[0].Protect & (win.PAGE_GUARD | win.PAGE_NOACCESS) \
                    else b""
                found, how = _is_pe(head)
                if found and execs:
                    prot = ",".join(sorted({win.PROTECT_NAME.get(r.Protect & 0xFF, hex(r.Protect)) for r in rs}))
                    out.append(self._finding(p, pid, name, "pe_in_memory", "high", ab,
                                             f"{how} in executable {_type(rs[0].Type)} memory at 0x{ab:x} ({prot}), "
                                             f"not loaded from a file", regions))
                elif found and rs[0].Type == win.MEM_PRIVATE and how == "PE image":
                    # a PE only as data (read/write): a payload waiting to be mapped, or just a file read in memory
                    out.append(self._finding(p, pid, name, "pe_in_data", "low", ab,
                                             f"{how} stored in private read/write memory at 0x{ab:x}", regions))
                elif execs and not is_dotnet:
                    size = sum(r.RegionSize for r in execs)
                    if size >= 0x10000:
                        prot = ",".join(sorted({win.EXEC_PROTECT[r.Protect & 0xFF] for r in execs}))
                        detail = (f"{size:,} bytes of executable {_type(rs[0].Type)} memory at 0x{ab:x} ({prot}) "
                                  f"without a backing file")
                        if in_tree:                  # shellcode of the sample (decrypted beacon, stage 2): dump it
                            f = self._finding(p, pid, name, "unbacked_exec", "low", ab, detail, regions)
                            f["size"] = f.get("size", size)
                            out.append(f)
                        else:
                            out.append({"pid": pid, "process": name, "kind": "unbacked_exec", "severity": "low",
                                        "address": ab, "size": size, "detail": detail, "time": time.time()})

            # 3) threads that start outside every loaded module
            for tid in win.threads_of(pid):
                addr = win.thread_start_address(tid)
                if not addr or any(lo <= addr < hi for lo, hi in image_regions):
                    continue
                mbi = p.query(addr)
                if mbi is None or mbi.State != win.MEM_COMMIT or mbi.Type == win.MEM_IMAGE:
                    continue                         # inside a mapped image: a module loaded after the region list
                out.append(self._finding(p, pid, name, "unbacked_thread", "high", mbi.AllocationBase,
                                         f"Thread {tid} starts at 0x{addr:x}, in {_type(mbi.Type)} memory outside "
                                         f"any module (injected code)", regions, dump=mbi.Type in (win.MEM_PRIVATE, win.MEM_MAPPED)))
        return out

    # --- helpers ----------------------------------------------------------------------------------------
    def _finding(self, p, pid, name, kind, severity, addr, detail, regions, dump: bool = True) -> dict:
        f = {"pid": pid, "process": name, "kind": kind, "severity": severity, "address": addr, "detail": detail,
             "time": time.time()}
        if dump and (pid, addr) not in self.dumped:
            data = self._read_allocation(p, addr, regions)
            if data:
                self.dumped.add((pid, addr))
                os.makedirs(self.dump_dir, exist_ok=True)
                fn = os.path.join(self.dump_dir, f"{name}_{pid}_0x{addr:x}.bin")
                with open(fn, "wb") as fh:
                    fh.write(data)
                import hashlib
                f["dump"] = fn
                f["size"] = len(data)
                f["sha256"] = hashlib.sha256(data).hexdigest()
                try:                                 # configuration of a known implant (Cobalt Strike...)
                    from ..configs import find as find_config
                    cfg = find_config(data)
                    if cfg:
                        f["config"] = cfg
                        f["detail"] += f" - {cfg['summary']}"
                except Exception:
                    pass
                try:                                 # strings of anti-VM / anti-analysis checks
                    from ..antivm import strings_in
                    f["antivm_strings"] = strings_in(data)
                except Exception:
                    pass
                found, _ = _is_pe(data[:0x1000])
                if found and self.analyze:
                    try:
                        f["analysis"] = self.analyze(fn)
                    except Exception as e:
                        f["analysis"] = {"error": f"{type(e).__name__}: {e}"}
        return f

    @staticmethod
    def _read_allocation(p, base: int, regions) -> bytes:
        """All the committed regions of one allocation, unreadable pages as zeros."""
        rs = [r for r in regions if r.AllocationBase == base]
        if not rs:
            return b""
        rs.sort(key=lambda r: r.BaseAddress)
        out = bytearray()
        for r in rs:
            if len(out) >= MAX_DUMP:
                break
            gap = r.BaseAddress - (base + len(out))
            if gap > 0:
                out += b"\0" * gap
            if r.State == win.MEM_COMMIT and not r.Protect & (win.PAGE_GUARD | win.PAGE_NOACCESS):
                data = p.read(r.BaseAddress, r.RegionSize)
                out += data + b"\0" * (r.RegionSize - len(data))
            else:
                out += b"\0" * r.RegionSize
        return bytes(out[:MAX_DUMP])

    @staticmethod
    def _compare_with_disk(p, base: int, path: str) -> str:
        if not path or not os.path.exists(path):
            return ""
        mem = p.read(base, 0x1000)
        try:
            with open(path, "rb") as fh:
                disk = fh.read(0x1000)
        except OSError:
            return ""
        a, b = _header_fields(mem), _header_fields(disk)
        if not a or not b:
            return "the PE header in memory is not valid" if b and not a else ""
        diffs = [f"{k} {b[k]:#x} on disk, {a[k]:#x} in memory" for k in ("entry", "size_of_image", "timestamp",
                                                                          "sections") if a.get(k) != b.get(k)]
        return "; ".join(diffs)


def _type(t: int) -> str:
    return {win.MEM_PRIVATE: "private", win.MEM_MAPPED: "mapped", win.MEM_IMAGE: "image"}.get(t, hex(t))
