"""Basic header information of a PE extracted by NetLens (memory dump or downloaded file). Nothing is executed."""
from __future__ import annotations

import datetime as dt
import hashlib


def summary(path: str) -> dict:
    with open(path, "rb") as fh:
        data = fh.read()
    out = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
        fh_, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
        dirs = oh.DATA_DIRECTORY
        out.update({
            "machine": pefile.MACHINE_TYPE.get(fh_.Machine, hex(fh_.Machine)).replace("IMAGE_FILE_MACHINE_", ""),
            "type": "DLL" if fh_.Characteristics & 0x2000 else "EXE",
            "dotnet": len(dirs) > 14 and dirs[14].VirtualAddress != 0,
            "compile_time": dt.datetime.fromtimestamp(fh_.TimeDateStamp, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            "image_base": hex(oh.ImageBase),
            "entry_point": hex(oh.AddressOfEntryPoint),
            "size_of_image": oh.SizeOfImage,
            "sections": [s.Name.rstrip(b"\0").decode("latin-1") for s in pe.sections][:16],
        })
        # what a reader of the dump wants at once: the build path, and signs of packing
        try:
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"]])
            for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
                pdb = getattr(getattr(d, "entry", None), "PdbFileName", b"")
                if pdb:
                    out["pdb"] = pdb.rstrip(b"\0").decode("utf-8", "replace")[:260]
                    break
        except Exception:
            pass
        traits = []
        if not fh_.TimeDateStamp:
            traits.append("zeroed timestamp")
        if not pe.parse_rich_header() and not out.get("dotnet"):
            traits.append("no Rich header")
        ep_sec = next((x for x in pe.sections if x.VirtualAddress <= oh.AddressOfEntryPoint
                       < x.VirtualAddress + max(x.Misc_VirtualSize, x.SizeOfRawData)), None)
        if ep_sec is not None:
            name = ep_sec.Name.rstrip(b"\0").decode("latin-1")
            out["entry_section"] = name
            if name.lower() not in (".text", "code", ".code", "text"):
                traits.append(f"entry point in {name}")
        for x in pe.sections:
            if x.Characteristics & 0xE0000000 == 0xE0000000:
                traits.append(f"{x.Name.rstrip(b'\0').decode('latin-1')} is RWX")
        out["packer_traits"] = traits[:8]
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    if "pdb" not in out:                       # memory dumps: the debug directory is at its RVA, not its file offset
        import re
        m = re.search(rb"RSDS.{20}([\x20-\x7e]{3,250}?\.pdb)\x00", data[:8 << 20], re.S | re.I)
        if m:
            out["pdb"] = m.group(1).decode("latin-1")
    # libraries a reader recognises at once (stealers carry SQLite to read the browser databases)
    marks = []
    if b"SQLite format 3" in data or b"sqlite_master" in data:
        marks.append("SQLite")
    if b"Login Data" in data or b"Web Data" in data or b"\x00L\x00o\x00g\x00i\x00n\x00 \x00D\x00a\x00t\x00a" in data:
        marks.append("browser database names")
    if marks:
        out["embedded"] = marks
    return out
