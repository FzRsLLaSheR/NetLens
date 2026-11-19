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
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    return out
