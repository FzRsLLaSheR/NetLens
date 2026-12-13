"""What a sample can see of the virtual machine: the usual anti-VM checks, run once by NetLens on its own VM at the
start of a session. NetLens only reports them (it hides nothing): when a sample stops early, this tells which of
its checks would have found the VM."""
from __future__ import annotations

import os

from .. import antivm

KEYS = [
    r"SOFTWARE\Oracle\VirtualBox Guest Additions",
    r"HARDWARE\ACPI\DSDT\VBOX__",
    r"SYSTEM\CurrentControlSet\Services\VBoxGuest",
    r"SYSTEM\CurrentControlSet\Services\VBoxService",
    r"SOFTWARE\VMware, Inc.\VMware Tools",
    r"SYSTEM\CurrentControlSet\Services\vmtools",
    r"SYSTEM\CurrentControlSet\Services\vmhgfs",
    r"SYSTEM\CurrentControlSet\Services\vmmouse",
    r"SYSTEM\CurrentControlSet\Services\vm3dmp",
    r"SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters",
    r"SYSTEM\CurrentControlSet\Services\vmicheartbeat",
    r"SYSTEM\CurrentControlSet\Services\netkvm",
    r"SYSTEM\CurrentControlSet\Services\qemu-ga",
    r"SYSTEM\CurrentControlSet\Services\xenevtchn",
    r"SOFTWARE\Parallels",
    r"SOFTWARE\Wine",
    r"SOFTWARE\Sandboxie",
]
FILES = [
    r"System32\drivers\vmmouse.sys", r"System32\drivers\vmhgfs.sys", r"System32\drivers\vm3dmp.sys",
    r"System32\drivers\vmci.sys", r"System32\drivers\VBoxMouse.sys", r"System32\drivers\VBoxGuest.sys",
    r"System32\drivers\VBoxSF.sys", r"System32\VBoxService.exe", r"System32\VBoxTray.exe",
    r"System32\drivers\vmgid.sys", r"System32\drivers\netkvm.sys", r"System32\drivers\balloon.sys",
]
PROGRAMS = [r"%ProgramFiles%\VMware\VMware Tools", r"%ProgramFiles%\Oracle\VirtualBox Guest Additions"]
PROCESSES = ["vmtoolsd.exe", "vmwaretray.exe", "vmwareuser.exe", "vboxservice.exe", "vboxtray.exe", "vmsrvc.exe",
             "vmusrvc.exe", "qemu-ga.exe", "prl_tools.exe", "xenservice.exe", "wireshark.exe", "procmon.exe",
             "procmon64.exe", "procexp.exe", "procexp64.exe", "x64dbg.exe", "x32dbg.exe", "ollydbg.exe", "fiddler.exe",
             "processhacker.exe", "tcpview.exe", "dnspy.exe", "pestudio.exe"]
# first three bytes of the MAC address of virtual adapters
OUI = {"000569": "VMware", "000c29": "VMware", "001c14": "VMware", "005056": "VMware", "080027": "VirtualBox",
       "0a0027": "VirtualBox", "00155d": "Hyper-V", "525400": "QEMU/KVM", "001c42": "Parallels", "00163e": "Xen"}


def _reg_value(path: str, name: str) -> str:
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
            return str(winreg.QueryValueEx(k, name)[0])
    except OSError:
        return ""


def _reg_exists(path: str) -> bool:
    import winreg
    try:
        winreg.CloseKey(winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path))
        return True
    except OSError:
        return False


def check(process_names: list[str] | None = None) -> list[dict]:
    """[{"check", "value", "product"}] of what gives the VM away; empty when nothing common does."""
    out = []

    def add(check_, value, product):
        out.append({"check": check_, "value": value, "product": product})
    for k in KEYS:
        if _reg_exists(k):
            add("registry key", "HKLM\\" + k, (antivm.registry("\\" + k) or ("VM", ""))[0])
    windir = os.environ.get("SystemRoot", r"C:\Windows")
    for f in FILES:
        path = os.path.join(windir, f)
        if os.path.exists(path):
            add("file", path, (antivm.file(path) or ("VM", ""))[0])
    for d in PROGRAMS:
        path = os.path.expandvars(d)
        if os.path.isdir(path):
            add("folder", path, (antivm.file(path) or ("VM", ""))[0])
    for path, name in ((r"HARDWARE\DESCRIPTION\System\BIOS", "SystemManufacturer"),
                       (r"HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName"),
                       (r"HARDWARE\DESCRIPTION\System\BIOS", "BIOSVendor"),
                       (r"HARDWARE\DESCRIPTION\System", "SystemBiosVersion"),
                       (r"HARDWARE\DESCRIPTION\System", "VideoBiosVersion"),
                       (r"HARDWARE\DEVICEMAP\Scsi\Scsi Port 0\Scsi Bus 0\Target Id 0\Logical Unit Id 0", "Identifier")):
        v = _reg_value(path, name)
        if v and antivm.VM_WORDS.search(v):
            add("hardware string", f"{name} = {v}"[:160], _product(v))
    names = {n.lower() for n in (process_names or [])}
    for n in PROCESSES:
        if n in names:
            add("running process", n, "analysis tools" if not n.startswith(("vm", "vbox", "qemu", "prl", "xen"))
                else _product(n))
    try:
        import uuid
        mac = f"{uuid.getnode():012x}"
        if mac[:6] in OUI:
            add("MAC address", ":".join(mac[i:i + 2] for i in range(0, 12, 2)), OUI[mac[:6]])
    except Exception:
        pass
    try:                                         # small machines: the classic "real PC" thresholds
        import ctypes

        class MEMSTAT(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_uint32), ("dwMemoryLoad", ctypes.c_uint32)] + \
                       [(n, ctypes.c_uint64) for n in ("total", "avail", "tpage", "apage", "tvirt", "avirt", "aext")]
        ms = MEMSTAT()
        ms.dwLength = ctypes.sizeof(MEMSTAT)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)) and ms.total < 4 * 1024 ** 3:
            add("memory", f"{ms.total / 1024 ** 3:.1f} GB RAM (checks often want 4 GB or more)", "generic")
        if (os.cpu_count() or 0) < 2:
            add("CPU", f"{os.cpu_count()} logical processor (checks often want 2 or more)", "generic")
        import shutil
        total = shutil.disk_usage(os.environ.get("SystemDrive", "C:") + "\\").total
        if total < 80 * 1024 ** 3:
            add("disk", f"system disk {total / 1024 ** 3:.0f} GB (checks often want 80-100 GB or more)", "generic")
        up = ctypes.windll.kernel32.GetTickCount64() / 1000
        if up < 600:
            add("uptime", f"{up / 60:.0f} min since boot (a freshly restored snapshot; some samples want more)",
                "generic")
    except Exception:
        pass
    return out


def _product(text: str) -> str:
    t = text.lower()
    for word, product in (("vmware", "VMware"), ("vbox", "VirtualBox"), ("virtualbox", "VirtualBox"),
                          ("innotek", "VirtualBox"), ("qemu", "QEMU/KVM"), ("kvm", "QEMU/KVM"), ("bochs", "QEMU/KVM"),
                          ("xen", "Xen"), ("parallels", "Parallels"), ("prl", "Parallels"), ("hyper-v", "Hyper-V"),
                          ("virtual", "Hyper-V")):
        if word in t:
            return product
    return "VM"
