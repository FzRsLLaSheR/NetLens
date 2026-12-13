"""Anti-VM / anti-sandbox checks: which registry keys, files, devices and WMI classes a sample looks at to tell a
virtual machine or an analysis box from a real computer, and the strings of such checks in memory.

Only what the sample did is matched here; the live session collects it from ETW (Kernel-Registry, Kernel-File,
WMI-Activity) for the processes of the sample. Checks done with CPUID / RDTSC, by listing processes or windows,
reading the MAC address or the SMBIOS tables leave no trace there: the strings found in the memory dumps (CPUID
vendor names, process names of VM tools...) are the only hint of those.
"""
from __future__ import annotations

import re

# (product, what it reveals, regex on the normalised path); "generic" entries are places a check reads but that
# other programs read too: they count only next to others
_REG = [
    ("VirtualBox", "Guest Additions", r"\\software\\oracle\\virtualbox guest additions"),
    ("VirtualBox", "ACPI table of VirtualBox", r"\\hardware\\acpi\\(dsdt|fadt|rsdt)\\vbox"),
    ("VirtualBox", "VirtualBox driver / service", r"\\services\\vbox(guest|mouse|service|sf|video|wddm|tray)\b"),
    ("VMware", "VMware Tools", r"\\software\\vmware, inc\.(\\vmware tools)?"),
    ("VMware", "VMware driver / service",
     r"\\services\\(vmtools|vmhgfs|vmmouse|vmrawdsk|vmusbmouse|vmvss|vmscsi|vmxnet\d*|vmx_svga|vmmemctl|vm3dmp|vmci|vmusb)\b"),
    ("Hyper-V", "Hyper-V guest parameters", r"\\software\\microsoft\\virtual machine\\guest"),
    ("Hyper-V", "Hyper-V integration service", r"\\services\\(vmicheartbeat|vmicvss|vmicshutdown|vmicexchange|vmictimesync)\b"),
    ("QEMU/KVM", "VirtIO / QEMU driver or agent", r"\\services\\(viostor|vioscsi|netkvm|balloon|qemu-ga|vioser|viofs)\b"),
    ("Parallels", "Parallels driver / tools", r"\\services\\prl_|\\software\\parallels"),
    ("Xen", "Xen driver / ACPI table", r"\\services\\xen(evtchn|net|vbd|svc|bus)\b|\\hardware\\acpi\\dsdt\\xen"),
    ("Wine", "Wine", r"\\software\\wine\b"),
    ("Sandboxie", "Sandboxie", r"\\software\\sandboxie|\\services\\sbiedrv\b"),
    ("Cuckoo / CAPE", "analysis agent", r"\\software\\(cuckoo|cape)\b"),
    ("generic", "disk device names (VBOX HARDDISK, VMware Virtual disk...)",
     r"\\services\\disk\\enum\b|\\enum\\(ide|scsi)\b|\\devicemap\\scsi\\scsi port \d"),
    ("generic", "BIOS / system manufacturer strings",
     r"\\hardware\\description\\system\\bios\b|\\control\\systeminformation\b"),
]

_FILE = [
    ("VMware", "VMware driver",
     r"\\drivers\\(vmmouse|vmhgfs|vmci|vmx86|vmrawdsk|vmusbmouse|vmkdb|vmnetuserif|vmnetadapter|vm3dmp|vmmemctl|vmxnet\d*)\.sys$"),
    ("VMware", "VMware Tools", r"\\program files( \(x86\))?\\vmware\\vmware tools|\\vmtoolsd\.exe$|\\vmguestlib\.dll$"),
    ("VirtualBox", "VirtualBox driver",
     r"\\drivers\\(vboxmouse|vboxguest|vboxsf|vboxvideo|vboxwddm)\.sys$"),
    ("VirtualBox", "VirtualBox Guest Additions file",
     r"\\(vboxdisp|vboxhook|vboxmrxnp|vboxogl\w*|vboxservice|vboxtray|vboxcontrol)\.(dll|exe)$|\\oracle\\virtualbox guest additions"),
    ("VirtualBox", "VirtualBox device", r"^\\device\\(vboxguest|vboxminirdr|vboxtrayipc)|\\namedpipe\\vboxtray"),
    ("VMware", "VMware device", r"^\\device\\(hgfs|vmci)\b"),
    ("Hyper-V", "Hyper-V driver", r"\\drivers\\(vmgid|hyperkbd|vmstorfl|vmbusr)\.sys$"),
    ("QEMU/KVM", "VirtIO / QEMU file", r"\\drivers\\(balloon|netkvm|vioinput|viofs|vioser|viostor|qemupciserial)\.sys$|\\qemu-ga"),
    ("Parallels", "Parallels driver", r"\\drivers\\prl\w*\.sys$"),
    ("Sandboxie", "Sandboxie", r"\\sbiedll\.dll$|\\sandboxie\\"),
    ("Cuckoo / CAPE", "analysis agent", r"\\(agent\.pyw?|analyzer\.py)$|^[a-z]:\\analysis\\|\\namedpipe\\cuckoo"),
    ("analysis tools", "analysis tool", r"\\(wireshark|procmon64?|procexp64?|x64dbg|x32dbg|ollydbg|idaq64?|ida64?|fiddler|"
                                        r"processhacker|dnspy|pestudio|regshot|tcpview|autoruns)\.exe$"),
]

# WMI classes read to profile the hardware: the usual checks of temperature sensors, fans, BIOS / board vendor,
# disk model, video adapter, cores and memory
_WMI_VM = re.compile(r"\b(msacpi_thermalzonetemperature|win32_fan|win32_temperatureprobe|cim_temperaturesensor|"
                     r"win32_voltageprobe|win32_bios|win32_baseboard|win32_computersystem(product)?|win32_diskdrive|"
                     r"win32_pnpentity|win32_pnpsigneddriver|win32_cachememory|win32_portconnector|cim_memory|"
                     r"win32_memorydevice|win32_systemenclosure)\b", re.I)
# classes read to describe the computer (they fill the registration of RATs and stealers): discovery, not anti-VM
_WMI_INFO = re.compile(r"\b(win32_videocontroller|win32_processor|win32_physicalmemory|win32_logicaldisk|"
                       r"win32_networkadapter(configuration)?|win32_operatingsystem|win32_useraccount|"
                       r"win32_desktopmonitor|win32_sounddevice)\b", re.I)
_WMI_AV = re.compile(r"\b(antivirusproduct|firewallproduct|antispywareproduct)\b", re.I)
_WMI_PROC = re.compile(r"\bwin32_process\b|\bwin32_service\b", re.I)
VM_WORDS = re.compile(r"vmware|virtualbox|vbox|qemu|xen|virtual|kvm|hyper-v|parallels|innotek|bochs", re.I)

# strings of anti-VM / anti-sandbox code in memory: (product, regex on the text)
_STRINGS = [
    ("CPUID", r"VMwareVMware|VBoxVBoxVBox|KVMKVMKVM|Microsoft Hv|XenVMMXenVMM|prl hyperv|bhyve bhyve| lrpepyh vr|TCGTCGTCGTCG"),
    ("VMware", r"VMware Virtual Platform|VMware, Inc|vmtoolsd|vmwaretray|vmwareuser|vmGuestLib|VMware SVGA|\bvmhgfs\b|\bvmmouse\b"),
    ("VirtualBox", r"VirtualBox|VBOX HARDDISK|VBoxService|VBoxTray|VBoxGuest|innotek GmbH|VBOX__|VBoxMouse"),
    ("QEMU/KVM", r"QEMU HARDDISK|QEMU Virtual|qemu-ga|\bBOCHS\b|Red Hat VirtIO"),
    ("Hyper-V", r"Virtual Machine Bus|vmicheartbeat|Hyper-V Video"),
    ("Parallels", r"Parallels Software|prl_tools|prl_cc"),
    ("Xen", r"\bXenVMM|xenservice|Xen HVM"),
    ("Sandboxie", r"SbieDll|SandboxieRpcSs|SbieCtrl"),
    ("Wine", r"wine_get_unix_file_name|wine_get_version"),
    ("Cuckoo / CAPE", r"cuckoomon|\bcuckoo\b|\\analyzer\\|capemon"),
    ("hardware profiling", r"MSAcpi_ThermalZoneTemperature|Win32_Fan\b|Win32_CacheMemory|Win32_PortConnector|"
                           r"SELECT \* FROM Win32_ComputerSystem|Win32_BIOS\b"),
    ("analysis tools", r"wireshark|procmon|procexp|x64dbg|ollydbg|ida64|fiddler|processhacker|dnspy|pestudio|"
                       r"sysinternals|tcpview|autoruns"),
    # IsDebuggerPresent / OutputDebugString are imported by the C runtime of almost every program: not listed
    ("debugger checks", r"CheckRemoteDebuggerPresent|ProcessDebugPort|NtSetInformationThread|ThreadHideFromDebugger"),
]
_STRINGS_RE = [(p, re.compile(r.encode(), re.I)) for p, r in _STRINGS]
_REG_RE = [(p, w, re.compile(r, re.I)) for p, w, r in _REG]
_FILE_RE = [(p, w, re.compile(r, re.I)) for p, w, r in _FILE]

_HIVES = [(re.compile(r"^\\registry\\machine", re.I), "HKLM"),
          (re.compile(r"^\\registry\\user\\s-1-5-[\d-]+_classes", re.I), "HKCU\\Software\\Classes"),
          (re.compile(r"^\\registry\\user\\s-1-5-[\d-]+", re.I), "HKCU"),
          (re.compile(r"^\\registry\\user", re.I), "HKU")]


def reg_path(path: str) -> str:
    """\\REGISTRY\\MACHINE\\SOFTWARE\\X -> HKLM\\SOFTWARE\\X (the form an analyst reads)."""
    for rx, short in _HIVES:
        m = rx.match(path)
        if m:
            return short + path[m.end():]
    return path


def registry(path: str) -> tuple[str, str] | None:
    p = "\\" + path.strip("\\").lower()
    for product, what, rx in _REG_RE:
        if rx.search(p):
            return product, what
    return None


def file(path: str) -> tuple[str, str] | None:
    p = path.lower().replace("/", "\\")
    if p.startswith("\\??\\"):
        p = p[4:]
    if p.startswith("\\\\.\\"):
        p = "\\device\\" + p[4:]
    for product, what, rx in _FILE_RE:
        if rx.search(p):
            return product, what
    return None


def wmi(query: str) -> tuple[str, str] | None:
    """What a WMI query is after: hardware read to spot a VM, a description of the computer, security products,
    processes / services."""
    if not query:
        return None
    m = _WMI_VM.search(query)
    if m:
        return ("VM vendor names" if VM_WORDS.search(query) else "hardware profiling"), m.group(1)
    m = _WMI_INFO.search(query)
    if m:
        return ("VM vendor names" if VM_WORDS.search(query) else "system information"), m.group(1)
    m = _WMI_AV.search(query)
    if m:
        return "security products", m.group(1)
    m = _WMI_PROC.search(query)
    if m:
        return "processes / services", m.group(0)
    return None


def strings_in(data: bytes, limit: int = 40) -> list[tuple[str, str]]:
    """(product, string) of anti-VM / anti-analysis checks in a memory dump, ASCII and UTF-16."""
    out: list[tuple[str, str]] = []
    seen = set()
    views = [data, data.replace(b"\x00", b"")]       # UTF-16 strings (.NET) read as ASCII once NULs are gone
    for product, rx in _STRINGS_RE:
        for v in views:
            for m in rx.finditer(v):
                s = m.group(0).decode("latin-1")
                key = (product, s.lower())
                if key not in seen:
                    seen.add(key)
                    out.append((product, s))
                if len(out) >= limit:
                    return out
    return out


SEVERE = {"CPUID", "VMware", "VirtualBox", "QEMU/KVM", "Hyper-V", "Parallels", "Xen", "Sandboxie", "Wine",
          "Cuckoo / CAPE"}

# purposes of a check that are about recognising a VM / sandbox (the others are discovery)
ANTIVM_PURPOSES = {"hardware profiling", "VM vendor names"}


def is_antivm(product: str) -> bool:
    return product not in ("generic", "system information", "security products", "processes / services", "other")
