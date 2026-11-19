"""Machine settings needed by the fake network, all undone at the end of the session:
- a firewall rule that lets the fake servers receive the reflected connections;
- a default gateway, when the analysis VM has none (otherwise connections fail before any packet leaves);
- a DNS server, when none is configured (otherwise names are never even asked).
"""
from __future__ import annotations

import socket
import subprocess
import sys

RULE = "NetLens fake network"
FAKE_DNS = "198.18.0.53"
NO_WINDOW = 0x08000000


def _run(cmd: list[str] | str, shell: bool = False) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, shell=shell, timeout=30,
                           creationflags=NO_WINDOW if sys.platform == "win32" else 0)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return 1, str(e)


def _ps(script: str) -> tuple[int, str]:
    return _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script])


def local_ipv4() -> str:
    """First IPv4 address of the machine that is not loopback / link-local."""
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if not ip.startswith(("127.", "169.254.")):
                return ip
    except OSError:
        pass
    code, out = _ps("(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and "
                    "$_.IPAddress -notlike '169.254.*' } | Select-Object -First 1).IPAddress")
    return out.strip().splitlines()[0] if code == 0 and out.strip() else ""


def prefix_length(ip: str) -> int:
    code, out = _ps(f"(Get-NetIPAddress -IPAddress '{ip}').PrefixLength")
    try:
        n = int(out.strip().splitlines()[-1])
        return n if 8 <= n <= 30 else 24
    except (ValueError, IndexError):
        return 24


def pick_gateway(ip: str, prefix: int) -> str:
    """First usable address of the local network that is not this machine."""
    import ipaddress
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    for cand in (net.network_address + 1, net.network_address + 2, net.broadcast_address - 1):
        if str(cand) != ip:
            return str(cand)
    return str(net.network_address + 1)


def stale_default_route() -> str:
    """A default route whose gateway is on none of the machine's networks (for example a NAT gateway kept by a
    snapshot after the adapter was moved to a host-only network): Windows uses it and nothing gets out.
    Returns a description of it, or "" when at least one default route is usable."""
    import ipaddress
    code, out = _ps("Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
                    "ForEach-Object { 'R ' + $_.NextHop + ' ' + $_.ifIndex }; "
                    "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
                    "ForEach-Object { 'A ' + $_.IPAddress + '/' + $_.PrefixLength + ' ' + $_.InterfaceIndex }")
    if code != 0:
        return ""
    routes, nets = [], []
    for line in out.splitlines():
        parts = line.split()
        try:
            if len(parts) == 3 and parts[0] == "R":
                routes.append((ipaddress.ip_address(parts[1]), parts[2]))
            elif len(parts) == 3 and parts[0] == "A":
                nets.append(ipaddress.ip_interface(parts[1]).network)
        except ValueError:
            continue
    if not routes:
        return ""
    for hop, _idx in routes:
        if hop.is_unspecified or any(hop in n for n in nets if not n.network_address.is_loopback):
            return ""                                # on-link, or a gateway on one of our networks
    return ", ".join(f"{hop} (if {idx})" for hop, idx in routes)


def has_route(dest: str = "203.0.113.1") -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((dest, 53))
        return True
    except OSError:
        return False
    finally:
        s.close()


class NetFix:
    def __init__(self, log=print):
        self.log = log
        self.undo: list[tuple[str, list[str] | str]] = []

    def apply(self, fix_gateway: bool = True, fix_dns: bool = True) -> None:
        exe = sys.executable
        _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={RULE}"])
        code, out = _run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={RULE}", "dir=in",
                          "action=allow", f"program={exe}", "enable=yes", "profile=any"])
        if code == 0:
            self.undo.append(("cmd", ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={RULE}"]))
        else:
            self.log(f"Firewall rule not added ({out.strip()[:200]}): if nothing reaches the fake servers, "
                     f"turn the Windows firewall off in the VM")
        ip = local_ipv4()
        if fix_gateway and ip:
            # a default route through the machine's own address (left by an older NetLens) breaks the diversion
            code, out = _ps("Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | "
                            "ForEach-Object { $_.NextHop }")
            if code == 0 and ip in out.split():
                _run(["route", "delete", "0.0.0.0", "mask", "0.0.0.0", ip])
                self.log(f"Removed a default route through this machine's own address ({ip})")
        stale = stale_default_route() if fix_gateway and ip else ""
        if stale:
            self.log(f"The default gateway {stale} is on none of this machine's networks (snapshot taken on "
                     f"another network?): adding a usable one")
            self.force_gateway()
        elif fix_gateway and not has_route():
            if ip:
                # the gateway must be ANOTHER address of the local network: with the machine's own address Windows
                # treats the traffic as loopback and it never reaches the fake network. Packets never get to the
                # gateway anyway: NetLens takes them before.
                gw = pick_gateway(ip, prefix_length(ip))
                code, out = _run(["route", "add", "0.0.0.0", "mask", "0.0.0.0", gw, "metric", "9000"])
                if code == 0:
                    self.log(f"No default gateway: added a temporary one ({gw})")
                    self.undo.append(("cmd", ["route", "delete", "0.0.0.0", "mask", "0.0.0.0", gw]))
                    if not has_route():
                        self.log("The temporary gateway did not make the Internet routable: set a default gateway "
                                 "on the VM network adapter (any other address of its network)")
                else:
                    self.log(f"Could not add a default gateway: {out.strip()[:200]}")
            else:
                self.log("No IPv4 address and no default gateway: connect the VM to a (host-only) network")
        if fix_dns and ip:
            code, out = _ps(f"$i=(Get-NetIPAddress -IPAddress '{ip}').InterfaceIndex; "
                            f"$s=(Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4).ServerAddresses;"
                            f" \"$i|$($s -join ',')\"")
            if code == 0 and "|" in out:
                idx, _, servers = out.strip().splitlines()[-1].partition("|")
                if idx.strip().isdigit() and not servers.strip():
                    c2, o2 = _ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses '{FAKE_DNS}'")
                    if c2 == 0:
                        self.log(f"No DNS server configured: set {FAKE_DNS} (answered by NetLens)")
                        self.undo.append(("ps", f"Set-DnsClientServerAddress -InterfaceIndex {idx} "
                                                f"-ResetServerAddresses"))
        _run(["ipconfig", "/flushdns"])

    @staticmethod
    def describe_routes() -> str:
        """Default routes and the state of their interfaces, for the log when connections do not get out."""
        code, out = _ps("Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction "
                        "SilentlyContinue | ForEach-Object { $a = Get-NetAdapter -InterfaceIndex $_.ifIndex "
                        "-ErrorAction SilentlyContinue; \"$($_.NextHop) if=$($_.ifIndex) $($_.InterfaceAlias) "
                        "metric=$($_.RouteMetric) status=$($a.Status)\" }")
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()] if code == 0 else []
        return "; ".join(lines) or "none"

    def force_gateway(self) -> bool:
        """Default route through another address of the VM's own network, preferred over any other one."""
        ip = local_ipv4()
        if not ip:
            return False
        code, out = _ps(f"(Get-NetIPAddress -IPAddress '{ip}').InterfaceIndex")
        idx = out.strip().splitlines()[-1].strip() if code == 0 and out.strip() else ""
        gw = pick_gateway(ip, prefix_length(ip))
        cmd = ["route", "add", "0.0.0.0", "mask", "0.0.0.0", gw, "metric", "1"] + (["if", idx] if idx.isdigit() else [])
        code, out = _run(cmd)
        if code != 0:
            self.log(f"Could not add a default gateway: {out.strip()[:200]}")
            return False
        self.undo.append(("cmd", ["route", "delete", "0.0.0.0", "mask", "0.0.0.0", gw]))
        self.log(f"Added a default gateway {gw} on the VM network adapter (removed at stop)")
        return True

    def restore(self) -> None:
        for kind, cmd in reversed(self.undo):
            if kind == "ps":
                _ps(cmd)
            else:
                _run(cmd)
        self.undo.clear()
        _run(["ipconfig", "/flushdns"])


def cleanup(log=print) -> list[str]:
    """Undoes what a NetLens session that did not stop cleanly (crash, power off, killed process) may have left:
    the session CA in the trusted roots, the firewall rule, the temporary default gateway and the fake DNS server.
    Returns what was removed."""
    done: list[str] = []
    from .ca import CA_NAME
    for _ in range(10):
        code, _out = _run(["certutil", "-delstore", "Root", CA_NAME])
        if code != 0:
            break
        done.append(f"removed '{CA_NAME}' from the trusted root certificates")
    code, out = _run(["netsh", "advfirewall", "firewall", "show", "rule", f"name={RULE}"])
    if code == 0 and RULE in out:
        _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={RULE}"])
        done.append(f"removed the firewall rule '{RULE}'")
    ip = local_ipv4()
    gw = pick_gateway(ip, prefix_length(ip)) if ip else ""
    code, out = _ps("Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
                    "ForEach-Object { $_.NextHop + ' ' + $_.RouteMetric }")
    for line in out.splitlines() if code == 0 else []:
        parts = line.split()
        if len(parts) != 2:
            continue
        hop, metric = parts
        # the routes NetLens adds: metric 9000 (no gateway at all) or metric 1 through the guessed gateway
        if metric == "9000" or (metric == "1" and hop == gw):
            _run(["route", "delete", "0.0.0.0", "mask", "0.0.0.0", hop])
            done.append(f"removed the temporary default gateway {hop}")
    code, out = _ps("Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses -contains "
                    f"'{FAKE_DNS}' }} | ForEach-Object {{ $_.InterfaceIndex }}")
    for idx in out.split() if code == 0 else []:
        if idx.isdigit():
            _ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses")
            done.append(f"removed the fake DNS server {FAKE_DNS} (interface {idx})")
    _run(["ipconfig", "/flushdns"])
    for d in done:
        log(d)
    return done
