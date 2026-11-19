"""netlens <capture.pcap> [--json out.json] [--extract DIR] [--rules extra.yaml] [-v]
netlens live [--run sample.exe] [--args "..."] [--duration SECONDS] [--out DIR]   (Windows, Administrator)"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

from . import __version__
from .analyzer import Analyzer
from .flows import read_pcap
from .report import build, render_text
from .rules import RuleSet


def analyze(path: str, rule_files: list[str] | None = None, local_nets: list[str] | None = None):
    cap = read_pcap(path)
    an = Analyzer(cap, local_nets)
    events = an.run()
    rules = RuleSet(None if not rule_files else [RuleSet.default_path()] + rule_files)
    hits = rules.evaluate(events)
    return build(an, rules, hits, os.path.basename(path)), an


def extract(an: Analyzer, folder: str) -> int:
    """Writes transferred files to disk, with a .bin suffix so nothing gets opened by accident."""
    os.makedirs(folder, exist_ok=True)
    n = 0
    for a in an.artifacts:
        if a.kind == "decoded" and a.type in ("text", "html", "json"):
            continue
        name = re.sub(r"[^\w.\-]+", "_", a.name)[:80] or "file"
        path = os.path.join(folder, f"{a.kind}_{a.sha256[:12]}_{name}.bin")
        if not os.path.exists(path):
            with open(path, "wb") as fh:
                fh.write(a.data)
            n += 1
    return n


def live_main(argv) -> int:
    import time
    ap = argparse.ArgumentParser(prog="netlens live", description="Fake network + process and memory monitoring "
                                                                  "(Windows analysis VM, Administrator)")
    ap.add_argument("--run", metavar="FILE", help="sample to start once the fake network is up")
    ap.add_argument("--args", default="", help="arguments of the sample (for a DLL: the export to call)")
    ap.add_argument("--duration", type=int, default=0, help="stop after N seconds (default: Ctrl+C)")
    ap.add_argument("--out", metavar="DIR", help="session folder (default: Documents\\NetLens\\session_...)")
    ap.add_argument("--no-tls", action="store_true", help="do not terminate TLS with the fake certificate")
    ap.add_argument("--no-trust", action="store_true",
                    help="do not add the session CA to the Windows trusted roots (only non-validating clients "
                         "are decrypted)")
    ap.add_argument("--no-memory", action="store_true", help="do not inspect process memory")
    ap.add_argument("--no-netfix", action="store_true", help="do not add a gateway / DNS server when missing")
    ap.add_argument("--rules", metavar="YAML", action="append", help="extra rule file (repeatable)")
    ap.add_argument("--selftest", action="store_true", help="check that the fake network works, then stop")
    args = ap.parse_args(argv)
    from .live.session import LiveSession
    from .live import win
    if not win.is_admin():
        print("The live mode needs Administrator rights (run the console as Administrator).")
        return 2
    s = LiveSession(args.out, decrypt_tls=not args.no_tls, trust_cert=not args.no_trust,
                    fix_network=not args.no_netfix,
                    memory_scan=not args.no_memory, rule_files=args.rules,
                    log_cb=lambda t, m: print(time.strftime("%H:%M:%S", time.localtime(t)), m, flush=True))
    try:
        s.start()
    except Exception as e:
        s.abort()
        print(f"Cannot start the live session: {e}")
        return 1
    if args.selftest:
        return selftest(s)
    try:
        if args.run:
            s.net_ready.wait(40)
            s.run_sample(args.run, args.args)
        t0 = time.time()
        while not args.duration or time.time() - t0 < args.duration:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        rep = s.stop()
    print()
    print(render_text(rep))
    print(f"\nSession folder: {s.dir}")
    print("Copy it out of the VM, then restore the clean snapshot before running another sample.")
    return 0


def selftest(s) -> int:
    """Resolves, connects and talks through the fake network from this process, then checks every piece."""
    import os
    import socket
    import ssl
    import time
    import urllib.request
    results = []

    def check(name, fn):
        try:
            detail = fn()
            results.append((True, name, detail or ""))
        except Exception as e:
            results.append((False, name, f"{type(e).__name__}: {e}"))

    time.sleep(1.0)
    check("DNS answered by the fake server", lambda: _expect(socket.gethostbyname("selftest.netlens-check.com"),
                                                            lambda ip: ip.startswith("198.1")))
    check("HTTP to a resolved name", lambda: _expect(urllib.request.urlopen(
        "http://selftest.netlens-check.com/index.html", timeout=10).read(), lambda b: b"NetLens" in b)[:40])

    def https():
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return _expect(urllib.request.urlopen("https://secure.netlens-check.com/x.json", timeout=10,
                                              context=ctx).read(), lambda b: b == b"{}")
    check("HTTPS terminated by the fake TLS server", https)

    def raw():
        c = socket.create_connection(("203.0.113.77", 4444), timeout=10)
        c.sendall(b"12\x00hello netlens")
        time.sleep(0.5)
        c.close()
        return "sent"
    check("TCP to a hard-coded IP and port", raw)
    time.sleep(1.5)
    rep = s.analyze()
    me = os.getpid()
    check("Connections recorded", lambda: _expect(len(rep["flows"]), lambda n: n >= 3))
    check("Connections tied to this process", lambda: _expect(
        [f["actor"] for f in rep["flows"] if f"({me})" in f["actor"]], lambda x: len(x) >= 2)[0])
    check("TLS content decrypted", lambda: _expect([f for f in rep["flows"] if f["decrypted"]], bool) and "yes")
    check("Process tracking", lambda: _expect(s.procs.mode, lambda m: m == "etw"))
    check("Memory scanner", lambda: f"{len(s.scanner.scan(me, 'netlens'))} finding(s) in this process (expected: "
                                    f"some unbacked code is normal for Python)")
    s.stop()
    print()
    for ok, name, detail in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name:42} {detail}")
    print(f"\nSession folder: {s.dir}")
    return 0 if all(r[0] for r in results) else 1


def _expect(value, cond):
    if not cond(value):
        raise AssertionError(repr(value)[:200])
    return value


def cleanup_main() -> int:
    """netlens cleanup: removes what a session that did not stop cleanly left on the machine."""
    from .live import win
    from .live.netfix import cleanup
    if not win.is_admin():
        print("netlens cleanup needs Administrator rights (run the console as Administrator).")
        return 2
    done = cleanup(lambda m: print(" -", m))
    print("Nothing left by NetLens." if not done else f"{len(done)} change(s) undone.")
    return 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "live":
        return live_main(argv[1:])
    if argv and argv[0] == "cleanup":
        return cleanup_main()
    ap = argparse.ArgumentParser(prog="netlens", description="Network behaviour analysis of a capture")
    ap.add_argument("capture", help="pcap / pcapng file  (or: netlens live --help, netlens cleanup)")
    ap.add_argument("--json", metavar="FILE", help="write the full report as JSON")
    ap.add_argument("--extract", metavar="DIR", help="save transferred files (as .bin) into DIR")
    ap.add_argument("--rules", metavar="YAML", action="append", help="extra rule file (repeatable)")
    ap.add_argument("--local", metavar="CIDR", action="append",
                    help="local network(s) of the analysed hosts (default: private ranges)")
    ap.add_argument("--events", metavar="FILE", help="write every event with its fields as JSON (to write rules)")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--version", action="version", version=f"NetLens {__version__}")
    args = ap.parse_args(argv)
    rep, an = analyze(args.capture, args.rules, args.local)
    print(render_text(rep, args.verbose))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=2)
    if args.events:
        with open(args.events, "w", encoding="utf-8") as fh:
            json.dump([{"type": e.type, "time": e.time, "actor": e.actor, "dest": e.dest, "summary": e.summary,
                        "fields": e.fields} for e in an.events], fh, indent=1, default=str)
    if args.extract:
        n = extract(an, args.extract)
        print(f"\n{n} file(s) written to {args.extract}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
