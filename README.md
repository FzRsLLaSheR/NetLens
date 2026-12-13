# NetLens

**Network behaviour analysis for malware triage.** Open a capture, or run a sample in an analysis VM behind a
fake Internet: NetLens tells you **which process is the malware, what it does on the network** and gives you a
**score**, the reasons behind it and the **IOCs**.

## Features

- **Captures (pcap / pcapng)**: TCP reassembly, DNS, HTTP (keep-alive, chunked, multipart, WebSocket), TLS (SNI,
  JA3, JA4, certificates), FTP and SMTP sessions, unknown protocols profiled (framing, delimiters, entropy,
  heartbeat)
- **Decoding** of what malware puts on the wire: Base64 / hex / URL-encoded form fields, bodies and C2 answers,
  only when the result is meaningful (text or a known file type)
- **Behaviour over time**: beaconing, heartbeats, retries to dead C2s, rotation through fallback domains, the same
  path on many domains, NXDOMAIN bursts, User-Agent rotation
- **Live mode** (Windows VM, no third-party tools):
  - **fake network**: every outgoing connection, to any address and port, is answered by fake DNS, HTTP(S),
    FTP, SMTP, POP3/IMAP, WebSocket and DNS-over-HTTPS servers and a catch-all; nothing reaches the real Internet
  - **believable answers** of the services malware checks first (IP lookup and geolocation, Telegram, Discord
    webhooks…), so samples go on to the part that matters
  - **TLS terminated** with a certificate for each server name, signed by a CA generated for the session and
    trusted by Windows only while the session runs: HTTPS of .NET, PowerShell, WinHTTP, WinINet and Chromium
    clients is seen in clear, as well as that of malware that does not check certificates
  - **every connection tied to its process** (WinDivert socket events, then the DNS client events)
  - **process tree** through ETW: what the sample starts, command lines, exit codes, threads created inside other
    processes; processes started through WMI, scheduled tasks, the shell or a copy of the sample are linked too
  - **scheduled tasks** registered during the session are read back (what they run and when), whether created
    with `schtasks` or straight through the Task Scheduler API
  - **memory inspection** (read-only): process hollowing, PE images in private memory, threads running outside any
    module, shellcode; what is found is dumped to disk (as `.bin`), and **Cobalt Strike and XWorm
    configurations** are decoded from the dumps; with the XWorm key, its C2 traffic is decrypted too
  - so a loader that injects into `MSBuild.exe`, which then talks to the C2, is reported as such
  - **anti-VM / anti-sandbox checks**: the registry keys, files, devices and WMI classes the sample looks at to
    recognise a VM or a sandbox (ETW: Kernel-Registry, Kernel-File, WMI-Activity, only for the sample's processes),
    and the strings of such checks in the sample file and in its memory dumps (hypervisor names, CPUID vendor
    strings, guest tools, sandboxes, analysis tools). At the start NetLens also lists what the usual checks find on
    the VM, so when a sample stops early the report says which of its checks found the VM
- **AI assistant (MCP)**: Claude Desktop or Claude Code, on another machine, reviews the sessions, validates the
  detections and writes AI notes; your AI accounts and keys never touch the analysis VM
- **Rules in editable YAML** with score, severity, MITRE ATT&CK, role (delivery, C2, exfiltration, recon,
  evasion) and family hints; correlation rules for whole infection chains
- **IOCs** from the sample's processes only: domains, IPs, URLs, hashes of the sample, of its copies, of
  transferred files and memory dumps, JA3/JA4, FTP/SMTP accounts, persistence, implant configurations, PDB paths,
  custom C2 headers, with the abused legitimate services (IP lookup, file hosting, Telegram,
  blockchain nodes…) listed apart
- Files that crossed the network and memory dumps are saved as `.bin`, never opened or executed
- Graphical interface (overview, processes, connections, DNS, HTTP, detections, timeline, anti-VM, IOCs, files,
  AI notes), JSON and text reports

## Screenshots

**A live session**: Lumma Stealer hollows `RegAsm.exe`, and the injected code checks in with its C2 servers. The
verdict, the family and what it does come with the evidence behind them.

![Live session overview](docs/screenshots/live_overview.png)

| | |
|---|---|
| ![Processes](docs/screenshots/live_processes.png) **Process tree**: the sample, what it started and what it injected into | ![Detections](docs/screenshots/live_detections.png) **Detections**: every rule with its score, ATT&CK technique and evidence |
| ![Memory](docs/screenshots/live_memory.png) **Memory**: a Cobalt Strike loader in `rundll32.exe`, its RWX image and the HTTPS beacon to an Azure VM | ![Persistence](docs/screenshots/live_dcrat_overview.png) **Persistence**: DCRat copying itself under system names, read back from its scheduled tasks |
| ![Anti-VM](docs/screenshots/live_antivm.png) **Anti-VM**: the checks the sample made to recognise a VM, and what the usual checks find on this VM | ![AI Notes](docs/screenshots/live_ai_notes.png) **AI Notes**: Claude, on another machine through the AI bridge, reviews a stealer session and writes its findings into it |

**A capture**: StealC, from a pcap.

![Capture overview](docs/screenshots/capture_overview.png)

## Download

Get `netlens-gui.exe` (graphical interface) and `netlens.exe` (command line) from the
[Releases](../../releases/latest) page. They are standalone: nothing to install.

Some antivirus products flag WinDivert (the packet driver NetLens bundles) as a "HackTool" or "RiskWare": it is
the official, signed WinDivert 2.2 driver, used to divert the sample's traffic. In an analysis VM, Defender is
usually off or has an exclusion for the tools folder anyway.

> ⚠️ **The live mode runs malware on purpose and changes the machine's network settings and trusted certificates
> for the session. Use it only inside an isolated analysis VM, never on your own computer.**

## Preparing the analysis VM

1. A Windows 10/11 VM (FLARE-VM works well) with the network adapter on **Host-only** (or a LAN segment). NetLens
   works with NAT too, but then the VM has a real Internet connection outside the sessions.
2. Give it a believable look: a computer name such as `DESKTOP-4F7K2QX` rather than `MalwareAnalysis` or
   `Sandbox`, a normal user name, at least 4 GB of RAM, 2 or more CPUs and an 80 GB+ disk. Many samples check these
   and quit silently.
3. Close analysis tools (debuggers, Process Monitor, System Informer…) before running a sample: NetLens does not
   need them, and some samples look for them.
4. Take a **snapshot of the clean VM**, with NetLens closed and no sample ever run on it.
5. **One sample per session**: restore the snapshot, start NetLens, run the sample, wait, stop, copy the session
   folder out, then restore the snapshot again before the next sample. A sample often leaves copies, scheduled
   tasks and running processes behind: at the start of every session NetLens lists the programs already running
   from user folders, which in a clean VM is none.

## Usage

```bash
netlens capture.pcap                       # analysis in the terminal
netlens capture.pcap --json report.json    # also save the full report
netlens capture.pcap --extract files\      # save the transferred files (.bin)
netlens capture.pcap --events events.json  # every event with its fields (to write rules)
netlens live --run C:\samples\loader.exe   # live mode (Administrator), Ctrl+C to stop
netlens live --run sample.dll --args Start --duration 300
netlens cleanup                            # undo what a session that crashed left behind
netlens-gui                                # graphical interface (Live → Start live…)
```

A live session writes into `Documents\NetLens\session_<date>`: `capture.pcap` (what the malware sent, as it would
look on a real network), `report.json`, `report.txt`, `events.json`, `session.log`, `dumps\` and the AI notes
(`ai_notes.json`), if any.

For a DLL, the **Arguments** field is the export to call (default `DllRegisterServer`): check the exports first,
many loaders do nothing from the wrong one.

Let the sample run for **3–5 minutes at least**: many families wait before their first contact, and the second
stage of a loader often starts from a scheduled task a few minutes later.

### What the live mode changes, and how it is undone

| Change | When | Undone |
|---|---|---|
| Firewall rule letting the fake servers receive connections | always | at stop |
| Default gateway on the VM adapter | when there is none, or the existing one is on another network | at stop |
| DNS server `198.18.0.53` | when none is configured | at stop |
| "NetLens session CA" in the trusted root certificates | unless `--no-trust` | at stop |

If NetLens crashes or the VM is powered off during a session, run `netlens cleanup` (or **Live → Undo leftover
changes…**) as Administrator. The next session also removes a session CA left behind.

### Reading a live report

- The **verdict is about the sample**: the sample, everything it started and every process it injected into are
  judged together. Other processes that look suspicious are listed in the notes, not in the verdict.
- Each process tied to the sample without being its child says why (`started through WMI…`, `started by the
  scheduled task…`, `opened through the shell…`, `copy of the sample`, `injected code, started after the
  sample`…).
- **Exit codes** tell a crash (`0xC0000005`, `0xC0000374`, `.NET unhandled exception`) from a clean exit; a sample
  that ends within seconds without network activity has usually detected the analysis environment.
- Addresses in `198.18.0.0/15` are the fake ones NetLens hands out: the IOCs are the **names**. Addresses a sample
  contacts directly, without DNS, are the real ones it carries.

## Limitations

- Nothing reaches the Internet, so a loader receives NetLens's fake file instead of its real payload. It usually
  stops (or crashes) there, after revealing the URL of the next stage.
- C2 protocols that need a real answer (encrypted configurations, key exchanges) stop at the first exchange; the
  check-in and the first request are still recorded.
- Clients with their own trust store (Python certifi, Firefox, Go/OpenSSL with bundled roots) or with certificate
  pinning refuse the fake TLS server: SNI and JA3/JA4 are still recorded.
- Samples that detect virtual machines may do nothing at all; NetLens shows it (short lifetime, no traffic, exit
  code, the checks it saw) but does not hide the VM. Checks made with CPUID / RDTSC, by listing processes or
  windows, reading the MAC address or the SMBIOS tables, or watching the mouse and screen leave no ETW trace: only
  their strings in memory, when present, hint at them.
- IPv6 is blocked during the session, so programs fall back to IPv4.

## Validated families

Live, in a VM: AsyncRAT, XWorm, njRAT, Remcos (JS loader), DCRat, DarkCoreRAT, FenecRAT, AdaptixC2, Cobalt Strike,
FormBook, Lumma Stealer, Remus, ACR Stealer, PureLogStealer, WardenStealer, DarkTortilla, AgentTesla (loader stage),
GuLoader (delivery stage), FunStealer.
From captures: StealC, njRAT, AgentTesla (FTP exfiltration), NetSupport RAT, ClearFake / EtherHiding, Remcos,
Lumma Stealer, XWorm.

## AI assistant (MCP)

NetLens can let an AI assistant work on its sessions **from another machine**: the analysis VM runs the **AI
bridge** (AI → Start AI bridge), a read-only API protected by a token that only the AI machine's address may use;
the AI machine runs Claude Desktop or Claude Code with the NetLens MCP server. During a live session the bridge's
answers to the AI machine are the only traffic not sent to the fake network.

The assistant reads the live session or the saved ones (processes, connections, decrypted HTTP, DNS, memory
findings, the log, every event) and the rules that fired, explains what the sample does, validates the detections
and writes its conclusions into the session (**AI Notes** page). Your AI accounts and keys never touch the analysis
VM, and the sample never reaches the AI machine.

Setup, tools and security notes: [netlens/mcp_server/README.md](netlens/mcp_server/README.md).

## Writing rules

Rules live in [`netlens/rules/default.yaml`](netlens/rules/default.yaml); add your own in another file with
`--rules my.yaml` (repeatable). A rule looks at one or more **event types** and matches their **fields**:

```yaml
lists:
  my_c2_hosts: [evil-panel.top, cdn-update.xyz]

rules:
  - id: my_panel_gate
    name: Request to the panel of campaign X
    event: http
    match:
      method: POST
      path|re: '^/gate\d*\.php$'
      any:
        - dest|in: $my_c2_hosts
        - body_text|contains: 'hwid='
      not: { dest|in: $known_good }
    score: 40                 # added once per process / host
    severity: critical        # info, low, medium, high, critical
    role: c2                  # delivery, c2, exfil, recon, evasion, infra
    attack: [T1071.001]
    family: Campaign X        # shown as "looks like"
    behavior: Checks in with the campaign X panel
```

- **Event types**: `dns`, `conn`, `conn_failed`, `tls`, `http`, `udp`, `raw`, `ftp`, `smtp`, `websocket`,
  `download`, `upload`, `decoded`, `beacon`, `retry`, `fanout`, `process`, `inject`, `memory`, `task`, `probe`
  (registry key / file a process looked at), `wmi` (WMI query), `static` (strings in the sample file), `evasion`
  (summary of the anti-VM checks, with `quiet_exit`), `copy` (the sample copied itself, charged to the process that installed it).
- **Operators**: equality (`field: value` or a list of values), `|re`, `|contains`, `|startswith`, `|endswith`,
  `|in` (domain lists, `$name` refers to `lists:`), `|gte`, `|lte`, `|gt`, `|lt`, `|count_gte`, `|has_all`, and
  the blocks `any:`, `all:`, `not:`.
- Common fields: `dest`, `dest_domain`, `dest_is_ip`, `ip`, `port`, `public`, `process`, `process_path`,
  `cmdline`, `parent`, `in_tree`, `is_root`. HTTP adds `method`, `url`, `path`, `query`, `ua`, `headers`,
  `body_text`, `form_names`, `status`, `resp_text`; memory findings add `kind` and `config_family`. Every live
  session writes `events.json` with all its events and their fields (for a capture: `--events events.json`):
  that is the material to write a rule from.
- Rules ignore well-known infrastructure (`known_good`) unless they set `include_known_good: true`.
- **Correlation rules** fire when other rules fired for the same process, one from each group:
  `requires: [[pe_download, script_download], [beacon, heartbeat]]`.

## From source

```bash
pip install -e ".[gui]"     # Python 3.10+
netlens-gui
```

On Windows, `build_exe.bat` builds the two executables.

## How the score works

Each rule adds its score once per host or process, keeping the events as evidence. Well-known infrastructure
(Windows Update, Microsoft, Google, CDNs…) is ignored by the generic rules; rented cloud hosting under those
names (Azure VMs and web apps, AWS, Cloudflare Workers, ngrok…) is not. Verdicts: **malicious** from 80,
**suspicious** from 40, **low** from 15.

## License

Apache-2.0. Bundled third-party components (WinDivert 2.2 under LGPL-3.0, fonts Inter and JetBrains Mono under the
SIL Open Font License 1.1) and the packages NetLens uses are listed in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

Made by **FzRsLLaSheR**.
