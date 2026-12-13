# NetLens MCP server

Lets **Claude Desktop** or **Claude Code**, on a different machine from the analysis VM, work on NetLens sessions:
review what NetLens saw (processes, connections, decrypted HTTP, memory, every event), explain what the sample does,
validate the detections and write its conclusions into the session as **AI notes**.

```
Analysis VM                                     AI machine (your AI account / API keys)
┌─────────────────────────────────┐             ┌────────────────────────────────────────┐
│ NetLens → AI → Start AI bridge  │  Host-only  │ Claude Desktop / Claude Code           │
│ read-only HTTP API + token      │◄────────────┤  └ netlens_mcp.py (this MCP server)    │
│ (sample traffic: fake network)  │   network   │                                        │
└─────────────────────────────────┘             └────────────────────────────────────────┘
```

During a live session every connection of the analysis VM goes to the fake network, except the bridge's answers to
the AI machine: the sample cannot reach the AI machine, and only the AI machine's address may use the bridge.

## Setup

**In the analysis VM**

1. **AI → Start AI bridge…**: the address of the Host-only network, a port (47012 by default) and the address of
   the **AI machine** (required). Allow NetLens through the Windows firewall if asked.
2. **AI → Save MCP server for the AI machine…** writes `netlens_mcp.py`, this README and `netlens-mcp.json`
   (address and token): copy the folder to the AI machine, e.g. `C:\NetLens-MCP`.

The bridge can run before, during and after a live session; it also serves the sessions saved in
`Documents\NetLens` and the captures open in NetLens.

**On the AI machine** (Python 3.10+):

```bat
cd C:\NetLens-MCP
py -m venv .venv
.venv\Scripts\pip install mcp
.venv\Scripts\python netlens_mcp.py --check
```

- **Claude Desktop**: add to `mcpServers` in `claude_desktop_config.json` (next to `pelens`, if you use it) and
  restart:

  ```json
  "netlens": {
    "command": "C:\\NetLens-MCP\\.venv\\Scripts\\python.exe",
    "args": ["C:\\NetLens-MCP\\netlens_mcp.py"]
  }
  ```

- **Claude Code**:

  ```bat
  claude mcp add --scope user --transport stdio netlens -- C:\NetLens-MCP\.venv\Scripts\python.exe C:\NetLens-MCP\netlens_mcp.py
  ```

## Tools

| Tool | What it reads |
|---|---|
| `list_sessions` | live session, open captures/reports, saved sessions |
| `get_summary`, `get_detections` | verdict, sample tree, notes, rules that fired with evidence |
| `get_processes`, `get_memory` | process tree, links to the sample, exit codes, memory findings and dumps |
| `get_flows`, `get_http`, `get_dns` | connections, decrypted HTTP, DNS |
| `get_events` | every event with all the fields rules match on |
| `get_details`, `get_log`, `read_dump` | IOCs, scheduled tasks, dumps, anti-VM checks, session log, dump bytes |
| `list_rules`, `get_rule` | the rules in use and their YAML |
| `list_notes`, `add_note` | AI notes of the session; `add_note` is the only tool that writes |

## Security

- Read-only API: no command execution, no upload, no access outside the sessions; notes are stored as text.
- Only the AI machine's address may connect, with the token; the bridge never opens connections itself.
- Everything recorded from a sample is untrusted data and labelled as such: malware can carry text written to
  mislead an AI. Do not give the same AI session tools that act on your machine when you work on samples.
