"""Clear-text FTP and SMTP sessions: commands, logins, transferred file names and mail content."""
from __future__ import annotations

import base64
import re


def is_ftp(down: bytes) -> bool:
    return down.startswith(b"220") and (b"FTP" in down[:200].upper() or b"\r\n331 " in down[:2000])


def is_smtp(down: bytes, up: bytes) -> bool:
    return down.startswith(b"220") and (up[:5].upper() in (b"EHLO ", b"HELO ") or b"SMTP" in down[:200].upper())


def ftp(up: bytes) -> dict:
    out = {"user": "", "password": "", "commands": [], "files": []}
    for line in up.decode("latin-1").split("\r\n"):
        cmd, _, arg = line.partition(" ")
        cmd = cmd.upper()
        if not cmd:
            continue
        out["commands"].append(cmd)
        if cmd == "USER":
            out["user"] = arg
        elif cmd == "PASS":
            out["password"] = arg
        elif cmd in ("STOR", "APPE", "STOU"):
            out["files"].append(("upload", arg))
        elif cmd == "RETR":
            out["files"].append(("download", arg))
    return out


def smtp(up: bytes) -> dict:
    out = {"user": "", "password": "", "from": "", "to": [], "subject": "", "attachments": [], "starttls": False,
           "body": b""}
    text = up.decode("latin-1")
    lines = text.split("\r\n")
    auth_next = 0
    for i, line in enumerate(lines):
        u = line.upper()
        if u.startswith("STARTTLS"):
            out["starttls"] = True              # in a capture the rest is encrypted; from the fake server it is clear
            continue
        if u.startswith("AUTH LOGIN"):
            rest = line[10:].strip()
            if rest:
                out["user"] = _b64(rest)
                auth_next = 2
            else:
                auth_next = 1
            continue
        if u.startswith("AUTH PLAIN") and len(line) > 11:
            parts = _b64(line[11:].strip()).split("\0")
            if len(parts) == 3:
                out["user"], out["password"] = parts[1], parts[2]
            continue
        if auth_next == 1:
            out["user"] = _b64(line)
            auth_next = 2
            continue
        if auth_next == 2:
            out["password"] = _b64(line)
            auth_next = 0
            continue
        if u.startswith("MAIL FROM:"):
            out["from"] = line[10:].strip(" <>")
        elif u.startswith("RCPT TO:"):
            out["to"].append(line[8:].strip(" <>"))
        elif u == "DATA":
            body = "\r\n".join(lines[i + 1:])
            out["body"] = body.encode("latin-1")
            m = re.search(r"^Subject: (.*)$", body, re.M | re.I)
            if m:
                out["subject"] = m.group(1).strip()
            out["attachments"] = re.findall(r'filename="?([^"\r\n;]+)', body, re.I)
            break
    return out


def _b64(s: str) -> str:
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace")
    except Exception:
        return s
