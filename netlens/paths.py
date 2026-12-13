"""Path helpers shared by the live session and the report."""
from __future__ import annotations

import re


# Windows components that live under ProgramData / AppData by design (Defender updates its engine in
# ProgramData\Microsoft\Windows Defender\Platform\<version>, OneDrive and Teams in AppData\Local\Microsoft)
_SYSTEM_COMPONENT = re.compile(r"\\AppData\\Local\\(Microsoft|Programs)\\|\\ProgramData\\Microsoft\\Windows Defender"
                               r"( Advanced Threat Protection)?\\|\\ProgramData\\Microsoft\\Windows\\(WER|ClipSVC)\\", re.I)


def is_system_component(path: str) -> bool:
    return bool(path and _SYSTEM_COMPONENT.search(path))

