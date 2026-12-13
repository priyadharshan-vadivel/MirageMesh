"""Environment details recorded with every timing (fsync cost depends on the whole storage stack)."""

from __future__ import annotations

import importlib.metadata as md
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

_PS = (
    "$ErrorActionPreference='Stop'; $o=@{}; "
    "try{$o.cpu=(Get-CimInstance Win32_Processor | Select-Object -First 1).Name}catch{}; "
    "try{$o.defender_realtime_disabled=(Get-MpPreference).DisableRealtimeMonitoring}catch{}; "
    "try{$o.ram_gb=[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,1)}catch{}; "
    "try{$o.disk=(Get-PhysicalDisk | Select-Object -First 1 | ForEach-Object {$_.FriendlyName+' ('+$_.MediaType+')'})}catch{}; "
    "$o | ConvertTo-Json -Compress"
)


def _windows_fs(path: Path) -> str:
    try:
        import ctypes

        buf = ctypes.create_unicode_buffer(64)
        root = os.path.splitdrive(path.resolve())[0] + "\\\\"
        ok = ctypes.windll.kernel32.GetVolumeInformationW(root, None, 0, None, None, None, buf, 64)
        return buf.value if ok else "unknown"
    except Exception:
        return "unknown"


def _pkg(name: str) -> str:
    try:
        return md.version(name)
    except md.PackageNotFoundError:
        return "not installed"


def environment(work_dir: Path) -> dict[str, Any]:
    info: dict[str, Any] = {
        "python": platform.python_version(), "implementation": platform.python_implementation(),
        "platform": platform.platform(), "machine": platform.machine(), "cpu_count": os.cpu_count(),
        "pytest": _pkg("pytest"), "flask": _pkg("flask"), "executable": sys.executable,
        "work_dir": str(work_dir.resolve()),
    }
    if sys.platform == "win32":
        info["filesystem"] = _windows_fs(work_dir)
        try:
            out = subprocess.run(["powershell", "-NoProfile", "-Command", _PS], capture_output=True, text=True, timeout=30)
            import json

            info.update(json.loads(out.stdout or "{}"))
        except Exception:
            info["probe"] = "powershell hardware probe failed"
    else:
        info["filesystem"] = "see mount"
        info["cpu"] = platform.processor()
    return info
