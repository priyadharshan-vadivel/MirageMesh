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
        ok = ctypes.windll.kernel32.GetVolumeInformationW(root, None, 0, None, None, None, buf, 64)  # type: ignore[attr-defined,unused-ignore]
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
        info.update(_linux(work_dir))
    return info


def _linux(work_dir: Path) -> dict[str, Any]:
    out: dict[str, Any] = {"kernel": platform.release()}
    try:
        osr = dict(ln.split("=", 1) for ln in Path("/etc/os-release").read_text().splitlines() if "=" in ln)
        out["os"] = osr.get("PRETTY_NAME", "").strip('"')
        cpu = next(ln for ln in Path("/proc/cpuinfo").read_text().splitlines() if ln.startswith("model name"))
        out["cpu"] = cpu.split(":", 1)[1].strip()
        mem = next(ln for ln in Path("/proc/meminfo").read_text().splitlines() if ln.startswith("MemTotal"))
        out["ram_gb"] = round(int(mem.split()[1]) / 1048576, 1)
        out["wsl2"] = "microsoft" in platform.release().lower()
        real = str(work_dir.resolve())
        best = ("", "")
        for ln in Path("/proc/mounts").read_text().splitlines():
            dev, mnt, fstype = ln.split()[:3]
            if (real == mnt or real.startswith(mnt.rstrip("/") + "/")) and len(mnt) >= len(best[0]):
                best = (mnt, fstype)
        out["filesystem"] = f"{best[1]} (mounted at {best[0]})"
    except Exception:
        out.setdefault("filesystem", "unknown")
    return out
